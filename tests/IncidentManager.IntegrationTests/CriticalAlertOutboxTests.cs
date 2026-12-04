using AwesomeAssertions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Notifications;
using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Notifications;
using IncidentManager.Infrastructure.Persistence;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>BUG-101: a breach-escalation or integrity-alarm email whose send fails is retried, and shown if it never goes.</summary>
public sealed class CriticalAlertOutboxTests : IDisposable
{
    private readonly SqliteConnection _connection = new("Data Source=:memory:");
    private readonly FixedClock _clock = new(new DateTimeOffset(2026, 10, 12, 9, 0, 0, TimeSpan.Zero));
    private readonly ServiceProvider _services;
    private readonly FlakySender _sender = new();
    private readonly TestCurrentUser _user = new() { UserId = "admin1", RoleSet = [AppRole.SysAdmin] };

    public CriticalAlertOutboxTests()
    {
        _connection.Open();
        _services = new ServiceCollection()
            .AddDbContextFactory<AppDbContext>(o => o.UseSqlite(_connection))
            .BuildServiceProvider();
        using var db = Factory().CreateAppDbContext();
        db.Database.EnsureCreated();
    }

    private TestDbContextFactory Factory() =>
        new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(_connection).Options);

    private CriticalAlertOutbox Outbox() =>
        new(_sender, _services.GetRequiredService<IServiceScopeFactory>(), _clock, NullLogger<CriticalAlertOutbox>.Instance);

    private static EmailMessage Message() => new(["legal@insurer.example"], "Case escalated to Breach: 2026-04_Vendor", "<p>x</p>", "x");

    [Fact]
    public async Task A_failed_send_is_retried_and_goes_once_the_relay_is_back()
    {
        var outbox = Outbox();
        _sender.Failing = true;
        await outbox.SendAsync(AlertDelivery.BreachEscalation, Guid.NewGuid(), "2026-04_Vendor", Message());

        (await outbox.RetryDueAsync()).Should().Be(0, "the first retry isn't due yet");
        _sender.Attempts.Should().Be(1);

        _sender.Failing = false;
        _clock.UtcNow = _clock.UtcNow.AddMinutes(3);
        (await outbox.RetryDueAsync()).Should().Be(1);
        (await outbox.RetryDueAsync()).Should().Be(0, "a delivered email isn't sent again");
        _sender.Attempts.Should().Be(2);
    }

    [Fact]
    public async Task A_failed_alert_to_many_recipients_is_kept_for_every_one_of_them(/* C12 */)
    {
        // Recipients and the subject over their columns (4,000 and 1,000) made SQL Server refuse the row: the alert wasn't
        // queued, so it was never retried and nobody was told it hadn't gone.
        var to = Enumerable.Range(1, 160).Select(i => $"person.number{i:D3}@insurer-with-a-long-domain.example").ToList();
        var subject = "Case escalated to Breach: " + new string('S', 1200);
        _sender.Failing = true;
        await Outbox().SendAsync(AlertDelivery.BreachEscalation, Guid.NewGuid(), "2026-04_Vendor", new EmailMessage(to, subject, "<p>x</p>", "x"));

        using var db = Factory().CreateAppDbContext();
        var rows = await db.AlertDeliveries.AsNoTracking().ToListAsync();
        rows.Should().NotBeEmpty();
        foreach (var row in rows) GeneratedTextFitsColumnTests.AssertFits(db, row);
        rows.SelectMany(r => r.RecipientList).Should().BeEquivalentTo(to, "no recipient is dropped");
        rows.Should().OnlyContain(r => r.Subject.StartsWith("Case escalated to Breach: SSS", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_retry_pass_that_stops_part_way_keeps_what_it_delivered(/* BUG-159 */)
    {
        var outbox = Outbox();
        _sender.Failing = true;
        await outbox.SendAsync(AlertDelivery.BreachEscalation, Guid.NewGuid(), "2026-04_Vendor", Message());
        await outbox.SendAsync(AlertDelivery.IntegrityAlarm, null, null, Message());

        _sender.Failing = false;
        _sender.ThrowOnAttempt = 4;   // the pass delivers the first, then stops on the second
        _clock.UtcNow = _clock.UtcNow.AddMinutes(3);
        await outbox.Invoking(o => o.RetryDueAsync()).Should().ThrowAsync<OperationCanceledException>();

        using var db = Factory().CreateAppDbContext();
        (await db.AlertDeliveries.CountAsync(a => a.DeliveredAtUtc != null)).Should().Be(1, "the one that went isn't sent again");
    }

    [Fact]
    public async Task One_that_never_goes_is_shown_on_its_case_and_to_administrators_until_marked_handled()
    {
        var outbox = Outbox();
        _sender.Failing = true;
        var caseId = await SeedCaseAsync();
        await outbox.SendAsync(AlertDelivery.BreachEscalation, caseId, "2026-04_Vendor", Message());
        var audit = new ScheduledJobsTests.CapturingAudit();
        var siem = new CapturingSecurityEventSink();
        var service = new UndeliveredAlertService(Factory(), _user, _clock, audit, siem);

        foreach (var wait in AlertDelivery.RetryAfter)
        {
            (await service.ForCaseAsync(caseId)).Should().BeEmpty("it's still being retried");
            _clock.UtcNow = _clock.UtcNow.Add(wait);
            await outbox.RetryDueAsync();
        }

        _sender.Attempts.Should().Be(AlertDelivery.RetryAfter.Length + 1);
        var shown = (await service.ForCaseAsync(caseId)).Should().ContainSingle().Subject;
        shown.Recipients.Should().Equal("legal@insurer.example");
        (await service.ListAsync()).Should().ContainSingle();

        var analyst = new UndeliveredAlertService(Factory(), new TestCurrentUser { UserId = "a1", RoleSet = [AppRole.Analyst] }, _clock, audit, siem);
        (await analyst.ListAsync()).Should().BeEmpty("the banner is for administrators");
        await analyst.Invoking(s => s.DismissAsync(shown.Id)).Should().ThrowAsync<IncidentManager.Application.Security.ForbiddenException>();

        siem.Events.Should().ContainSingle(e => e.EventId == IncidentManager.Application.Security.SecurityEventIds.ActionRefused,
            "BUG-713: a refusal is streamed, as every admin action's is");

        await service.DismissAsync(shown.Id);
        (await service.ForCaseAsync(caseId)).Should().BeEmpty();
        (await service.ListAsync()).Should().BeEmpty();

        // BUG-713: the table is outside the chain, so the decision is in the audit trail and the SIEM stream.
        audit.Entries.Should().ContainSingle().Which.Should().Be(
            (AuditAction.Update, "AlertDelivery", shown.Id.ToString(), "Undelivered breach-escalation email to 1 recipient marked handled."));
        siem.Events.Should().ContainSingle(e => e.EventId == IncidentManager.Application.Security.SecurityEventIds.UndeliveredAlertHandled)
            .Which.Detail.Should().Be("2026-04_Vendor");
        await service.DismissAsync(shown.Id);
        audit.Entries.Should().ContainSingle("marking it handled again records nothing");
    }

    [Fact]
    public async Task An_administrator_not_cleared_for_a_restricted_case_sees_its_undelivered_alert_without_the_case()
    {
        // The banner printed every given-up alert's case number to any administrator; a custom role with Administer but not
        // ViewRestricted now sees one on a restricted case without its number or link (BUG-707's rule), and can still handle it.
        var open = await SeedCaseAsync();
        var hr = await SeedCaseAsync("HR-CEO-termination", restricted: true, sequence: 5);
        await using (var db = Factory().CreateAppDbContext())
        {
            AlertDelivery GaveUp(Guid caseId, string number) => new()
            {
                Kind = AlertDelivery.BreachEscalation, CaseId = caseId, CaseNumber = number, Recipients = "legal@insurer.example",
                Subject = $"Case escalated to Breach: {number}", FirstFailedAtUtc = _clock.UtcNow, GaveUpAtUtc = _clock.UtcNow,
            };
            db.AlertDeliveries.AddRange(GaveUp(open, "2026-04_Vendor"), GaveUp(hr, "2026-05_HR-CEO-termination"));
            await db.SaveChangesAsync();
        }
        var audit = new ScheduledJobsTests.CapturingAudit();
        var itAdmin = new TestCurrentUser { UserId = "it-admin", PermissionSet = [Permission.Administer, Permission.ViewCases] };

        var seen = await new UndeliveredAlertService(Factory(), itAdmin, _clock, audit).ListAsync();
        seen.Should().HaveCount(2, "an administrator still learns it wasn't delivered");
        seen.Should().ContainSingle(a => a.CaseId == open && a.CaseNumber == "2026-04_Vendor" && !a.OnRestrictedCase);
        var hidden = seen.Should().ContainSingle(a => a.OnRestrictedCase).Subject;
        hidden.CaseId.Should().BeNull();
        hidden.CaseNumber.Should().BeNull();
        hidden.Subject.Should().NotContain("HR-CEO");
        hidden.Recipients.Should().Equal(["legal@insurer.example"], "they're who the administrator must tell");

        var cleared = await new UndeliveredAlertService(Factory(), _user, _clock, audit).ListAsync();
        cleared.Should().Contain(a => a.CaseId == hr && a.CaseNumber == "2026-05_HR-CEO-termination");
        cleared.Should().NotContain(a => a.OnRestrictedCase);
    }

    [Fact]
    public async Task A_retry_the_backed_off_relay_never_saw_isnt_counted(/* BUG-608 */)
    {
        var outbox = Outbox();
        _sender.Failing = true;
        await outbox.SendAsync(AlertDelivery.BreachEscalation, Guid.NewGuid(), "2026-04_Vendor", Message());

        _sender.Deferring = true;   // the relay is backed off: each retry fails fast without trying it
        for (var i = 0; i < 6; i++)
        {
            _clock.UtcNow = _clock.UtcNow.AddHours(1);
            (await outbox.RetryDueAsync()).Should().Be(0);
        }
        await using (var db = Factory().CreateAppDbContext())
        {
            var row = await db.AlertDeliveries.AsNoTracking().SingleAsync();
            row.Retries.Should().Be(0, "no retry reached the relay");
            row.GaveUpAtUtc.Should().BeNull("six fast-fails used to give it up after four");
        }

        _sender.Deferring = false;
        _sender.Failing = false;
        (await outbox.RetryDueAsync()).Should().Be(1, "it's still due, and goes when the relay answers");
    }

    [Fact]
    public async Task An_alert_whose_caller_gave_up_is_still_kept_for_retry(/* BUG-627 */)
    {
        // A request that ended, or the app shutting down: the send fails because of the cancelled token, and the same
        // token refused the row, so the alarm was neither sent nor kept.
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        _sender.Failing = true;
        await Outbox().SendAsync(AlertDelivery.BreachEscalation, Guid.NewGuid(), "2026-04_Vendor", Message(), cancelled.Token);

        await using var db = Factory().CreateAppDbContext();
        (await db.AlertDeliveries.AsNoTracking().SingleAsync()).NextAttemptAtUtc.Should().NotBeNull("it's tried again later");
    }

    [Fact]
    public void Retries_after_a_hold_keep_their_spacing(/* BUG-291 */)
    {
        var t0 = _clock.UtcNow;
        var a = new AlertDelivery { FirstFailedAtUtc = t0 };
        a.Failed(t0);
        a.NextAttemptAtUtc.Should().Be(t0 + AlertDelivery.RetryAfter[0]);

        // Email was off for three hours (WF-92 holds the alert); the first retry fails, and the next isn't due a minute later.
        var back = t0.AddHours(3);
        a.Retries = 1;
        a.Failed(back);
        a.NextAttemptAtUtc.Should().Be(back + (AlertDelivery.RetryAfter[1] - AlertDelivery.RetryAfter[0]));
        a.GaveUpAtUtc.Should().BeNull();
    }

    private async Task<Guid> SeedCaseAsync(string slug = "Vendor", bool restricted = false, int sequence = 4)
    {
        await using var db = Factory().CreateAppDbContext();
        var c = Case.Open(2026, sequence, slug, "Vendor breach", Classification.Breach, Severity.High, CaseOrigin.ThirdParty, "ic1", _clock.UtcNow);
        c.IsRestricted = restricted;
        db.Cases.Add(c);
        await db.SaveChangesAsync();
        return c.Id;
    }

    /// <summary>An email sender that fails like the real one does: it never throws, and reports the failure to a watch.</summary>
    [Fact]
    public async Task A_second_process_retrying_while_the_first_sends_doesnt_send_the_alert_again()
    {
        // Each process has its own outbox, so the outbox's own lock doesn't keep them apart: an alert is claimed in the
        // database before it's sent. Only the process holding the background jobs' lease retries, so this is the moment the
        // lease changes hands.
        _sender.Failing = true;
        await Outbox().SendAsync(AlertDelivery.BreachEscalation, Guid.NewGuid(), "2026-04_Vendor", Message());
        _sender.Failing = false;
        _clock.UtcNow = _clock.UtcNow.AddMinutes(3);

        _sender.Hold = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = Outbox().RetryDueAsync();
        await Waits.Until(() => _sender.Attempts == 2);   // the first process is sending it
        var second = Outbox().RetryDueAsync();
        await Waits.Until(() => second.IsCompleted || _sender.Attempts > 2);

        _sender.Attempts.Should().Be(2, "the second process found the alert claimed");
        (await second).Should().Be(0);
        _sender.Hold.SetResult();
        (await first).Should().Be(1);

        _sender.Hold = null;
        _clock.UtcNow = _clock.UtcNow.AddHours(3);
        (await Outbox().RetryDueAsync()).Should().Be(0, "delivered, so not sent again");
        _sender.Attempts.Should().Be(2);
    }

    [Fact]
    public async Task An_alert_held_back_by_a_backed_off_relay_stays_due_at_once()
    {
        // The claim pushed its next try ten minutes on; held back untried, it's given back, so the next minute's pass tries it.
        var outbox = Outbox();
        _sender.Failing = true;
        await outbox.SendAsync(AlertDelivery.BreachEscalation, Guid.NewGuid(), "2026-04_Vendor", Message());
        _clock.UtcNow = _clock.UtcNow.AddMinutes(3);
        _sender.Deferring = true;
        (await outbox.RetryDueAsync()).Should().Be(0);

        _sender.Deferring = false;
        _sender.Failing = false;
        _clock.UtcNow = _clock.UtcNow.AddMinutes(1);
        (await outbox.RetryDueAsync()).Should().Be(1, "it was still due a minute later");
    }

    private sealed class FlakySender : IEmailSender
    {
        public bool Failing { get; set; }
        public bool Deferring { get; set; }   // BUG-608: the relay is backed off, so the send is held back untried
        public int Attempts { get; private set; }
        public int? ThrowOnAttempt { get; set; }
        public TaskCompletionSource? Hold { get; set; }   // a send that doesn't finish until the test lets it

        public Task SendAsync(EmailMessage message, CancellationToken ct = default)
        {
            Attempts++;
            if (Attempts == ThrowOnAttempt) throw new OperationCanceledException("the app is shutting down");
            if (Hold is { } hold) return hold.Task;
            if (Deferring) DeliveryWatch.ReportDeferred();
            else if (Failing) DeliveryWatch.ReportFailure();
            return Task.CompletedTask;
        }

        public Task SendAsync(IReadOnlyCollection<string> to, string subject, string body, CancellationToken ct = default) =>
            SendAsync(new EmailMessage(to, subject, body, body), ct);
    }

    public void Dispose()
    {
        _services.Dispose();
        _connection.Dispose();
    }
}
