using AwesomeAssertions;
using IncidentManager.Application.Admin;
using IncidentManager.Application.Cases;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Persistence;
using IncidentManager.Infrastructure.Persistence.Interceptors;
using IncidentManager.Infrastructure.Realtime;
using IncidentManager.Infrastructure.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>HR-01: a case closes with an outcome (admin-managed) and a closing brief.</summary>
public sealed class CaseOutcomeTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly HashChainService _hasher = new();
    private readonly FixedClock _clock = new(new DateTimeOffset(2026, 10, 1, 9, 0, 0, TimeSpan.Zero));
    private readonly TestCurrentUser _user = new();

    public CaseOutcomeTests()
    {
        _connection = new SqliteConnection("Data Source=:memory:");
        _connection.Open();
        _user.RoleSet = [AppRole.IncidentCommander, AppRole.SysAdmin];
    }

    private DbContextOptions<AppDbContext> Options() => new DbContextOptionsBuilder<AppDbContext>()
        .UseSqlite(_connection)
        .AddInterceptors(new AuditChainInterceptor(_hasher, _user, _clock, new CaseChangeNotifier()))
        .Options;

    private AppDbContext NewContext()
    {
        var db = new AppDbContext(Options());
        db.Database.EnsureCreated();
        return db;
    }

    private CaseService Cases(AppDbContext db) => new(new TestDbContextFactory(Options()), _user, _clock,
        new CaseNumberGenerator(db), new CreateCaseValidator(), new NoOpCaseNotifications(),
        new IncidentManager.Application.StageGates.StageGateEvaluator(), new TestSlaTargets());

    private CaseOutcomeService Outcomes() => new(new TestDbContextFactory(Options()), _user, _clock);

    private async Task<(AppDbContext Db, CaseService Svc, Guid CaseId)> OpenCaseAsync()
    {
        var db = NewContext();
        await DevDataSeeder.SeedCaseOutcomesAsync(db, _clock);
        var svc = Cases(db);
        var c = await svc.CreateAsync(new CreateCaseRequest
        {
            DescriptiveName = "Takeover", Title = "Impossible-travel sign-in", Classification = Classification.Incident,
            Severity = Severity.High, Origin = CaseOrigin.InternalDetection, Summary = "XSIAM flagged an impossible-travel sign-in."
        });
        await svc.ReviseBriefAsync(c.Id, (await svc.GetDetailAsync(c.Id))!.Briefs.Single(b => b.IsCurrent).Id,
            "XSIAM flagged an impossible-travel sign-in.", "Probably MFA fatigue.", "- Tor sign-in at 08:51", "- Any payment requested?");
        _clock.UtcNow = _clock.UtcNow.AddHours(2);
        return (db, svc, c.Id);
    }

    [Fact]
    public async Task Closing_needs_an_active_outcome_and_both_parts_of_the_closing_brief()
    {
        var (db, svc, id) = await OpenCaseAsync();
        await using var _ = db;

        await svc.Invoking(s => s.ChangePhaseAsync(id, CasePhase.Closed, "done"))
            .Should().ThrowAsync<ArgumentException>().WithMessage("*outcome*");
        await svc.Invoking(s => s.ChangePhaseAsync(id, CasePhase.Closed, null, closing: new("NoSuchOutcome", "a", "b")))
            .Should().ThrowAsync<ArgumentException>();
        await svc.Invoking(s => s.ChangePhaseAsync(id, CasePhase.Closed, null, closing: new(CaseOutcomeCatalog.Confirmed, "a", " ")))
            .Should().ThrowAsync<ArgumentException>().WithMessage("*concluded*");
        await svc.Invoking(s => s.ChangePhaseAsync(id, CasePhase.Containment, null, closing: TestOutcomes.Closing()))
            .Should().ThrowAsync<ArgumentException>("an outcome belongs to a close");

        var archived = (await Outcomes().ListAllAsync()).Single(o => o.Key == CaseOutcomeCatalog.Inconclusive);
        await Outcomes().SetArchivedAsync(archived.Id, true);
        await svc.Invoking(s => s.ChangePhaseAsync(id, CasePhase.Closed, null,
                closing: new(CaseOutcomeCatalog.Inconclusive, "a", "b")))
            .Should().ThrowAsync<ArgumentException>().WithMessage("*isn't available*");

        (await svc.GetDetailAsync(id))!.Phase.Should().NotBe(CasePhase.Closed);
    }

    [Fact]
    public async Task Closing_records_the_outcome_and_the_closing_brief_and_reopening_clears_only_the_current_outcome()
    {
        var (db, svc, id) = await OpenCaseAsync();
        await using var _ = db;

        await svc.ChangePhaseAsync(id, CasePhase.Closed, null, closing: new(CaseOutcomeCatalog.Confirmed,
            "Credential phishing and MFA fatigue gave an attacker the session.",
            "Account takeover; no payment was made."));

        var c = (await svc.GetDetailAsync(id))!;
        c.OutcomeKey.Should().Be(CaseOutcomeCatalog.Confirmed);
        c.Summary.Should().Be("Credential phishing and MFA fatigue gave an attacker the session.");
        var brief = c.Briefs.Single(b => b.IsCurrent);
        brief.Version.Should().Be(3);
        brief.WorkingAssessment.Should().Be("Account takeover; no payment was made.");
        brief.Known.Should().Be("- Tor sign-in at 08:51", "Known carries over into the closing brief");
        brief.OpenQuestions.Should().Be("- Any payment requested?");
        var close = c.StatusChanges.Single(s => s.To == CasePhase.Closed);
        close.OutcomeKey.Should().Be(CaseOutcomeCatalog.Confirmed);
        close.Reason.Should().Be("Account takeover; no payment was made.", "the conclusion stands in for the reason");

        var milestone = CaseMilestones.Project(c, new MilestoneLabels(x => "", s => "", p => p.ToString(), m => ""))
            .Single(m => m.Key == $"phase:{close.Id}");
        milestone.Title.Should().EndWith("· Confirmed");
        // Written with the close, at the same instant: the closing brief isn't "out of date" because of it.
        BriefFreshness.Since(c, brief, new MilestoneLabels(x => "", s => "", p => p.ToString(), m => "")).Count.Should().Be(0);

        await svc.ReopenAsync(id, "New sign-in from the same Tor node");
        var reopened = (await svc.GetDetailAsync(id))!;
        reopened.OutcomeKey.Should().BeNull();
        reopened.StatusChanges.Single(s => s.To == CasePhase.Closed).OutcomeKey.Should().Be(CaseOutcomeCatalog.Confirmed,
            "the earlier close keeps its outcome on record");

        var chain = await db.AuditLog.OrderBy(a => a.Sequence).ToListAsync();
        _hasher.VerifyChain(chain).IsValid.Should().BeTrue();
    }

    [Fact]
    public async Task Changes_after_closure_are_counted_by_save_and_marked_but_not_prevented()
    {
        // HR-15
        var (db, svc, id) = await OpenCaseAsync();
        await using var _ = db;
        await svc.ChangePhaseAsync(id, CasePhase.Closed, null, closing: TestOutcomes.Closing());

        (await AfterClosure.QueryAsync(db, id))!.Count.Should().Be(0, "the close's own writes (brief, case row) don't count");

        // BUG-321: choosing the report's layout (saved when the final report is generated) isn't a change to the record.
        var profile = new IncidentManager.Domain.Entities.ReportProfile { Name = "Examiner pack", CreatedBy = "system", CreatedAtUtc = _clock.UtcNow };
        db.ReportProfiles.Add(profile);
        await db.SaveChangesAsync();
        _clock.UtcNow = _clock.UtcNow.AddMinutes(5);
        await svc.SetReportProfileAsync(id, profile.Id);
        (await AfterClosure.QueryAsync(db, id))!.Count.Should().Be(0);

        _clock.UtcNow = _clock.UtcNow.AddDays(2);
        await svc.AddTimelineEntryAsync(id, TimelineKind.Investigation, TimelineEntryType.Analysis, _clock.UtcNow.AddDays(-3),
            "Vendor confirmed no payment change was requested.", "AP");
        _clock.UtcNow = _clock.UtcNow.AddHours(1);
        await svc.ChangeSeverityAsync(id, Severity.Medium);

        var after = (await AfterClosure.QueryAsync(db, id))!;
        after.Count.Should().Be(2, "two saves, though each wrote more than one audit row");
        after.People.Should().ContainSingle();
        after.LastAtUtc.Should().Be(_clock.UtcNow);

        // WF-49: renumbering the closed case keeps the changes made under its earlier number.
        _clock.UtcNow = _clock.UtcNow.AddHours(1);
        await svc.RenumberAsync(id, "IR-2026-007");
        (await AfterClosure.QueryAsync(db, id))!.Count.Should().Be(3, "the two earlier saves and the renumber");

        var c = (await svc.GetDetailAsync(id))!;
        var entry = c.TimelineEntries.Single(e => e.Source == "AP");
        (entry.CreatedAtUtc > c.ClosureRecordedAtUtc).Should().BeTrue("the timeline marks it added after closure");

        // BUG-310: a brief revised after closure isn't the conclusion of record; the closing version stays it.
        _clock.UtcNow = _clock.UtcNow.AddMinutes(5);
        var current = (await svc.GetDetailAsync(id))!.Briefs.Single(b => b.IsCurrent).Id;
        await svc.ReviseBriefAsync(id, current, "What happened on the case.", "Rewritten later.", null, null);
        var revised = (await svc.GetDetailAsync(id))!;
        revised.ClosingBrief!.WorkingAssessment.Should().Be("What the team concluded.");
        revised.ClosingBrief.IsCurrent.Should().BeFalse();

        await svc.ReopenAsync(id, "More to check");
        (await AfterClosure.QueryAsync(db, id)).Should().BeNull("an open case has no closure to be after");
        (await svc.GetDetailAsync(id))!.ClosureRecordedAtUtc.Should().BeNull();
    }

    [Fact]
    public async Task A_close_out_started_from_an_older_brief_is_refused_rather_than_superseding_a_colleagues_newer_one()
    {
        var (db, svc, id) = await OpenCaseAsync();
        await using var _ = db;
        // Analyst A opens Close-out: the boxes start from the current brief (version 2).
        var prefilled = (await svc.GetDetailAsync(id))!.Briefs.Single(b => b.IsCurrent);
        // Analyst B saves a newer brief meanwhile.
        await svc.ReviseBriefAsync(id, prefilled.Id, "Session token replayed from a Tor exit node.",
            "Account takeover via token theft, not MFA fatigue.", prefilled.Known, prefilled.OpenQuestions);

        // A closes with the text the boxes started with.
        var stale = new CaseService.CaseClosing(CaseOutcomeCatalog.Confirmed, prefilled.Summary!, "Probably MFA fatigue.",
            ExpectedBriefId: prefilled.Id);
        await svc.Invoking(s => s.ChangePhaseAsync(id, CasePhase.Closed, null, closing: stale))
            .Should().ThrowAsync<StaleEditException>().WithMessage("*brief*changed*");

        var c = (await svc.GetDetailAsync(id))!;
        c.Phase.Should().NotBe(CasePhase.Closed);
        c.Briefs.Single(b => b.IsCurrent).WorkingAssessment.Should().Be("Account takeover via token theft, not MFA fatigue.",
            "the colleague's newer brief stays current");

        // Having seen it, A closes again from the now-current brief: that goes through.
        var current = c.Briefs.Single(b => b.IsCurrent);
        await svc.ChangePhaseAsync(id, CasePhase.Closed, null, closing: stale with { ExpectedBriefId = current.Id });
        (await svc.GetDetailAsync(id))!.Phase.Should().Be(CasePhase.Closed);
    }

    [Fact]
    public async Task A_close_out_keeping_the_summary_and_a_conclusion_a_colleague_has_since_revised_is_refused()
    {
        var (db, svc, id) = await OpenCaseAsync();
        await using var _ = db;
        var prefilled = (await svc.GetDetailAsync(id))!.Briefs.Single(b => b.IsCurrent);
        // B revises only the conclusion; A's boxes still hold the summary (unchanged) and the conclusion as it was.
        await svc.ReviseBriefAsync(id, prefilled.Id, prefilled.Summary!, "Account takeover via token theft.",
            prefilled.Known, prefilled.OpenQuestions);

        var stale = new CaseService.CaseClosing(CaseOutcomeCatalog.Confirmed, prefilled.Summary!, prefilled.WorkingAssessment!,
            ExpectedBriefId: prefilled.Id);
        await svc.Invoking(s => s.ChangePhaseAsync(id, CasePhase.Closed, null, closing: stale))
            .Should().ThrowAsync<StaleEditException>().WithMessage("*brief*changed*");

        var c = (await svc.GetDetailAsync(id))!;
        c.Phase.Should().NotBe(CasePhase.Closed);
        c.Briefs.Single(b => b.IsCurrent).WorkingAssessment.Should().Be("Account takeover via token theft.",
            "the stale conclusion doesn't replace the colleague's");
    }

    [Fact]
    public async Task A_close_out_from_the_current_brief_that_changes_only_the_conclusion_writes_it_and_keeps_the_summary()
    {
        var (db, svc, id) = await OpenCaseAsync();
        await using var _ = db;
        var prefilled = (await svc.GetDetailAsync(id))!.Briefs.Single(b => b.IsCurrent);

        await svc.ChangePhaseAsync(id, CasePhase.Closed, null, closing: new(CaseOutcomeCatalog.Confirmed, prefilled.Summary!,
            "Account takeover; no payment was made.", ExpectedBriefId: prefilled.Id));

        var c = (await svc.GetDetailAsync(id))!;
        c.Phase.Should().Be(CasePhase.Closed);
        var brief = c.Briefs.Single(b => b.IsCurrent);
        brief.Id.Should().NotBe(prefilled.Id, "the closing brief is a new version");
        brief.Version.Should().Be(prefilled.Version + 1);
        brief.Summary.Should().Be(prefilled.Summary);
        brief.WorkingAssessment.Should().Be("Account takeover; no payment was made.");
    }

    [Fact]
    public async Task A_close_out_started_with_no_brief_writes_the_closing_brief_when_there_still_is_none()
    {
        // A case without a current brief (the close-out's text then starts with no brief: Guid.Empty).
        var (db, svc, id) = await OpenCaseAsync();
        await using var _ = db;
        await using (var raw = NewContext())
            await raw.CaseBriefs.Where(b => b.CaseId == id).ExecuteDeleteAsync();
        (await svc.GetDetailAsync(id))!.Briefs.Should().BeEmpty();

        await svc.ChangePhaseAsync(id, CasePhase.Closed, null, closing: new(CaseOutcomeCatalog.Confirmed,
            "Credential phishing gave an attacker the session.", "Account takeover; no payment was made.", ExpectedBriefId: Guid.Empty));

        var c = (await svc.GetDetailAsync(id))!;
        c.Phase.Should().Be(CasePhase.Closed);
        var brief = c.Briefs.Single(b => b.IsCurrent);
        brief.Summary.Should().Be("Credential phishing gave an attacker the session.");
        brief.WorkingAssessment.Should().Be("Account takeover; no payment was made.");
    }

    [Fact]
    public async Task An_unchanged_closing_brief_does_not_add_a_version_and_the_list_filters_by_outcome()
    {
        var (db, svc, id) = await OpenCaseAsync();
        await using var _ = db;
        var other = (await svc.CreateAsync(new CreateCaseRequest
        {
            DescriptiveName = "Other", Title = "Other", Classification = Classification.AdverseEvent,
            Severity = Severity.Low, Origin = CaseOrigin.InternalDetection
        })).Id;

        await svc.ChangePhaseAsync(id, CasePhase.Closed, "Closed after review",
            closing: new(CaseOutcomeCatalog.FalsePositive, "XSIAM flagged an impossible-travel sign-in.", "Probably MFA fatigue."));

        (await svc.GetDetailAsync(id))!.Briefs.Should().HaveCount(2, "the brief already said this");
        var list = await svc.ListAsync(new CaseFilter { OutcomeKey = CaseOutcomeCatalog.FalsePositive });
        list.Items.Select(i => i.Id).Should().Equal(id);
        (await svc.ListAsync(new CaseFilter())).Items.Select(i => i.Id).Should().Contain(other).And.NotContain(id);
    }

    [Fact]
    public async Task Admins_can_add_relabel_and_archive_outcomes_but_not_lose_recorded_or_built_in_ones()
    {
        var (db, svc, id) = await OpenCaseAsync();
        await using var _ = db;
        var admin = Outcomes();
        var all = await admin.ListAllAsync();
        all.Select(o => o.Label).Should().Equal("Confirmed", "Policy violation", "Benign or expected", "False positive", "Inconclusive", "Duplicate");

        var rows = all.Select(o => new CaseOutcomeRow(o.Id, o.Key == CaseOutcomeCatalog.Confirmed ? "Confirmed activity" : o.Label, o.Description))
            .Append(new CaseOutcomeRow(null, "Insider misuse", "A person with access misused it."))
            .ToList();
        await admin.SaveAsync(rows);

        var insider = (await admin.ListAllAsync()).Single(o => o.Label == "Insider misuse");
        insider.Key.Should().Be("InsiderMisuse");
        await svc.ChangePhaseAsync(id, CasePhase.Closed, null, closing: new("InsiderMisuse", "What happened.", "Concluded."));
        (await admin.LabelsAsync())["Confirmed"].Should().Be("Confirmed activity");

        await admin.Invoking(a => a.DeleteAsync(insider.Id)).Should().ThrowAsync<InvalidOperationException>().WithMessage("*Archive it instead*");
        var builtIn = (await admin.ListAllAsync()).Single(o => o.Key == CaseOutcomeCatalog.Duplicate);
        await admin.Invoking(a => a.DeleteAsync(builtIn.Id)).Should().ThrowAsync<InvalidOperationException>();

        await admin.SaveAsync([new CaseOutcomeRow(null, "Unused", null)]);   // archives nothing; adds one
        var unused = (await admin.ListAllAsync()).Single(o => o.Label == "Unused");
        await admin.DeleteAsync(unused.Id);
        (await admin.ListAllAsync()).Should().NotContain(o => o.Label == "Unused");

        foreach (var o in (await admin.ListAllAsync()).Where(o => o.IsActive).Skip(1))
            await admin.SetArchivedAsync(o.Id, true);
        var last = (await admin.ListActiveAsync()).Single();
        await admin.Invoking(a => a.SetArchivedAsync(last.Id, true)).Should().ThrowAsync<InvalidOperationException>().WithMessage("*at least one*");
    }

    [Fact]
    public async Task A_new_outcome_never_gets_a_deleted_or_recorded_key(/* BUG-569 */)
    {
        var (db, _, id) = await OpenCaseAsync();
        await using var _ = db;
        var admin = Outcomes();
        await admin.SaveAsync([new CaseOutcomeRow(null, "Insider misuse", null)]);
        var first = (await admin.ListAllAsync()).Single(o => o.Label == "Insider misuse");
        await admin.DeleteAsync(first.Id);

        // A close that started using an outcome as it was deleted kept its key with no row (closes don't wait for admin
        // edits), and that delete is older than the audit trail.
        await using (var other = NewContext())
        {
            (await other.Cases.SingleAsync(c => c.Id == id)).OutcomeKey = "VendorError";
            await other.SaveChangesAsync();
        }

        await admin.SaveAsync([new CaseOutcomeRow(null, "Insider misuse", null), new CaseOutcomeRow(null, "Vendor error", null)]);
        var all = await admin.ListAllAsync();
        all.Single(o => o.Label == "Insider misuse").Key.Should().NotBe(first.Key, "that key was deleted");
        all.Single(o => o.Label == "Vendor error").Key.Should().NotBe("VendorError", "a case records that key, though no outcome has it");
    }

    public void Dispose() => _connection.Dispose();
}
