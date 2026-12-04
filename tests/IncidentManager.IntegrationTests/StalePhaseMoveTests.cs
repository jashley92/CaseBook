using AwesomeAssertions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Cases;
using IncidentManager.Application.Security;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Persistence;
using IncidentManager.Infrastructure.Persistence.Interceptors;
using IncidentManager.Infrastructure.Realtime;
using IncidentManager.Infrastructure.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>A phase sheet opened before a colleague moved the case applies against the phase it was opened on, not
/// the one the case has moved to: otherwise it moves the case backwards and can take back their "containment wasn't
/// needed" decision (BUG-229).</summary>
public sealed class StalePhaseMoveTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly HashChainService _hasher = new();
    private readonly FixedClock _clock = new(new DateTimeOffset(2026, 9, 16, 12, 0, 0, TimeSpan.Zero));
    private readonly TestCurrentUser _user = new();

    public StalePhaseMoveTests()
    {
        _connection = new SqliteConnection("Data Source=:memory:");
        _connection.Open();
        _user.RoleSet = [AppRole.SysAdmin];
    }

    private DbContextOptions<AppDbContext> Options() => new DbContextOptionsBuilder<AppDbContext>()
        .UseSqlite(_connection)
        .AddInterceptors(new AuditChainInterceptor(_hasher, _user, _clock, new CaseChangeNotifier()))
        .Options;

    private CaseService NewService()
    {
        var db = new AppDbContext(Options());
        db.Database.EnsureCreated();
        return new(new TestDbContextFactory(Options()), _user, _clock, new CaseNumberGenerator(db), new CreateCaseValidator(),
            new NoOpCaseNotifications(), new IncidentManager.Application.StageGates.StageGateEvaluator(), new TestSlaTargets());
    }

    private static CreateCaseRequest Req() => new()
    {
        DescriptiveName = "Phish",
        Title = "Credential phishing",
        Classification = Classification.AdverseEvent,
        Severity = Severity.Medium,
        Origin = CaseOrigin.InternalDetection
    };

    [Fact]
    public async Task A_move_picked_before_a_colleague_moved_the_case_is_refused_and_keeps_their_decision()
    {
        var svc = NewService();
        var created = await svc.CreateAsync(Req());
        await svc.ChangePhaseAsync(created.Id, CasePhase.Triage, null);
        _clock.UtcNow = _clock.UtcNow.AddHours(1);

        // Analyst A opens the sheet on Triage and picks Containment. Meanwhile B moves it to Eradication, saying
        // containment wasn't needed.
        await svc.ChangePhaseAsync(created.Id, CasePhase.Eradication, "Mail purged before anyone clicked",
            containment: new CaseService.ContainmentDecision(null, "Blocked at the gateway"));
        _clock.UtcNow = _clock.UtcNow.AddMinutes(5);

        await svc.Invoking(s => s.ChangePhaseAsync(created.Id, CasePhase.Containment, null, expectedFromPhase: CasePhase.Triage))
            .Should().ThrowAsync<StaleEditException>().WithMessage("*moved this case to Eradication*");

        var c = (await svc.GetDetailAsync(created.Id))!;
        c.Phase.Should().Be(CasePhase.Eradication);
        c.ContainmentNotNeededReason.Should().Be("Blocked at the gateway");
        c.ContainedAtUtc.Should().NotBeNull();
    }

    [Fact]
    public async Task A_move_from_the_phase_the_case_is_in_still_applies()
    {
        var svc = NewService();
        var created = await svc.CreateAsync(Req());
        await svc.ChangePhaseAsync(created.Id, CasePhase.Triage, null);
        _clock.UtcNow = _clock.UtcNow.AddHours(1);

        await svc.ChangePhaseAsync(created.Id, CasePhase.Containment, null, expectedFromPhase: CasePhase.Triage);

        (await svc.GetDetailAsync(created.Id))!.Phase.Should().Be(CasePhase.Containment);
    }

    public void Dispose() => _connection.Dispose();
}
