using AwesomeAssertions;
using IncidentManager.Application.Cases;
using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Persistence;
using IncidentManager.Infrastructure.Persistence.Interceptors;
using IncidentManager.Infrastructure.Realtime;
using IncidentManager.Infrastructure.Reporting;
using IncidentManager.Infrastructure.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>
/// A promote sheet opened before a colleague's escalation: A opens Reclassify on an Adverse Event (it starts on
/// Incident), B escalates the case to Breach meanwhile, and A's Apply must not quietly lower Breach to Incident.
/// </summary>
public sealed class ReclassifyStaleSheetTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly HashChainService _hasher = new();
    private readonly FixedClock _clock = new(new DateTimeOffset(2026, 10, 1, 9, 0, 0, TimeSpan.Zero));
    private readonly TestCurrentUser _user = new() { RoleSet = [AppRole.IncidentCommander, AppRole.SysAdmin] };

    public ReclassifyStaleSheetTests()
    {
        _connection = new SqliteConnection("Data Source=:memory:");
        _connection.Open();
        using var db = new AppDbContext(Options());
        db.Database.EnsureCreated();
    }

    private DbContextOptions<AppDbContext> Options() => new DbContextOptionsBuilder<AppDbContext>()
        .UseSqlite(_connection)
        .AddInterceptors(new AuditChainInterceptor(_hasher, _user, _clock, new CaseChangeNotifier()))
        .Options;

    private CaseService Cases()
    {
        var db = new AppDbContext(Options());
        return new CaseService(new TestDbContextFactory(Options()), _user, _clock, new CaseNumberGenerator(db),
            new CreateCaseValidator(), new NoOpCaseNotifications(), new IncidentManager.Application.StageGates.StageGateEvaluator(),
            new TestSlaTargets());
    }

    private async Task<Case> OpenAsync(CaseService svc, Classification? cls) =>
        await svc.CreateAsync(new CreateCaseRequest
        {
            DescriptiveName = "Takeover", Title = "Impossible-travel sign-in", Classification = cls,
            Severity = Severity.High, Origin = CaseOrigin.InternalDetection, Summary = "Impossible-travel sign-in flagged."
        });

    private async Task<Classification?> ClassOf(Guid id)
    {
        await using var db = new AppDbContext(Options());
        return (await db.Cases.SingleAsync(c => c.Id == id)).Classification;
    }

    [Fact]
    public async Task A_sheet_opened_before_a_colleagues_escalation_does_not_lower_the_case()
    {
        var svc = Cases();
        var c = await OpenAsync(svc, Classification.AdverseEvent);
        var opened = new ExpectedClassification(Classification.AdverseEvent);   // A's sheet opens here, aimed at Incident

        await svc.ReclassifyAsync(c.Id, Classification.Breach, "Customer data left the estate");   // B escalates

        var apply = () => svc.ReclassifyAsync(c.Id, Classification.Incident, "Confirmed compromise", expectedFrom: opened);
        await apply.Should().ThrowAsync<StaleEditException>();
        (await ClassOf(c.Id)).Should().Be(Classification.Breach, "B's escalation stands");
    }

    [Fact]
    public async Task A_complex_event_sheet_is_refused_once_a_colleague_put_the_case_on_the_ladder()
    {
        var svc = Cases();
        var c = await OpenAsync(svc, null);
        var opened = new ExpectedClassification(null);

        await svc.ReclassifyAsync(c.Id, Classification.Breach, "Customer data left the estate");

        var apply = () => svc.ReclassifyAsync(c.Id, Classification.AdverseEvent, "Confirmed adverse event", expectedFrom: opened);
        await apply.Should().ThrowAsync<StaleEditException>();
        (await ClassOf(c.Id)).Should().Be(Classification.Breach);
    }

    [Fact]
    public async Task A_sheet_on_the_class_the_case_still_has_applies_and_lowering_on_purpose_still_works()
    {
        var svc = Cases();
        var c = await OpenAsync(svc, Classification.Breach);

        await svc.ReclassifyAsync(c.Id, Classification.Incident, "No customer data after all",
            expectedFrom: new ExpectedClassification(Classification.Breach));

        (await ClassOf(c.Id)).Should().Be(Classification.Incident);
    }

    [Fact]
    public async Task The_refusal_names_the_class_the_case_has_now_and_stamps_it_for_the_retry()
    {
        var svc = Cases();
        var adverse = await OpenAsync(svc, Classification.AdverseEvent);
        var intake = await OpenAsync(svc, null);
        var openedOnIncident = new ExpectedClassification(Classification.Incident);

        var onAdverse = await FluentActions.Awaiting(() => svc.ReclassifyAsync(adverse.Id, Classification.Breach, "Data left",
            expectedFrom: openedOnIncident)).Should().ThrowAsync<StaleEditException>();
        onAdverse.Which.Message.Should().Contain("Adverse Event");
        onAdverse.Which.CurrentStamp.Should().Be(nameof(Classification.AdverseEvent));

        var onIntake = await FluentActions.Awaiting(() => svc.ReclassifyAsync(intake.Id, Classification.Breach, "Data left",
            expectedFrom: openedOnIncident)).Should().ThrowAsync<StaleEditException>();
        onIntake.Which.Message.Should().Contain("Complex Event");
        onIntake.Which.CurrentStamp.Should().BeEmpty("a case not yet on the ladder stamps as no class");
    }

    public void Dispose() => _connection.Dispose();
}
