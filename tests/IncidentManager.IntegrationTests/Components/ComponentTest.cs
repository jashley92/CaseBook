using Bunit;
using Bunit.TestDoubles;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Admin;
using IncidentManager.Application.Cases;
using IncidentManager.Application.Compliance;
using IncidentManager.Application.Content;
using IncidentManager.Application.Lessons;
using IncidentManager.Application.Security;
using IncidentManager.Application.Sla;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Persistence;
using IncidentManager.Infrastructure.Persistence.Interceptors;
using IncidentManager.Infrastructure.Realtime;
using IncidentManager.Infrastructure.Security;
using IncidentManager.Infrastructure.Severities;
using IncidentManager.Web.Services;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IncidentManager.IntegrationTests.Components;

/// <summary>
/// The base for a Razor component test (bUnit). It registers what components commonly inject, so a test is
/// <c>Render&lt;T&gt;(p =&gt; p.Add(...))</c>, a click or a keystroke, and an assertion:
/// <list type="bullet">
/// <item><see cref="ToastService"/>, <see cref="TimeDisplay"/> (UTC), <see cref="UnsavedEdits"/>, <see cref="IClock"/>
/// (<see cref="Clock"/>), <see cref="ICurrentUser"/> (<see cref="User"/>, a SysAdmin), <see cref="IUserDirectory"/>,
/// <see cref="ISeverityLabels"/>, <see cref="IMarkdownService"/>, <see cref="ISlaTargetsProvider"/>, the organization's
/// time zone (UTC) and an empty
/// <see cref="IConfiguration"/>;</item>
/// <item>bUnit's own <c>NavigationManager</c> (<c>Services.GetRequiredService&lt;BunitNavigationManager&gt;()</c> to
/// read where a click went) and <c>IJSRuntime</c> in loose mode (every call answers the default; set up a reply with
/// <c>JSInterop.Setup</c> when a component reads one);</item>
/// <item>a signed-in user who meets every policy in <see cref="Policies"/>, so <c>AuthorizeView</c> shows its
/// content (narrow it with <see cref="Auth"/>);</item>
/// <item><see cref="CaseListMemory"/>, and the real <see cref="CaseService"/>, <c>CaseImportService</c>,
/// <see cref="TeamService"/>, <see cref="NotificationDeadlineService"/>, <see cref="LessonsService"/> and
/// <see cref="NotificationRuleService"/> over an in-memory SQLite database, opened the first time one of them is
/// asked for. Interceptors in <see cref="Interceptors"/> (added before then) go on every context, which is how a
/// test makes one read slow (<see cref="GatedReadInterceptor"/>).</item>
/// </list>
/// To fake a service instead, register yours in the test's constructor: the last registration wins. Do it before the
/// first <c>Render</c> or <see cref="Cases"/>; bUnit locks the services once one has been resolved.
/// </summary>
public abstract class ComponentTest : BunitContext
{
    private SqliteConnection? _connection;
    private AppDbContext? _numbering;

    /// <summary>The time every service sees.</summary>
    protected FixedClock Clock { get; } = new(new DateTimeOffset(2026, 9, 20, 12, 0, 0, TimeSpan.Zero));

    /// <summary>The signed-in user, for the services (a SysAdmin, so every case is visible and editable).</summary>
    protected TestCurrentUser User { get; } = new() { UserId = "analyst1", RoleSet = [AppRole.SysAdmin] };

    /// <summary>The page's toasts, to check what a component told the user.</summary>
    protected ToastService Toasts { get; } = new();

    /// <summary>The user as <c>AuthorizeView</c> and <c>[Authorize]</c> see it.</summary>
    protected BunitAuthorizationContext Auth { get; }

    /// <summary>Interceptors for the database's contexts; add before the first service that uses it is resolved.</summary>
    protected List<IInterceptor> Interceptors { get; } = [];

    protected ComponentTest()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        Auth = AddAuthorization();
        Auth.SetAuthorized(User.UserId);
        Auth.SetPolicies(typeof(Policies).GetFields().Where(f => f.IsLiteral).Select(f => (string)f.GetRawConstantValue()!).ToArray());

        var config = new ConfigurationBuilder().Build();
        Services.AddSingleton<IConfiguration>(config);
        Services.AddSingleton<IClock>(Clock);
        Services.AddSingleton<ICurrentUser>(User);
        Services.AddSingleton(Toasts);
        Services.AddSingleton(new TimeDisplay());
        Services.AddSingleton<UnsavedEdits>();
        Services.AddSingleton<IUserDirectory>(new ListedUserDirectory(ListedUserDirectory.User(User.UserId, "SysAdmin")));
        Services.AddSingleton<ISeverityLabels>(new ConfigurationSeverityLabels(config));
        Services.AddSingleton<IMarkdownService, MarkdownService>();
        Services.AddSingleton<ISlaTargetsProvider>(new TestSlaTargets());
        Services.AddSingleton<IOrganizationTimeZone>(new UtcOrganization());

        // The database-backed services: the database opens when the first of them is asked for.
        Services.AddSingleton<IAppDbContextFactory>(_ => new TestDbContextFactory(Options()));
        Services.AddSingleton(sp => new CaseService(sp.GetRequiredService<IAppDbContextFactory>(), User, Clock,
            new CaseNumberGenerator(_numbering ??= new AppDbContext(Options())), new CreateCaseValidator(),
            new NoOpCaseNotifications(), new IncidentManager.Application.StageGates.StageGateEvaluator(), new TestSlaTargets()));
        Services.AddSingleton(sp => new NotificationRuleService(sp.GetRequiredService<IAppDbContextFactory>(), User, Clock));
        Services.AddSingleton(sp => new NotificationDeadlineService(sp.GetRequiredService<IAppDbContextFactory>(),
            new DeadlinesOff(), sp.GetRequiredService<NotificationRuleService>(), Clock));
        Services.AddSingleton(sp => new IncidentManager.Application.Import.CaseImportService(
            sp.GetRequiredService<IAppDbContextFactory>(), User, Clock, sp.GetRequiredService<CaseService>()));
        Services.AddSingleton(sp => new TeamService(sp.GetRequiredService<IAppDbContextFactory>(), User, Clock));
        Services.AddSingleton<CaseListMemory>();
        Services.AddSingleton(sp => new LessonsService(sp.GetRequiredService<IAppDbContextFactory>(), User, Clock,
            sp.GetRequiredService<IUserDirectory>()));
    }

    /// <summary>The case service the components use, for a test to set up its cases.</summary>
    protected CaseService Cases => Services.GetRequiredService<CaseService>();

    /// <summary>Creates a case through the real service and hands back what the case page would pass a tab.</summary>
    protected async Task<IncidentManager.Domain.Entities.Case> CreateCaseAsync(string title)
    {
        var created = await Cases.CreateAsync(new CreateCaseRequest
        {
            DescriptiveName = title,
            Title = title,
            Classification = Classification.Incident,
            Severity = Severity.Medium,
            Origin = CaseOrigin.InternalDetection,
        });
        return (await Cases.GetDetailAsync(created.Id))!;
    }

    private DbContextOptions<AppDbContext> Options()
    {
        if (_connection is null)
        {
            _connection = new SqliteConnection("Data Source=:memory:");
            _connection.Open();
            using var db = new AppDbContext(Build());
            db.Database.EnsureCreated();
        }
        return Build();

        DbContextOptions<AppDbContext> Build() => new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .AddInterceptors(new AuditChainInterceptor(new HashChainService(), User, Clock, new CaseChangeNotifier()))
            .AddInterceptors(Interceptors)
            .Options;
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (!disposing) return;
        _numbering?.Dispose();
        _connection?.Dispose();
    }

    private sealed class UtcOrganization : IOrganizationTimeZone
    {
        public TimeZoneInfo Current => TimeZoneInfo.Utc;
    }

    private sealed class DeadlinesOff : INotificationDeadlineSettingsProvider
    {
        public NotificationDeadlineSettings Current => NotificationDeadlineSettings.Off;
    }
}
