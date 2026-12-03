using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Access;
using IncidentManager.Application.Activity;
using IncidentManager.Application.Admin;
using IncidentManager.Application.Cases;
using IncidentManager.Application.Compliance;
using IncidentManager.Application.Dashboards;
using IncidentManager.Application.Search;
using IncidentManager.Application.Views;
using IncidentManager.Application.Work;
using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Access;
using IncidentManager.Infrastructure.Persistence;
using IncidentManager.Infrastructure.Persistence.Interceptors;
using IncidentManager.Infrastructure.Realtime;
using IncidentManager.Infrastructure.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using Xunit.Abstractions;

namespace IncidentManager.IntegrationTests.QueryBudget;

/// <summary>
/// CAP-46: the query budget. Each hot page (the Desk, opening a case, Find, the Cases list) runs its service calls as the
/// page does against a fixed seed (<see cref="Seed"/>) on in-memory SQLite and a fixed clock, and must make no more round
/// trips and saves, and write and read no more rows, than <c>Golden/query-budget.json</c> allows. Unlike a timing these
/// are the same on every run and machine, so a change that adds a query or a save per row, or reads a whole table to show
/// a page of it, fails here with the number that grew named. To accept a deliberate change, run with
/// <c>CASEBOOK_UPDATE_BUDGET=1</c> (it rewrites the file in the source folder), and commit the file with the change so a
/// reviewer sees the diff (docs/development/testing.md, "The query budget").
/// </summary>
public sealed class QueryBudgetTests(ITestOutputHelper output)
{
    /// <summary>A Monday, 14:00 UTC: tasks fall due either side of it.</summary>
    public static readonly DateTimeOffset At = new(2026, 10, 5, 14, 0, 0, TimeSpan.Zero);

    public const string UpdateVariable = "CASEBOOK_UPDATE_BUDGET";
    private const string File = "query-budget.json";

    /// <summary>What an operation cost: round trips, SaveChanges calls, rows written and rows read.</summary>
    public sealed record Usage(int RoundTrips, int Saves, int RowsWritten, int RowsRead);

    private static readonly (string Key, string Words, Func<Usage, int> Of)[] Metrics =
    [
        ("roundTrips", "round trips (commands sent)", u => u.RoundTrips),
        ("saves", "saves (SaveChanges calls)", u => u.Saves),
        ("rowsWritten", "rows written", u => u.RowsWritten),
        ("rowsRead", "rows read", u => u.RowsRead),
    ];

    [Fact]
    public async Task Hot_paths_stay_within_their_query_budget()
    {
        var clock = new FixedClock(At);
        var me = new TestCurrentUser { UserId = Seed.Other, DisplayName = "Analyst Two", RoleSet = [AppRole.Analyst] };
        var counter = new QueryCounter();
        using var database = TestDatabase.Open(TestDatabase.Sqlite,
            new AuditChainInterceptor(new HashChainService(), me, clock, new CaseChangeNotifier()), counter);
        var cases = await Seed.WriteAsync(database, clock);
        (me.UserId, me.DisplayName) = (Seed.Me, "Analyst One");   // a colleague wrote it all; the analyst reads it

        var measured = await MeasureAsync(database, counter, clock, me, cases);

        var table = new StringBuilder("| Operation | " + string.Join(" | ", Metrics.Select(m => m.Key)) + " |\n|---|"
            + string.Concat(Metrics.Select(_ => "---:|")) + "\n");
        foreach (var (name, u) in measured)
            table.Append(CultureInfo.InvariantCulture, $"| {name} | {string.Join(" | ", Metrics.Select(m => m.Of(u)))} |\n");
        output.WriteLine(table.ToString());

        if (Environment.GetEnvironmentVariable(UpdateVariable) == "1")
        {
            var source = Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Golden", File);
            System.IO.File.WriteAllText(source, Write(measured).ToJsonString(new JsonSerializerOptions { WriteIndented = true }).Replace("\r\n", "\n") + "\n");
            output.WriteLine($"Wrote {Path.GetFullPath(source)}: review the diff and commit it with the change.");
            return;
        }
        var budget = Read(JsonNode.Parse(System.IO.File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Golden", File)))!.AsObject());
        var (failures, notes) = Compare(budget, measured);
        foreach (var note in notes) output.WriteLine(note);
        if (failures.Count > 0) Assert.Fail(Explain(failures));
    }

    // Each page's reads as the page makes them when it opens, in a fixed order.
    private static async Task<SortedDictionary<string, Usage>> MeasureAsync(TestDatabase database, QueryCounter counter, FixedClock clock,
        TestCurrentUser me, IReadOnlyList<Guid> cases)
    {
        var measured = new SortedDictionary<string, Usage>(StringComparer.Ordinal);
        async Task Measure(string name, Func<Task> call)
        {
            counter.Reset();
            await call();
            measured[name] = new Usage(counter.RoundTrips, counter.Saves, counter.RowsWritten, counter.RowsRead);
        }

        var f = database.Factory();
        var users = new ListedUserDirectory();
        var rules = new NotificationRuleService(f, me, clock);
        var deadlines = new NotificationDeadlineService(f, new DeadlinesOff(), rules, clock);
        var caseService = new CaseService(f, me, clock, new CaseNumberGenerator(f.CreateAppDbContext()), new CreateCaseValidator(),
            new NoOpCaseNotifications(), new IncidentManager.Application.StageGates.StageGateEvaluator(), new TestSlaTargets());
        var shortcuts = new CaseShortcutService(f, me, clock);
        var feed = new ActivityFeedService(f, me, users, clock);
        var teams = new TeamService(f, me, clock);
        var access = new AccessLogService(f, new AllViews(), me, clock, new CapturingSecurityEventSink(), NullLogger<AccessLogService>.Instance);

        // The Desk (DeskPage): the desk, the pinned cases, and what others did lately on the caller's cases.
        await Measure("Desk", async () =>
        {
            await new DeskService(f, me, clock, new MyWorkService(f, me, clock), deadlines, new TestSlaTargets(),
                new IncidentManager.Application.Import.PendingImportQueue(f, me)).GetAsync();
            await shortcuts.PinnedAsync();
            await feed.RecentAsync(60, othersOnly: true);
        });

        // Opening a case (CaseWorkspace.ReloadWith): the case, its task results, the teams, when the caller last looked and
        // what changed since, the open recorded, the pin, and the deadlines. The first open, then the same case again.
        var open = cases[3];
        async Task OpenAsync()
        {
            var detail = await caseService.GetDetailAsync(open) ?? throw new InvalidOperationException("The seed's case is readable.");
            await caseService.GetTaskResultsAsync(open);
            await teams.ListAsync();
            if (await access.LastViewedAsync(open) is { } seen) await feed.ChangesSinceAsync(open, seen);
            await access.RecordCaseOpenAsync(open, detail.CaseNumber, detail.IsRestricted);
            await shortcuts.IsPinnedAsync(open);
            await deadlines.EvaluateAsync(open);
        }
        await Measure("Case.Open", OpenAsync);
        clock.UtcNow = At.AddHours(2);   // past the access log's coalescing window: a second visit
        await Measure("Case.Reopen", OpenAsync);
        clock.UtcNow = At;

        // Find (FindPage, the command bar): a word, a word in one kind, an indicator.
        var find = new FindService(f, me, users);
        await Measure("Find(word)", () => find.FindAsync("credential"));
        await Measure("Find(in:notes)", () => find.FindAsync("beacon in:notes"));
        await Measure("Find(indicator)", () => find.FindAsync("203.0.113.7"));

        // The Cases list (Cases.razor): the counts, outcomes, teams and views it opens with, then the first page.
        var dashboard = new DashboardService(f, me, clock, new TestSlaTargets(), new DeadlinesOff(), rules);
        var outcomes = new CaseOutcomeService(f, me, clock);
        var views = new SavedViewService(f, me, users, clock);
        await Measure("Cases.List", async () =>
        {
            await dashboard.GetAsync(includeExercises: false, withSlaHistory: false);
            await outcomes.ListAllAsync();
            await teams.ListAsync();
            await teams.MineAsync();
            await views.ListAsync();
            await caseService.ListAsync(new CaseFilter());
        });
        await Measure("Cases.List(closed too)", () => caseService.ListAsync(new CaseFilter { IncludeClosed = true }));
        await Measure("Cases.List(search)", () => caseService.ListAsync(new CaseFilter { Search = "credential", IncludeClosed = true }));
        await Measure("Cases.List(mine)", () => caseService.ListAsync(new CaseFilter { OnlyMine = true }));
        return measured;
    }

    /// <summary>How far a number may grow past its budget before the test fails: a tenth, and at least one round trip or
    /// save or ten rows, so a small deliberate change needn't touch the budget while anything that grows with the data does.</summary>
    public static int Allowance(string metric, int budget) =>
        Math.Max(metric is "roundTrips" or "saves" ? 1 : 10, (int)Math.Ceiling(budget * 0.1));

    /// <summary>What grew past its budget (failures), and what fell well below it (notes: the budget could be tightened).</summary>
    public static (List<string> Failures, List<string> Notes) Compare(IReadOnlyDictionary<string, Usage> budget, IReadOnlyDictionary<string, Usage> measured)
    {
        List<string> failures = [], notes = [];
        foreach (var (name, now) in measured)
        {
            if (!budget.TryGetValue(name, out var was))
            {
                failures.Add($"{name} is new: it has no budget.");
                continue;
            }
            foreach (var (key, words, of) in Metrics)
            {
                var (b, n) = (of(was), of(now));
                var allowed = b + Allowance(key, b);
                if (n > allowed)
                    failures.Add(string.Create(CultureInfo.InvariantCulture, $"{name}: {words} grew from {b:N0} to {n:N0} (allowed up to {allowed:N0})."));
                else if (n < b - Allowance(key, b))
                    notes.Add(string.Create(CultureInfo.InvariantCulture, $"{name}: {words} fell from {b:N0} to {n:N0}; the budget can be tightened."));
            }
        }
        failures.AddRange(budget.Keys.Except(measured.Keys).Select(name => $"{name} has a budget but is no longer measured."));
        return (failures, notes);
    }

    private static string Explain(List<string> failures) =>
        $"""
         The hot paths went over their query budget (tests/IncidentManager.IntegrationTests/Golden/{File}):
           {string.Join("\n  ", failures)}
         If the change is deliberate (a query that earns its place, data the page now needs), accept it with
           {UpdateVariable}=1 dotnet test tests/IncidentManager.IntegrationTests -c Release --filter "FullyQualifiedName~QueryBudgetTests"
         then commit the budget with the change and say why in the PR.
         """;

    private static Dictionary<string, Usage> Read(JsonObject file) =>
        file.Where(p => p.Key != "//").ToDictionary(p => p.Key, p =>
        {
            int Of(string key) => (int)p.Value![key]!;
            return new Usage(Of("roundTrips"), Of("saves"), Of("rowsWritten"), Of("rowsRead"));
        });

    private static JsonObject Write(SortedDictionary<string, Usage> measured)
    {
        var file = new JsonObject
        {
            ["//"] = $"CAP-46: the query budget of the hot paths, written by QueryBudgetTests with {UpdateVariable}=1. Review the diff; do not edit by hand.",
        };
        foreach (var (name, u) in measured)
        {
            var row = new JsonObject();
            foreach (var (key, _, of) in Metrics) row[key] = of(u);
            file[name] = row;
        }
        return file;
    }

    [Fact]
    public void A_budget_failure_names_the_number_that_grew_and_lets_a_small_change_through()
    {
        var budget = new Dictionary<string, Usage> { ["Desk"] = new(10, 0, 0, 300), ["Gone"] = new(1, 0, 0, 1) };
        var measured = new Dictionary<string, Usage> { ["Desk"] = new(11, 2, 5, 900), ["Fresh"] = new(1, 0, 0, 1) };

        var (failures, _) = Compare(budget, measured);

        failures.Should().BeEquivalentTo(
            "Desk: saves (SaveChanges calls) grew from 0 to 2 (allowed up to 1).",
            "Desk: rows read grew from 300 to 900 (allowed up to 330).",
            "Fresh is new: it has no budget.",
            "Gone has a budget but is no longer measured.");
        Compare(budget, new Dictionary<string, Usage> { ["Desk"] = new(3, 0, 0, 100), ["Gone"] = new(1, 0, 0, 1) }).Notes
            .Should().HaveCount(2, "round trips and rows read fell well below: the budget can be tightened");
    }

    private sealed class DeadlinesOff : INotificationDeadlineSettingsProvider
    {
        public NotificationDeadlineSettings Current => NotificationDeadlineSettings.Off;
    }

    private sealed class AllViews : IAccessLogPolicy
    {
        public AccessLogScope Scope => AccessLogScope.All;
        public TimeSpan CoalesceWindow => TimeSpan.FromMinutes(30);
        public bool ShouldLog(AccessType type, bool wasRestricted) => AccessLogRules.ShouldLog(Scope, type, wasRestricted);
    }
}
