using System.Data.Common;
using System.Globalization;
using AwesomeAssertions;
using IncidentManager.Application.Admin;
using IncidentManager.Application.Ops;
using IncidentManager.Application.Security;
using IncidentManager.Infrastructure.Persistence.Interceptors;
using IncidentManager.Web.Ops;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>
/// CAP-45: Diagnostics' "How fast it's been" reads <see cref="PerformanceMonitor"/>: counts and percentiles since start-up
/// from log-scaled histograms, names kept apart up to a limit, the last slow ones. A slow command is logged under its own
/// event id with its text and never a parameter's value; a slow request by its route, never its path or query; a page by
/// its path without its query or ids.
/// </summary>
public sealed class PerformanceMonitorTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 3, 9, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Percentiles_count_everything_since_start_up_and_the_busiest_names_come_first()
    {
        var monitor = new PerformanceMonitor(new FixedClock(Start));
        monitor.Summary(TimedKind.Request).Should().BeEmpty("nothing timed yet");
        for (var i = 0; i < 90; i++) monitor.Record(TimedKind.Request, "/desk", 10);
        for (var i = 0; i < 10; i++) monitor.Record(TimedKind.Request, "/desk", 1000);
        monitor.Record(TimedKind.Request, "/find", 200);

        var rows = monitor.Summary(TimedKind.Request);
        rows.Select(r => r.Name).Should().Equal(PerformanceMonitor.All, "/desk", "/find");
        rows[0].Count.Should().Be(101);
        var desk = rows[1];
        desk.Count.Should().Be(100);
        desk.P50Ms.Should().BeInRange(10, 10 * Math.Sqrt(2), "the bin's upper edge, within a factor of √2");
        desk.P95Ms.Should().BeInRange(1000 / Math.Sqrt(2), 1000);
        desk.MaxMs.Should().Be(1000);
        monitor.Summary(TimedKind.DbCommand).Should().BeEmpty("each kind apart");
        monitor.SinceUtc.Should().Be(Start);
    }

    [Fact]
    public void Names_past_the_limit_go_under_other_and_the_slow_list_keeps_the_newest()
    {
        var monitor = new PerformanceMonitor(new FixedClock(Start));
        for (var i = 0; i < PerformanceMonitor.MaxNames + 30; i++) monitor.Record(TimedKind.PageEvent, $"/page{i}", 1);
        var rows = monitor.Summary(TimedKind.PageEvent, take: 1000);
        rows.Count.Should().Be(PerformanceMonitor.MaxNames + 2, "every name kept apart, (other), and all of them");
        rows.Single(r => r.Name == PerformanceMonitor.Other).Count.Should().Be(30);

        for (var i = 0; i < PerformanceMonitor.MaxSlow + 5; i++) monitor.Slow(TimedKind.DbCommand, i, $"SELECT {i}");
        monitor.SlowOnes(TimedKind.DbCommand).Should().HaveCount(PerformanceMonitor.MaxSlow);
        monitor.SlowOnes(TimedKind.DbCommand)[0].What.Should().Be($"SELECT {PerformanceMonitor.MaxSlow + 4}");
        monitor.SlowOnes(TimedKind.Request).Should().BeEmpty();
    }

    [Fact]
    public void A_slow_command_is_logged_under_its_event_id_with_its_text_and_never_a_value()
    {
        var monitor = new PerformanceMonitor(new FixedClock(Start));
        var options = new TestOptionsMonitor<PerformanceOptions>(new PerformanceOptions());
        var log = new ListLogger<SlowCommandInterceptor>();
        var interceptor = new SlowCommandInterceptor(monitor, options, log);
        using var connection = new SqliteConnection("Data Source=:memory:");
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT \"Id\" FROM \"Cases\" WHERE \"Title\" LIKE @p0 AND \"Summary\" <> 'acme-payroll.example' AND \"Code\" = N'x''y'";
        command.Parameters.AddWithValue("@p0", "%jdoe@contoso.example%");

        interceptor.NonQueryExecuted(command, Executed(connection, command, TimeSpan.FromMilliseconds(80)), 0);
        log.Entries.Should().BeEmpty("under the threshold");
        interceptor.NonQueryExecuted(command, Executed(connection, command, TimeSpan.FromMilliseconds(1500)), 0);

        var entry = log.Entries.Should().ContainSingle().Subject;
        (entry.Level, entry.Id.Id).Should().Be((LogLevel.Warning, SecurityEventIds.SlowDatabaseCommand));
        entry.Message.Should().Contain("500 ms").And.Contain("LIKE @p0").And.Contain("<> '…'").And.Contain("= '…'")
            .And.NotContain("jdoe").And.NotContain("acme-payroll").And.NotContain("x''y");
        monitor.SlowOnes(TimedKind.DbCommand).Should().ContainSingle().Which.What.Should().NotContain("jdoe").And.NotContain("acme");
        monitor.Summary(TimedKind.DbCommand).Single().Count.Should().Be(2, "every command is timed");

        options.CurrentValue = new PerformanceOptions { SlowSqlMs = 0 };
        interceptor.NonQueryExecuted(command, Executed(connection, command, TimeSpan.FromSeconds(30)), 0);
        log.Entries.Should().HaveCount(1, "0 turns the warning off");
        monitor.Summary(TimedKind.DbCommand).Single().Count.Should().Be(3, "but it's still timed");
    }

    [Fact]
    public async Task Every_kind_of_command_is_timed_reads_and_scalars_sync_and_async()
    {
        var monitor = new PerformanceMonitor(new FixedClock(Start));
        var log = new ListLogger<SlowCommandInterceptor>();
        var interceptor = new SlowCommandInterceptor(monitor, new TestOptionsMonitor<PerformanceOptions>(new PerformanceOptions()), log);
        using var connection = new SqliteConnection("Data Source=:memory:");
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1";
        var slow = Executed(connection, command, TimeSpan.FromSeconds(2));

        interceptor.ReaderExecuted(command, slow, null!).Should().BeNull("the result passes through");
        (await interceptor.ReaderExecutedAsync(command, slow, null!)).Should().BeNull();
        interceptor.ScalarExecuted(command, slow, 7).Should().Be(7);
        (await interceptor.ScalarExecutedAsync(command, slow, 8)).Should().Be(8);
        (await interceptor.NonQueryExecutedAsync(command, slow, 3)).Should().Be(3);

        monitor.Summary(TimedKind.DbCommand).Single().Count.Should().Be(5);
        log.Entries.Should().HaveCount(5).And.OnlyContain(e => e.Id.Id == SecurityEventIds.SlowDatabaseCommand);
    }

    [Fact]
    public async Task A_slow_request_is_logged_by_its_route_and_never_its_path_or_query()
    {
        var monitor = new PerformanceMonitor(new FixedClock(Start));
        var log = new ListLogger<RequestTimingMiddleware>();
        var middleware = new RequestTimingMiddleware(async ctx =>
        {
            ctx.SetEndpoint(new RouteEndpoint(_ => Task.CompletedTask, RoutePatternFactory.Parse("cases/{Number}"), 0, null, "case by number"));
            await Task.Delay(30);
        }, monitor, new TestOptionsMonitor<PerformanceOptions>(new PerformanceOptions { SlowPageMs = 1 }), log);
        var http = new DefaultHttpContext();
        http.Request.Method = "GET";
        http.Request.Path = "/cases/2026-07_PayrollTakeover";
        http.Request.QueryString = new QueryString("?q=jdoe");

        await middleware.InvokeAsync(http);

        var entry = log.Entries.Should().ContainSingle().Subject;
        entry.Id.Id.Should().Be(SecurityEventIds.SlowRequest);
        entry.Message.Should().Contain("GET /cases/{Number}").And.NotContain("Payroll").And.NotContain("jdoe");
        monitor.Summary(TimedKind.Request).Select(r => r.Name).Should().Equal(PerformanceMonitor.All, "/cases/{Number}");

        var circuit = new DefaultHttpContext();
        circuit.Request.Path = "/_blazor";
        await middleware.InvokeAsync(circuit);
        monitor.Summary(TimedKind.Request)[0].Count.Should().Be(1, "the circuit's connection lasts as long as the page and isn't timed");
    }

    [Theory]
    [InlineData("/cases/new", "cases/new", 30, 1, true, "GET /cases/new")]                 // over the threshold: logged by its route
    [InlineData("/cases/new", "cases/new", 0, 60_000, false, null)]                        // quick: timed, not logged
    [InlineData("/cases/new", "cases/new", 30, 0, false, null)]                            // 0 turns the warning off
    [InlineData("/css/app.css", null, 30, 1, true, "GET (static file)")]                   // no endpoint, a file
    [InlineData("/no-such-page", null, 30, 1, true, "GET (no route)")]                      // no endpoint, no file
    public async Task A_request_is_timed_by_its_route_and_logged_only_over_the_threshold(string path, string? route, int delayMs,
        int thresholdMs, bool logged, string? what)
    {
        var monitor = new PerformanceMonitor(new FixedClock(Start));
        var log = new ListLogger<RequestTimingMiddleware>();
        var options = new TestOptionsMonitor<PerformanceOptions>(new PerformanceOptions { SlowPageMs = thresholdMs });
        var middleware = new RequestTimingMiddleware(async ctx =>
        {
            if (route is not null)
                ctx.SetEndpoint(new RouteEndpoint(_ => Task.CompletedTask, RoutePatternFactory.Parse(route), 0, null, route));
            if (delayMs > 0) await Task.Delay(delayMs);
        }, monitor, options, log);
        var http = new DefaultHttpContext();
        http.Request.Method = "GET";
        http.Request.Path = path;

        await middleware.InvokeAsync(http);

        monitor.Summary(TimedKind.Request)[0].Count.Should().Be(1, "every request is timed");
        if (logged)
        {
            log.Entries.Should().ContainSingle().Which.Id.Id.Should().Be(SecurityEventIds.SlowRequest);
            monitor.SlowOnes(TimedKind.Request).Should().ContainSingle().Which.What.Should().Be(what);
        }
        else
        {
            log.Entries.Should().BeEmpty();
            monitor.SlowOnes(TimedKind.Request).Should().BeEmpty();
        }
    }

    [Fact]
    public async Task A_request_that_throws_is_still_timed()
    {
        var monitor = new PerformanceMonitor(new FixedClock(Start));
        var middleware = new RequestTimingMiddleware(_ => throw new InvalidOperationException("boom"), monitor,
            new TestOptionsMonitor<PerformanceOptions>(new PerformanceOptions()), new ListLogger<RequestTimingMiddleware>());
        var http = new DefaultHttpContext();
        http.Request.Path = "/desk";

        await ((Func<Task>)(() => middleware.InvokeAsync(http))).Should().ThrowAsync<InvalidOperationException>();
        monitor.Summary(TimedKind.Request)[0].Count.Should().Be(1);
    }

    [Fact]
    public async Task A_page_event_is_timed_by_its_page_and_a_slow_one_logged_without_its_query_or_ids()
    {
        var monitor = new PerformanceMonitor(new FixedClock(Start));
        var log = new ListLogger<PageTimingCircuitHandler>();
        var options = new TestOptionsMonitor<PerformanceOptions>(new PerformanceOptions { SlowPageMs = 1 });
        var nav = new TestNavigation("https://casebook.contoso.example/", "https://casebook.contoso.example/cases/2026-07_Payroll?tab=notes");
        var handler = new PageTimingCircuitHandler(monitor, nav, options, log);
        var slow = handler.CreateInboundActivityHandler(async _ => await Task.Delay(30));

        await slow(null!);

        var entry = log.Entries.Should().ContainSingle().Subject;
        entry.Id.Id.Should().Be(SecurityEventIds.SlowPageEvent);
        entry.Message.Should().Contain("/cases/{id}").And.NotContain("Payroll").And.NotContain("notes");
        monitor.SlowOnes(TimedKind.PageEvent).Should().ContainSingle().Which.What.Should().Be("/cases/{id}");

        // Another event on the same page reuses its name; after a navigation the new page is named.
        options.CurrentValue = new PerformanceOptions { SlowPageMs = 0 };
        await slow(null!);
        nav.GoTo("https://casebook.contoso.example/find?q=jdoe");
        await handler.CreateInboundActivityHandler(_ => Task.CompletedTask)(null!);
        log.Entries.Should().HaveCount(1, "0 turns the warning off");
        monitor.Summary(TimedKind.PageEvent).Select(r => (r.Name, r.Count)).Should().Equal((PerformanceMonitor.All, 3L), ("/cases/{id}", 2L), ("/find", 1L));
    }

    [Fact]
    public async Task A_page_event_before_the_circuit_knows_its_address_is_starting_and_one_that_throws_is_still_timed()
    {
        var monitor = new PerformanceMonitor(new FixedClock(Start));
        var handler = new PageTimingCircuitHandler(monitor, new TestNavigation(null, null),
            new TestOptionsMonitor<PerformanceOptions>(new PerformanceOptions()), new ListLogger<PageTimingCircuitHandler>());

        await handler.CreateInboundActivityHandler(_ => Task.CompletedTask)(null!);
        await ((Func<Task>)(() => handler.CreateInboundActivityHandler(_ => throw new InvalidOperationException("boom"))(null!)))
            .Should().ThrowAsync<InvalidOperationException>();

        monitor.Summary(TimedKind.PageEvent).Select(r => (r.Name, r.Count)).Should().Equal((PerformanceMonitor.All, 2L), ("(starting)", 2L));
    }

    [Fact]
    public void A_negative_or_missing_duration_counts_as_zero()
    {
        var monitor = new PerformanceMonitor(new FixedClock(Start));
        monitor.Record(TimedKind.DbCommand, null, -5);
        monitor.Record(TimedKind.DbCommand, null, double.NaN);
        var all = monitor.Summary(TimedKind.DbCommand).Single();
        (all.Count, all.MaxMs, all.P95Ms).Should().Be((2L, 0d, 0d));
    }

    /// <summary>A NavigationManager a test points at an address, or leaves uninitialized (as a circuit is before it starts).</summary>
    private sealed class TestNavigation : NavigationManager
    {
        public TestNavigation(string? baseUri, string? uri)
        {
            if (baseUri is not null) Initialize(baseUri, uri!);
        }

        public void GoTo(string uri) => Uri = uri;

        protected override void NavigateToCore(string uri, bool forceLoad) => Uri = ToAbsoluteUri(uri).ToString();
    }

    [Theory]
    [InlineData("find?q=evil.example.net", "/find")]
    [InlineData("cases/6f1c2a8e-1d7b-4a43-9a7e-0b7f0d1c2e3f", "/cases/{id}")]
    [InlineData("cases/2026-07_Takeover#timeline", "/cases/{id}")]
    [InlineData("admin/settings/diagnostics", "/admin/settings/diagnostics")]
    [InlineData("", "/")]
    public void A_page_is_named_without_its_query_or_ids(string relative, string page) =>
        PageTimingCircuitHandler.PageOf(relative).Should().Be(page);

    [Fact]
    public void The_thresholds_are_admin_settings_whose_defaults_match_the_code()
    {
        SettingsCatalog.ByKey["Diagnostics:SlowSqlMs"].Default.Should().Be(PerformanceOptions.DefaultSlowSqlMs.ToString(CultureInfo.InvariantCulture));
        SettingsCatalog.ByKey["Diagnostics:SlowPageMs"].Default.Should().Be(PerformanceOptions.DefaultSlowPageMs.ToString(CultureInfo.InvariantCulture));
        SettingsCatalog.EffectOf("Diagnostics:SlowSqlMs").Should().Be(SettingEffect.Immediate);
    }

    private static CommandExecutedEventData Executed(DbConnection connection, DbCommand command, TimeSpan duration) =>
        new(null!, (_, _) => "", connection, command, command.CommandText, null, DbCommandMethod.ExecuteNonQuery, Guid.NewGuid(), Guid.NewGuid(), 0,
            false, false, Start, duration, CommandSource.Unknown);

    private sealed class ListLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, EventId Id, string Message)> Entries { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, eventId, formatter(state, exception)));
    }
}
