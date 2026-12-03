using System.Text.Json;
using AwesomeAssertions;
using IncidentManager.Infrastructure.Storage;
using IncidentManager.Web.BackgroundJobs;
using IncidentManager.Web.Realtime;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>
/// activity.json: the count of open pages the app writes for Upgrade-CaseBook.ps1, which warns before it stops the site.
/// </summary>
public sealed class ActivityFileTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "casebook-activity-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    private sealed class Monitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private sealed class Env(string root) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Production";
        public string ApplicationName { get; set; } = "CaseBook";
        public string ContentRootPath { get; set; } = root;
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }

    private ActivityFileHostedService Service(CircuitTransportCounts counts, string rootPath) => new(counts,
        new Monitor<ReportOutputOptions>(new ReportOutputOptions { RootPath = rootPath }), new Env(_root),
        new FixedClock(new DateTimeOffset(2026, 12, 3, 9, 0, 0, TimeSpan.Zero)), NullLogger<ActivityFileHostedService>.Instance);

    [Fact]
    public void It_writes_when_and_how_many_pages_are_open_and_nothing_else()
    {
        Directory.CreateDirectory(Path.Combine(_root, "report-output"));
        var counts = new CircuitTransportCounts(new FixedClock(DateTimeOffset.UnixEpoch));
        counts.CircuitOpened(); counts.CircuitOpened(); counts.CircuitOpened(); counts.CircuitClosed();

        Service(counts, "report-output").Write();   // relative: under the site, as the script resolves it

        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(_root, "report-output", ActivityFileHostedService.FileName)));
        doc.RootElement.EnumerateObject().Select(p => p.Name).Should().Equal("atUtc", "openPages");
        doc.RootElement.GetProperty("openPages").GetInt64().Should().Be(2);
        doc.RootElement.GetProperty("atUtc").GetDateTimeOffset().Should().Be(new DateTimeOffset(2026, 12, 3, 9, 0, 0, TimeSpan.Zero));
    }

    [Fact]
    public void A_missing_folder_is_skipped_and_a_count_never_goes_below_zero()
    {
        var counts = new CircuitTransportCounts(new FixedClock(DateTimeOffset.UnixEpoch));
        counts.CircuitClosed();
        counts.OpenNow.Should().Be(0);

        Service(counts, Path.Combine(_root, "nowhere")).Write();
        Directory.Exists(Path.Combine(_root, "nowhere")).Should().BeFalse("it doesn't create the report folder");
    }
}
