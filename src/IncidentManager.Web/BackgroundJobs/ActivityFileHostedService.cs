using System.Text.Json;
using IncidentManager.Application.Abstractions;
using IncidentManager.Infrastructure.Storage;
using IncidentManager.Web.Realtime;
using Microsoft.Extensions.Options;

namespace IncidentManager.Web.BackgroundJobs;

/// <summary>
/// Writes what's live in this process to <c>activity.json</c> every <see cref="Every"/>: when, and how many pages are
/// open. <c>Upgrade-CaseBook.ps1</c> reads it before it stops the site and asks before ending them (an upgrade drops every
/// open page's unsaved work). A file, not an endpoint, so the script needs no sign-in, and nothing about who is on is
/// published: a count only. It lives in ReportOutput:RootPath, the data folder the app pool can always write; backups
/// skip it. A folder it can't write is skipped quietly (Diagnostics' storage check already reports one).
/// </summary>
public sealed class ActivityFileHostedService(CircuitTransportCounts pages, IOptionsMonitor<ReportOutputOptions> reports,
    IHostEnvironment env, IClock clock, ILogger<ActivityFileHostedService> log) : BackgroundService
{
    public const string FileName = "activity.json";

    public static readonly TimeSpan Every = TimeSpan.FromSeconds(30);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            Write();
            try { await Task.Delay(Every, stoppingToken); }
            catch (OperationCanceledException) { return; }
        }
    }

    /// <summary>Writes the file now. The pool may create and write files there, so it's written in place; a reader that
    /// catches it half-written can't parse it and treats it as no news.</summary>
    public void Write()
    {
        try
        {
            // Resolved as the report store resolves it (a relative root is under the site), which is where the script looks.
            var root = Path.GetFullPath(reports.CurrentValue.RootPath, env.ContentRootPath);
            if (!Directory.Exists(root)) return;
            var body = JsonSerializer.Serialize(new { atUtc = clock.UtcNow, openPages = pages.OpenNow }, Json);
            File.WriteAllText(Path.Combine(root, FileName), body);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            log.LogDebug(ex, "Couldn't write {File} to the report output folder.", FileName);
        }
    }
}
