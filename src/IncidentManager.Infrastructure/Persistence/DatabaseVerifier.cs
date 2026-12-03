using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace IncidentManager.Infrastructure.Persistence;

/// <summary>
/// <c>IncidentManager.Web.dll --verify-database "&lt;connection string&gt;" [--provider SqlServer|Sqlite]</c>: whether this
/// build can run on a database, without starting the site. It opens the database, checks this build knows every migration
/// the database records and that none of its own are missing, and reads a page of each core table (so a schema the model
/// no longer matches fails here, not in front of an analyst). The restore drill runs it against its scratch copy; a DBA
/// can run it before pointing the site at a restored database. It changes nothing. Exit code 0 when it can run, 1 when it
/// can't, 2 for a usage error.
/// </summary>
public static class DatabaseVerifier
{
    public const string Flag = "--verify-database";

    /// <summary>Runs the check when <paramref name="args"/> ask for it; null when they don't (the site starts as usual).</summary>
    public static async Task<int?> RunIfAskedAsync(string[] args, TextWriter output)
    {
        var at = Array.IndexOf(args, Flag);
        if (at < 0) return null;
        if (at + 1 >= args.Length || string.IsNullOrWhiteSpace(args[at + 1]) || args[at + 1].StartsWith("--", StringComparison.Ordinal))
        {
            await output.WriteLineAsync($"Usage: IncidentManager.Web.dll {Flag} \"<connection string>\" [--provider SqlServer|Sqlite]");
            return 2;
        }
        var p = Array.IndexOf(args, "--provider");
        var provider = p >= 0 && p + 1 < args.Length ? args[p + 1] : "SqlServer";
        if (!provider.Equals("SqlServer", StringComparison.OrdinalIgnoreCase) && !provider.Equals("Sqlite", StringComparison.OrdinalIgnoreCase))
        {
            await output.WriteLineAsync($"--provider is SqlServer or Sqlite, not '{provider}'.");
            return 2;
        }
        return await RunAsync(args[at + 1], provider, output);
    }

    public static async Task<int> RunAsync(string connectionString, string provider, TextWriter output, CancellationToken ct = default)
    {
        var builder = new DbContextOptionsBuilder<AppDbContext>();
        if (provider.Equals("Sqlite", StringComparison.OrdinalIgnoreCase)) builder.UseSqlite(connectionString);
        else builder.UseSqlServer(connectionString, sql => sql.MigrationsAssembly(AppDbContextFactory.SqlServerMigrationsAssembly));
        var report = new Report(output);
        try
        {
            await using var db = new AppDbContext(builder.Options);
            if (!await db.Database.CanConnectAsync(ct))
            {
                await report.SayAsync(false, "The database doesn't answer, or doesn't exist.");
                return await report.EndAsync();
            }
            await report.SayAsync(true, "The database answers.");

            var known = db.Database.GetMigrations().ToHashSet(StringComparer.Ordinal);
            var applied = (await db.Database.GetAppliedMigrationsAsync(ct)).ToList();
            var unknown = applied.Where(m => !known.Contains(m)).ToList();
            var pending = (await db.Database.GetPendingMigrationsAsync(ct)).ToList();
            await report.SayAsync(unknown.Count == 0, unknown.Count == 0 ? $"This build knows all {applied.Count} migrations the database records."
                : $"The database records {unknown.Count} migration(s) this build doesn't know (a newer release's): {string.Join(", ", unknown.Take(5))}.");
            await report.SayAsync(pending.Count == 0, pending.Count == 0 ? "No migration of this build is missing."
                : $"{pending.Count} migration(s) of this build aren't applied yet: {string.Join(", ", pending.Take(5))}. The site applies them when it starts.");

            // A page of each core table: the model and the schema agree, and the rows read.
            foreach (var (name, read) in Pages(db))
            {
                try
                {
                    var rows = await read(ct);
                    await report.SayAsync(true, $"{name}: a page reads ({rows} row(s)).");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    await report.SayAsync(false, $"{name}: couldn't be read: {ex.GetBaseException().Message}");
                }
            }
        }
        catch (Exception ex) when (ex is Microsoft.Data.SqlClient.SqlException or SqliteException or InvalidOperationException or ArgumentException)
        {
            await report.SayAsync(false, $"The database couldn't be checked: {ex.GetBaseException().Message}");
        }
        return await report.EndAsync();
    }

    // Ordered by key, not by a date: SQLite can't order by a DateTimeOffset.
    private static IEnumerable<(string Name, Func<CancellationToken, Task<int>> Read)> Pages(AppDbContext db) =>
    [
        ("Cases", ct => Rows(db.Cases.AsNoTracking().IgnoreQueryFilters().OrderBy(c => c.Id).Take(20).ToListAsync(ct))),
        ("Timeline entries", ct => Rows(db.TimelineEntries.AsNoTracking().IgnoreQueryFilters().OrderBy(t => t.Id).Take(20).ToListAsync(ct))),
        ("Evidence", ct => Rows(db.Evidence.AsNoTracking().IgnoreQueryFilters().OrderBy(e => e.Id).Take(20).ToListAsync(ct))),
        ("Action items", ct => Rows(db.ActionItems.AsNoTracking().IgnoreQueryFilters().OrderBy(a => a.Id).Take(20).ToListAsync(ct))),
        ("Reports", ct => Rows(db.Reports.AsNoTracking().IgnoreQueryFilters().OrderBy(r => r.Id).Take(20).ToListAsync(ct))),
        ("Audit log", ct => Rows(db.AuditLog.AsNoTracking().OrderByDescending(e => e.Sequence).Take(20).ToListAsync(ct))),
        ("Settings", ct => Rows(db.AppSettings.AsNoTracking().OrderBy(s => s.Id).Take(20).ToListAsync(ct))),
    ];

    // The rows a page read, loaded as entities (so every mapped column is read), counted.
    private static async Task<int> Rows<T>(Task<List<T>> page) => (await page).Count;

    // What was checked, said as it goes, and whether all of it passed.
    private sealed class Report(TextWriter output)
    {
        private readonly List<string> _failed = [];

        public async Task SayAsync(bool passed, string what)
        {
            if (!passed) _failed.Add(what);
            await output.WriteLineAsync($"{(passed ? "OK  " : "FAIL")} {what}");
        }

        public async Task<int> EndAsync()
        {
            var ok = _failed.Count == 0;
            await output.WriteLineAsync(ok ? "This build can run on the database." : "This build can't run on the database as it is.");
            return ok ? 0 : 1;
        }
    }
}
