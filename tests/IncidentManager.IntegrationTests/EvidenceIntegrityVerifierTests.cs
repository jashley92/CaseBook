using System.Text;
using AwesomeAssertions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Evidence;
using IncidentManager.Application.Integrity;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Persistence;
using IncidentManager.Infrastructure.Persistence.Interceptors;
using IncidentManager.Infrastructure.Security;
using IncidentManager.Infrastructure.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>
/// F-17: the evidence-at-rest verifier re-hashes stored bytes against each row's recorded SHA-256 (which
/// the audit chain protects) and reports drift — hash mismatch, missing, or unreadable — without touching
/// the database, alarming once per drift episode. Uses the real FileEvidenceStore over a temp directory so
/// the corruption cases exercise real filesystem behaviour (and stay cross-platform for CI on Linux).
/// </summary>
public sealed class EvidenceIntegrityVerifierTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly HashChainService _hasher = new();
    private readonly FixedClock _clock = new(new DateTimeOffset(2026, 9, 9, 0, 0, 0, TimeSpan.Zero));
    private readonly TestCurrentUser _user = new();
    private readonly string _storeDir;

    public EvidenceIntegrityVerifierTests()
    {
        _connection = new SqliteConnection("Data Source=:memory:");
        _connection.Open();
        _storeDir = Path.Combine(Path.GetTempPath(), "im-evidence-verify-tests", Guid.NewGuid().ToString("N"));
        _user.RoleSet = [AppRole.IncidentCommander];
    }

    private AppDbContext NewContext()
    {
        var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .AddInterceptors(new AuditChainInterceptor(_hasher, _user, _clock, new IncidentManager.Infrastructure.Realtime.CaseChangeNotifier()))
            .Options);
        db.Database.EnsureCreated();
        return db;
    }

    private IAppDbContextFactory NewFactory() =>
        new TestDbContextFactory(new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .AddInterceptors(new AuditChainInterceptor(_hasher, _user, _clock, new IncidentManager.Infrastructure.Realtime.CaseChangeNotifier()))
            .Options);

    private FileEvidenceStore Store() =>
        new(Options.Create(new EvidenceStoreOptions { RootPath = _storeDir }));

    // The volume's free space isn't what these tests check.
    private EvidenceService NewEvidenceService() => new(NewFactory(), Store(), _user, _clock, new NoOpAuditWriter(),
        new TestOptionsMonitor<EvidenceStorageOptions>(new EvidenceStorageOptions { MinFreeSpaceGB = 0 }));

    private sealed class CapturingNotifier : IEvidenceIntegrityAlertNotifier
    {
        public List<EvidenceVerificationResult> Calls { get; } = new();
        public Task OnDriftDetectedAsync(EvidenceVerificationResult result, CancellationToken ct = default)
        {
            Calls.Add(result);
            return Task.CompletedTask;
        }
    }

    private EvidenceIntegrityVerifier NewVerifier(IEvidenceIntegrityMonitor monitor, IEvidenceIntegrityAlertNotifier notifier) =>
        new(NewFactory(), Store(), _clock, monitor, notifier);

    private string AbsPathFor(string storagePath) =>
        Path.Combine(_storeDir, storagePath.Replace('/', Path.DirectorySeparatorChar));

    private async Task<Guid> SeedCaseAsync()
    {
        await using var db = NewContext();
        await DevDataSeeder.SeedAsync(db, _clock);
        return (await db.Cases.FirstAsync(c => c.CaseNumber == "2026-01_Phishing_Wave")).Id;
    }

    private async Task<(Guid Id, string StoragePath)> UploadAsync(Guid caseId, string name, string body)
    {
        var svc = NewEvidenceService();
        await using var s = new MemoryStream(Encoding.UTF8.GetBytes(body));
        var ev = await svc.UploadAsync(caseId, name, "application/octet-stream", s, null);
        return (ev.Id, ev.StoragePath);
    }

    [Fact]
    public async Task A_clean_store_reports_no_drift()
    {
        var caseId = await SeedCaseAsync();
        await UploadAsync(caseId, "a.bin", "alpha");
        await UploadAsync(caseId, "b.bin", "bravo");

        var result = await NewVerifier(new EvidenceIntegrityMonitor(), new CapturingNotifier()).VerifyAllAsync();

        result.CheckedCount.Should().Be(2);
        result.IsClean.Should().BeTrue();
        result.Drifts.Should().BeEmpty();
    }

    [Fact]
    public async Task A_run_checks_its_share_and_every_file_is_checked_once_over_the_pass(/* PROD-53 */)
    {
        var caseId = await SeedCaseAsync();
        var files = new List<(Guid Id, string StoragePath)>();
        for (var i = 0; i < 12; i++) files.Add(await UploadAsync(caseId, $"f{i}.bin", $"body {i}"));
        var (bad, badPath) = files[5];
        await File.WriteAllTextAsync(AbsPathFor(badPath), "tampered");

        var monitor = new EvidenceIntegrityMonitor();
        var notifier = new CapturingNotifier();
        var verifier = NewVerifier(monitor, notifier);
        var seen = new List<Guid>();
        for (var share = 0; share < 3; share++)
        {
            var result = await verifier.VerifyAndTrackAsync(share, 3);
            result.TotalCount.Should().Be(12);
            result.CheckedIds.Should().OnlyContain(id => EvidenceIntegrityVerifier.ShareOf(id, 3) == share);
            result.CheckedCount.Should().Be(result.CheckedIds!.Count);
            seen.AddRange(result.CheckedIds);
            monitor.Current!.Drifts.Select(d => d.EvidenceId).Should().Equal(
                seen.Contains(bad) ? [bad] : Array.Empty<Guid>(), "a drift is reported from its share's run on");
        }
        seen.Should().BeEquivalentTo(files.Select(f => f.Id), "the three shares cover every file once");
        notifier.Calls.Should().ContainSingle("the drift alarms once, not on the runs after");

        var all = await verifier.VerifyAllAsync();
        all.CoversEveryFile.Should().BeTrue();
        all.CheckedCount.Should().Be(12);
        all.Drifts.Select(d => d.EvidenceId).Should().Equal(bad);
    }

    [Fact]
    public async Task A_corrupted_file_is_reported_as_hash_mismatch()
    {
        var caseId = await SeedCaseAsync();
        var (id, storagePath) = await UploadAsync(caseId, "evidence.bin", "original-bytes");
        await UploadAsync(caseId, "intact.bin", "unchanged");

        // Silently rewrite the stored bytes under the store — the recorded SHA-256 (chain-protected) no
        // longer describes what's on disk.
        await File.WriteAllTextAsync(AbsPathFor(storagePath), "tampered-bytes");

        var result = await NewVerifier(new EvidenceIntegrityMonitor(), new CapturingNotifier()).VerifyAllAsync();

        result.CheckedCount.Should().Be(2);
        var drift = result.Drifts.Should().ContainSingle().Subject;
        drift.EvidenceId.Should().Be(id);
        drift.CaseNumber.Should().Be("2026-01_Phishing_Wave");
        drift.Kind.Should().Be(EvidenceDriftKind.HashMismatch);
        drift.ActualSha256.Should().NotBeNullOrEmpty().And.NotBe(drift.ExpectedSha256);
    }

    [Fact]
    public async Task A_file_on_a_removed_but_not_purged_case_is_still_checked_and_counted()
    {
        // The removed-case query filter hid these files, so the re-check skipped them, a share run forgot their
        // earlier drift, and the quota left their bytes out.
        var caseId = await SeedCaseAsync();
        var (id, storagePath) = await UploadAsync(caseId, "evidence.bin", "original-bytes");
        await File.WriteAllTextAsync(AbsPathFor(storagePath), "tampered-bytes");
        await using (var db = NewContext())
        {
            var stored = await db.Cases.SingleAsync(x => x.Id == caseId);
            db.Entry(stored).Property(x => x.RemovedAtUtc).CurrentValue = _clock.UtcNow;
            await db.SaveChangesAsync();
        }

        var result = await NewVerifier(new EvidenceIntegrityMonitor(), new CapturingNotifier()).VerifyShareAsync(0, 3);
        result.KnownIds.Should().Contain(id, "a share run keeps a drift found earlier only for a file it still knows");
        var all = await NewVerifier(new EvidenceIntegrityMonitor(), new CapturingNotifier()).VerifyAllAsync();
        var drift = all.Drifts.Should().ContainSingle().Subject;
        drift.EvidenceId.Should().Be(id);
        drift.CaseNumber.Should().Be("2026-01_Phishing_Wave");

        await using var check = NewContext();
        (await EvidenceRoom.UseAsync(check, Store(), new EvidenceStorageOptions())).UsedBytes
            .Should().Be("original-bytes".Length, "the removed case's bytes are still stored");
    }

    [Fact]
    public async Task A_missing_file_is_reported_as_missing()
    {
        var caseId = await SeedCaseAsync();
        var (id, storagePath) = await UploadAsync(caseId, "gone.bin", "will-be-deleted");

        File.Delete(AbsPathFor(storagePath));

        var result = await NewVerifier(new EvidenceIntegrityMonitor(), new CapturingNotifier()).VerifyAllAsync();

        var drift = result.Drifts.Should().ContainSingle().Subject;
        drift.EvidenceId.Should().Be(id);
        drift.Kind.Should().Be(EvidenceDriftKind.Missing);
        drift.ActualSha256.Should().BeNull();
    }

    // Opens like the real store, but purges the target file (its row marked, then its bytes deleted, as both purge paths
    // do) just before the run reaches it: the purge lands after the run read its rows.
    private sealed class PurgeMidRunStore(IEvidenceStore inner, string target, Func<Task> purge) : IEvidenceStore
    {
        public Task<StoredEvidence> SaveAsync(Guid caseId, Stream content, CancellationToken ct = default) => inner.SaveAsync(caseId, content, ct);
        public async Task<Stream> OpenReadAsync(string storagePath, CancellationToken ct = default)
        {
            if (storagePath == target) await purge();
            return await inner.OpenReadAsync(storagePath, ct);
        }
        public Task<Stream> OpenReadAsync(string storagePath, bool? encrypted, CancellationToken ct = default) => OpenReadAsync(storagePath, ct);
    }

    [Fact]
    public async Task A_file_purged_during_the_run_is_not_reported_missing_or_alarmed()
    {
        var caseId = await SeedCaseAsync();
        var (id, storagePath) = await UploadAsync(caseId, "purged.bin", "purge-me");
        await UploadAsync(caseId, "kept.bin", "keep-me");
        var store = new PurgeMidRunStore(Store(), storagePath, async () =>
        {
            await using (var db = NewContext())
            {
                var row = await db.Evidence.SingleAsync(e => e.Id == id);
                row.PurgedAtUtc = _clock.UtcNow;
                await db.SaveChangesAsync();
            }
            File.Delete(AbsPathFor(storagePath));
        });
        var monitor = new EvidenceIntegrityMonitor();
        var notifier = new CapturingNotifier();

        var result = await new EvidenceIntegrityVerifier(NewFactory(), store, _clock, monitor, notifier).VerifyAndTrackAsync(0, 1);

        result.Drifts.Should().BeEmpty("an administrator's purge isn't a missing (possibly tampered) file");
        result.CheckedCount.Should().Be(1, "only the file still stored was checked");
        notifier.Calls.Should().BeEmpty();
    }

    [Fact]
    public async Task The_first_scheduled_run_after_start_up_checks_every_file(/* a restart forgets drift found in other shares */)
    {
        var caseId = await SeedCaseAsync();
        for (var i = 0; i < 12; i++) await UploadAsync(caseId, $"f{i}.bin", $"body {i}");
        var monitor = new EvidenceIntegrityMonitor();
        await using var services = new ServiceCollection()
            .AddScoped(_ => NewVerifier(monitor, new CapturingNotifier()))
            .BuildServiceProvider();
        var job = new IncidentManager.Web.BackgroundJobs.EvidenceIntegrityHostedService(services.GetRequiredService<IServiceScopeFactory>(),
            new TestOptionsMonitor<IncidentManager.Web.BackgroundJobs.EvidenceVerifyOptions>(new() { Enabled = true, IntervalHours = 24, PassDays = 7 }),
            NullLogger<IncidentManager.Web.BackgroundJobs.EvidenceIntegrityHostedService>.Instance);

        await job.StartAsync(CancellationToken.None);
        for (var waited = 0; monitor.Current is null && waited < 200; waited++) await Task.Delay(50);
        await job.StopAsync(CancellationToken.None);

        monitor.Current.Should().NotBeNull();
        monitor.Current!.CheckedCount.Should().Be(12, "nothing is known about the other shares' files after a restart");
    }

    [Fact]
    public async Task An_unreadable_file_is_reported_as_unreadable()
    {
        var caseId = await SeedCaseAsync();
        var (id, storagePath) = await UploadAsync(caseId, "blocked.bin", "content");

        // Replace the file with a directory of the same name: opening it as a file for read throws
        // UnauthorizedAccessException on both Windows and Linux — a portable "can't read the bytes".
        var abs = AbsPathFor(storagePath);
        File.Delete(abs);
        Directory.CreateDirectory(abs);

        var result = await NewVerifier(new EvidenceIntegrityMonitor(), new CapturingNotifier()).VerifyAllAsync();

        var drift = result.Drifts.Should().ContainSingle().Subject;
        drift.EvidenceId.Should().Be(id);
        drift.Kind.Should().Be(EvidenceDriftKind.Unreadable);
    }

    [Fact]
    public async Task Track_fires_the_alarm_once_per_drift_episode_and_re_alarms_after_recovery()
    {
        var caseId = await SeedCaseAsync();
        var (_, storagePath) = await UploadAsync(caseId, "evidence.bin", "original-bytes");
        var monitor = new EvidenceIntegrityMonitor();
        var notifier = new CapturingNotifier();
        var abs = AbsPathFor(storagePath);

        // Clean pass: no alarm.
        await NewVerifier(monitor, notifier).VerifyAndTrackAsync();
        notifier.Calls.Should().BeEmpty();

        // Corrupt, then two passes: the alarm fires exactly once for the episode.
        await File.WriteAllTextAsync(abs, "tampered-bytes");
        await NewVerifier(monitor, notifier).VerifyAndTrackAsync();
        await NewVerifier(monitor, notifier).VerifyAndTrackAsync();
        notifier.Calls.Should().HaveCount(1, "a persisting drift alarms once, not every pass");

        // Recover the original bytes: clean pass, still one total call, latch reset.
        await File.WriteAllTextAsync(abs, "original-bytes");
        await NewVerifier(monitor, notifier).VerifyAndTrackAsync();
        monitor.Current!.IsClean.Should().BeTrue();
        notifier.Calls.Should().HaveCount(1);

        // A fresh drift after recovery alarms again.
        await File.WriteAllTextAsync(abs, "tampered-again");
        await NewVerifier(monitor, notifier).VerifyAndTrackAsync();
        notifier.Calls.Should().HaveCount(2);
    }

    public void Dispose()
    {
        _connection.Dispose();
        if (Directory.Exists(_storeDir)) Directory.Delete(_storeDir, recursive: true);
    }
}
