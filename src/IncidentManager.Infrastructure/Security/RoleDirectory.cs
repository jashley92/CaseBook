using IncidentManager.Application.Abstractions;
using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace IncidentManager.Infrastructure.Security;

/// <summary>
/// Singleton cache of roles, AD-group→role mappings and (S-25) the access blocks in force, loaded together. Reads the
/// database once (and again on <see cref="Invalidate"/> and <see cref="Refresh"/>) and answers authentication-time
/// lookups from memory, so resolving a user's permissions never costs a query per request. Tolerates a missing schema on
/// first startup.
/// </summary>
public sealed class RoleDirectory : IRoleDirectory, IAccessBlocks
{
    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<RoleDirectory> _logger;
    private readonly IClock? _clock;
    private volatile Snapshot _snapshot = Snapshot.Empty;
    // S-25: blocks put in force before a load had read them, each with the number of the last load begun by then: a load
    // begun later has it (or has seen it lifted), and an earlier one still running mustn't drop it.
    private readonly Dictionary<Guid, (AccessBlock Block, long After)> _enforced = [];
    private readonly object _reload = new();
    private Timer? _retry;
    // BUG-225: each load is numbered when it starts; a read that finishes after a newer one has been stored is dropped,
    // so a slow reload (the retry timer's, or one of two saves at once) can't put back permissions a later change removed.
    private long _requested;
    private long _applied;

    /// <summary>BUG-193: how often a failed reload is tried again.</summary>
    internal static TimeSpan RetryEvery { get; set; } = TimeSpan.FromSeconds(30);

    public RoleDirectory(IServiceScopeFactory scopes, ILogger<RoleDirectory>? logger = null, IClock? clock = null)
    {
        _scopes = scopes;
        _logger = logger ?? NullLogger<RoleDirectory>.Instance;
        _clock = clock;
        // Nothing is read here. On a first run the schema isn't there until the startup migration, which reloads this
        // (Program.cs); and S-25: a load from here would build a DbContext whose audit interceptor needs the current user,
        // whose auth-state provider needs the access blocks, which are this object still being built.
    }

    /// <inheritdoc />
    public bool IsCurrent => _retry is null;

    public void Invalidate()
    {
        if (TryLoad(out var error))
        {
            ClearRetryIfCurrent();
            return;
        }
        // BUG-193: the change is saved, but sessions and tokens still resolve the previous roles and mappings, so a
        // revoked grant would stay in force with nothing said. Say so, and keep trying until it takes.
        _logger.LogCritical(error, "The role directory couldn't reload from the database: role and AD-group mapping " +
            "changes aren't in effect yet, and permissions still follow the previous ones. Retrying every {Seconds} s.",
            RetryEvery.TotalSeconds);
        StartRetry();
    }

    private void StartRetry()
    {
        lock (_reload) _retry ??= new Timer(_ => Retry(), null, RetryEvery, RetryEvery);
    }

    /// <summary>
    /// S-25: the periodic reload (AccessReloadHostedService). It finds what this process wasn't told of: another
    /// process's change, or a block written or lifted in SQL when no administrator can get in (the break-glass). A failed
    /// one starts the retry, as a failed <see cref="Invalidate"/> does, and is said once.
    /// </summary>
    public void Refresh()
    {
        if (!IsCurrent) return;   // the retry timer is already at it, and has said so
        if (TryLoad(out var error)) return;
        _logger.LogWarning(error, "Couldn't reload the roles, mappings and access blocks: those in memory stay in force. " +
            "Retrying every {Seconds} s.", RetryEvery.TotalSeconds);
        StartRetry();
    }

    private void Retry()
    {
        if (!TryLoad(out _)) return;
        if (ClearRetryIfCurrent())
            _logger.LogWarning("The role directory reloaded: role and AD-group mapping changes are in effect.");
    }

    // The retry stops (and IsCurrent says so) only once the newest load asked for has been stored: a retry's read that
    // finished after a later change's failed load isn't that change.
    private bool ClearRetryIfCurrent()
    {
        lock (_reload)
        {
            if (_retry is null || _applied != Interlocked.Read(ref _requested)) return false;
            _retry.Dispose();
            _retry = null;
            return true;
        }
    }

    private sealed record Snapshot(
        IReadOnlyDictionary<string, IReadOnlySet<Permission>> RolePermissions,
        IReadOnlyDictionary<string, IReadOnlySet<string>> GroupRoles,
        IReadOnlyList<AccessBlock> Blocks)
    {
        public static readonly Snapshot Empty = new(
            new Dictionary<string, IReadOnlySet<Permission>>(),
            new Dictionary<string, IReadOnlySet<string>>(),
            []);
    }

    private bool TryLoad(out Exception? error)
    {
        error = null;
        var blocksChanged = false;
        var generation = Interlocked.Increment(ref _requested);
        try
        {
            using var scope = _scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

            var roles = db.Roles.AsNoTracking().ToList();
            var maps = db.RoleMappings.AsNoTracking().ToList();

            // BUG-18: names match regardless of case. Should two rows differ only by case (made before that was
            // enforced), the system role wins, so a look-alike custom role can't add permissions to it, and the
            // directory still loads instead of failing on the duplicate and resolving nothing.
            var rolePermissions = roles
                .GroupBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(
                    g => g.Key,
                    g => (IReadOnlySet<Permission>)Role.ParsePermissions(g.OrderByDescending(r => r.IsSystem).First().PermissionsCsv),
                    StringComparer.OrdinalIgnoreCase);

            var groupRoles = maps
                .GroupBy(m => m.AdGroup, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(
                    g => g.Key,
                    g => (IReadOnlySet<string>)g.Select(x => x.RoleName).ToHashSet(StringComparer.OrdinalIgnoreCase),
                    StringComparer.OrdinalIgnoreCase);

            var blocks = db.AccessBlocks.AsNoTracking().Where(b => b.LiftedAtUtc == null).ToList();

            lock (_reload)
            {
                if (generation > _applied)
                {
                    foreach (var id in _enforced.Where(e => e.Value.After < generation).Select(e => e.Key).ToList()) _enforced.Remove(id);
                    var read = blocks.Select(b => b.Id).ToHashSet();
                    blocks.AddRange(_enforced.Values.Select(e => e.Block).Where(b => !read.Contains(b.Id)));
                    blocksChanged = !blocks.Select(Key).ToHashSet().SetEquals(_snapshot.Blocks.Select(Key));
                    _snapshot = new Snapshot(rolePermissions, groupRoles, blocks);
                    _applied = generation;
                }
            }
            if (blocksChanged) RaiseChanged();
            return true;
        }
        catch (Exception ex)
        {
            error = ex;
            return false;
        }
    }

    // What makes two loads' blocks the same to whoever they're on.
    private static (Guid, string?, DateTimeOffset?) Key(AccessBlock b) => (b.Id, b.WindowsSid, b.ExpiresAtUtc);

    /// <inheritdoc />
    public event Action? Changed;

    /// <inheritdoc />
    public bool Any => _snapshot.Blocks.Count > 0;

    /// <inheritdoc />
    public AccessBlock? Find(string? userId, string? windowsSid)
    {
        var blocks = _snapshot.Blocks;
        if (blocks.Count == 0) return null;
        var now = _clock?.UtcNow ?? DateTimeOffset.UtcNow;
        return blocks.FirstOrDefault(b => b.IsOf(userId, windowsSid) && b.IsLive(now));
    }

    /// <inheritdoc />
    public void Enforce(AccessBlock block)
    {
        lock (_reload)
        {
            _enforced[block.Id] = (block, Interlocked.Read(ref _requested));
            _snapshot = _snapshot with { Blocks = [.. _snapshot.Blocks.Where(b => b.Id != block.Id), block] };
        }
        RaiseChanged();
        Invalidate();
    }

    void IAccessBlocks.Reload() => Invalidate();

    // Each subscriber re-checks someone else's session, so none runs on the flow of whoever made the change (their
    // HttpContext would answer for the other person), and one that fails doesn't keep the rest from hearing.
    private void RaiseChanged()
    {
        if (Changed is not { } changed) return;
        ThreadPool.UnsafeQueueUserWorkItem(_ =>
        {
            foreach (var handler in changed.GetInvocationList().Cast<Action>())
            {
                try { handler(); }
                catch (Exception ex) { _logger.LogWarning(ex, "A session couldn't be told that the access blocks changed; its own re-check will find it."); }
            }
        }, null);
    }

    public IReadOnlySet<Permission> PermissionsForRoles(IEnumerable<string> roleNames)
    {
        var snap = _snapshot;
        var set = new HashSet<Permission>();
        foreach (var name in roleNames)
            if (snap.RolePermissions.TryGetValue(name, out var perms))
                set.UnionWith(perms);
        return set;
    }

    public bool IsRole(string name) => _snapshot.RolePermissions.ContainsKey(name);

    /// <inheritdoc />
    public IReadOnlySet<string> RolesMappedByName =>
        _snapshot.GroupRoles.Where(g => !g.Key.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
            .SelectMany(g => g.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);

    public IReadOnlySet<string> RolesForGroups(IEnumerable<string> adGroups)
    {
        var snap = _snapshot;
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var group in adGroups)
            if (snap.GroupRoles.TryGetValue(group, out var roles))
                set.UnionWith(roles);
        return set;
    }
}
