using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Security;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace IncidentManager.IntegrationTests;

/// <summary>Captures emitted security events (F-18) so tests can assert what was streamed.</summary>
public sealed class CapturingSecurityEventSink : ISecurityEventSink
{
    public List<SecurityEvent> Events { get; } = new();
    public void Emit(SecurityEvent e) => Events.Add(e);
}

/// <summary>
/// A test <see cref="IAppDbContextFactory"/> (H-08): creates a new <see cref="AppDbContext"/> from the
/// same <see cref="DbContextOptions{TContext}"/> — and therefore the same shared SQLite connection and
/// the same interceptor wiring — on every call, mirroring how services now get a fresh per-operation
/// context while every context created in a test still sees the same data.
/// </summary>
public sealed class TestDbContextFactory : IAppDbContextFactory
{
    private readonly DbContextOptions<AppDbContext> _options;

    public TestDbContextFactory(DbContextOptions<AppDbContext> options) => _options = options;

    public IAppDbContext CreateDbContext() => new AppDbContext(_options);

    /// <summary>Same context, typed concretely for test collaborators (e.g. <c>CaseNumberGenerator</c>,
    /// <c>AuditWriter</c>) that still take <see cref="AppDbContext"/> directly.</summary>
    public AppDbContext CreateAppDbContext() => new(_options);
}

/// <summary>An <see cref="IProcessLease"/> a test sets: whether this process runs the jobs, and which others it sees.</summary>
public sealed class TestProcessLease : IProcessLease
{
    public string Holder { get; set; } = "TESTBOX/1/test";
    public bool RunsJobs { get; set; } = true;
    public ProcessLeaseStatus Status { get; set; } = ProcessLeaseStatus.NotChecked;
    public event Action? Changed;
    public void RaiseChanged() => Changed?.Invoke();
    public Task<bool> HoldAsync(CancellationToken ct = default) => Task.FromResult(RunsJobs);
    public Task ReleaseAsync(CancellationToken ct = default) => Task.CompletedTask;
}

/// <summary>A deterministic clock for tests.</summary>
public sealed class FixedClock(DateTimeOffset now) : IClock
{
    public DateTimeOffset UtcNow { get; set; } = now;
}

/// <summary>A stub authenticated user for tests.</summary>
public sealed class TestCurrentUser : ICurrentUser
{
    public string UserId { get; set; } = "analyst1";
    public string DisplayName { get; set; } = "Analyst One";
    public string? UserPrincipalName { get; set; } = "analyst1@contoso.example";
    public string? Email { get; set; } = "analyst1@contoso.example";
    public bool IsAuthenticated { get; set; } = true;
    public HashSet<AppRole> RoleSet { get; set; } = [AppRole.Analyst];
    public IReadOnlySet<AppRole> Roles => RoleSet;
    public bool IsInRole(AppRole role) => RoleSet.Contains(role);

    /// <summary>S-14: custom (non-built-in) role names the user also holds.</summary>
    public List<string> CustomRoleNames { get; set; } = [];
    public IReadOnlyList<string> RoleNames => RoleSet.Select(r => r.ToString()).Concat(CustomRoleNames).ToList();

    // Effective permissions derive from the role set, mirroring production claim expansion.
    /// <summary>An explicit permission set standing in for a custom role; null uses the built-in roles.</summary>
    public HashSet<Permission>? PermissionSet { get; set; }
    public IReadOnlySet<Permission> Permissions => PermissionSet ?? RoleDefinitions.PermissionsFor(RoleSet);
    public bool Has(Permission permission) => Permissions.Contains(permission);
}

/// <summary>S-25: nobody blocked.</summary>
public sealed class NoBlocks : IAccessBlocks
{
    public bool Any => false;
    public IncidentManager.Domain.Entities.AccessBlock? Find(string? userId, string? windowsSid) => null;
    public void Enforce(IncidentManager.Domain.Entities.AccessBlock block) { }
    public void Reload() { }
    public event Action? Changed { add { } remove { } }
}

/// <summary>Discards explicit audit records, for tests that don't assert on the audit chain.</summary>
public sealed class NoOpAuditWriter : IncidentManager.Application.Abstractions.IAuditWriter
{
    public Task RecordAsync(IncidentManager.Domain.Enums.AuditAction action, string entityType, string? entityId,
        string? caseNumber, string summary, CancellationToken ct = default) => Task.CompletedTask;
}

/// <summary>An <see cref="System.Net.Http.IHttpClientFactory"/> whose clients all send through one handler (a stub or a
/// capturing handler), which the clients don't dispose.</summary>
public sealed class HandlerClientFactory(System.Net.Http.HttpMessageHandler handler) : System.Net.Http.IHttpClientFactory
{
    public System.Net.Http.HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
}
