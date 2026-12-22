using System.Security.Claims;
using IncidentManager.Application.Abstractions;
using IncidentManager.Domain.Entities;

namespace IncidentManager.Web.Security;

/// <summary>S-25: a signed-in person, as access blocks name them: the id CaseBook knows them by, and their Windows SID.</summary>
public sealed record Person(string UserId, string? WindowsSid)
{
    /// <summary>The person a principal is; null for no one signed in, and for an API token.</summary>
    public static Person? Of(ClaimsPrincipal? principal) =>
        principal?.Identity?.IsAuthenticated == true && !AccessBlockChecks.IsToken(principal) && CurrentUser.IdOf(principal) is { Length: > 0 } id
            ? new Person(id, CurrentUser.SidOf(principal))
            : null;
}

/// <summary>S-25 (ADR 0020): finding the access block on a signed-in principal.</summary>
public static class AccessBlockChecks
{
    /// <summary>Whether the principal is an API token's caller (it carries its owner's id, but isn't a session).</summary>
    public static bool IsToken(ClaimsPrincipal principal) =>
        principal.Identities.Any(i => i.IsAuthenticated && i.AuthenticationType == ApiKeyAuthenticationHandler.SchemeName);

    /// <summary>The block in force on this person, or null. An API token is never blocked: it isn't a person, and it's
    /// stopped by revoking it (the offboarding page lists a person's).</summary>
    public static AccessBlock? On(this IAccessBlocks? blocks, ClaimsPrincipal principal) =>
        blocks is not { Any: true } || principal.Identity?.IsAuthenticated != true || IsToken(principal)
            ? null
            : blocks.Find(CurrentUser.IdOf(principal), CurrentUser.SidOf(principal));
}

/// <summary>
/// S-25: the access blocks, resolved on first use. The role directory that holds them loads itself through a DbContext
/// whose audit interceptor needs the current user, whose auth-state provider needs these: taken eagerly there, the
/// container deadlocks at startup (as S-14 found for the role directory itself).
/// </summary>
public sealed class LateAccessBlocks(IServiceProvider services) : IAccessBlocks
{
    private IAccessBlocks? _blocks;
    private IAccessBlocks Blocks => _blocks ??= services.GetRequiredService<IAccessBlocks>();

    public bool Any => Blocks.Any;
    public AccessBlock? Find(string? userId, string? windowsSid) => Blocks.Find(userId, windowsSid);
    public void Enforce(AccessBlock block) => Blocks.Enforce(block);
    public void Reload() => Blocks.Reload();

    public event Action? Changed
    {
        add => Blocks.Changed += value;
        // Nothing can be subscribed before the first use, and resolving here could be within the directory's own load
        // (a scope it made being disposed).
        remove { if (_blocks is { } blocks) blocks.Changed -= value; }
    }
}
