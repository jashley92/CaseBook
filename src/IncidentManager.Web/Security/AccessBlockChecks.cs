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

