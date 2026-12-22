using System.Security.Claims;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Security;
using IncidentManager.Domain.Enums;
using Microsoft.AspNetCore.Components.Authorization;

namespace IncidentManager.Web.Security;

/// <summary>
/// Resolves the current user for both plain HTTP requests and interactive Blazor circuits.
/// Prefers the request principal; falls back to the circuit's authentication state.
/// </summary>
public sealed class CurrentUser : ICurrentUser
{
    private readonly IHttpContextAccessor _http;
    private readonly AuthenticationStateProvider _authState;
    private readonly Func<IRoleDirectory?> _roles;
    private readonly Func<IAccessBlocks?> _blocks;
    private ClaimsPrincipal? _cached;

    /// <param name="services">
    /// The role directory is resolved from here on first use, not injected: it loads itself through a DbContext whose
    /// audit interceptor needs the current user, so taking it as a constructor dependency deadlocks the container at
    /// startup.
    /// </param>
    public CurrentUser(IHttpContextAccessor http, AuthenticationStateProvider authState, IServiceProvider services)
    {
        _http = http;
        _authState = authState;
        _roles = () => services.GetService<IRoleDirectory>();
        _blocks = () => services.GetService<IAccessBlocks>();   // S-25: the same singleton, resolved late for the same reason
        // S-10: the circuit's principal can be refreshed in place (roles/permissions re-derived); drop the cached one.
        _authState.AuthenticationStateChanged += _ => _cached = null;
    }

    private ClaimsPrincipal Principal
    {
        get
        {
            // BUG-126: inside a circuit the HttpContext is the connection's (the /_blazor WebSocket), whose user is fixed at
            // connect time; the circuit's auth state is the one S-10 refreshes, so it wins there.
            var http = _http.HttpContext;
            var inCircuit = http?.Request.Path.StartsWithSegments("/_blazor") == true;
            var fromHttp = inCircuit ? null : http?.User;
            if (fromHttp?.Identity?.IsAuthenticated == true) return fromHttp;
            if (_cached is not null) return _cached;

            try
            {
                // Works inside a Razor component circuit.
                _cached = _authState.GetAuthenticationStateAsync().GetAwaiter().GetResult().User;
            }
            catch
            {
                // Outside any auth scope (e.g. startup seeding): treat as anonymous → "system".
                _cached = new ClaimsPrincipal(new ClaimsIdentity());
            }
            return _cached;
        }
    }

    public bool IsAuthenticated => Principal.Identity?.IsAuthenticated == true;

    public string UserId => IdOf(Principal) ?? "system";

    /// <summary>The stable id a principal is known by: the dev sign-in's or a token's id, else its UPN, else its name. A
    /// Windows sign-in has only the last, so its id is <c>DOMAIN\sam</c>, not its SID (<see cref="SidOf"/>).</summary>
    public static string? IdOf(ClaimsPrincipal principal) =>
        principal.FindFirstValue(ClaimTypes.NameIdentifier)
        ?? principal.FindFirstValue(ClaimTypes.Upn)
        ?? NameOf(principal);

    /// <summary>A principal's name, from its claims rather than a Windows identity's token (see <see cref="KeepClaims"/>).</summary>
    public static string? NameOf(ClaimsPrincipal principal) =>
        principal.Identity is ClaimsIdentity identity ? identity.FindFirst(identity.NameClaimType)?.Value : null;

    /// <summary>S-25: reads each identity's claims while the sign-in is live. A Windows identity's token is disposed when
    /// the request that signed it in ends, while a circuit keeps using the principal: its <c>Name</c> asks the token every
    /// time and throws, while its claims and <c>IsAuthenticated</c>, read from the token on first use, answer only if
    /// something read them before. Everything a circuit asks of the principal must come from those.</summary>
    public static void KeepClaims(ClaimsPrincipal principal)
    {
        foreach (var identity in principal.Identities) _ = identity.IsAuthenticated && identity.Claims.Any();
    }

    /// <summary>S-25: the account's own SID on a Windows sign-in; null on any other.</summary>
    public static string? SidOf(ClaimsPrincipal principal) => principal.FindFirstValue(ClaimTypes.PrimarySid);

    public string? WindowsSid => SidOf(Principal);

    // S-25: asked again on every check, so a block reaches the work of a page already open at its next call, before the
    // page's own principal is refreshed. IsAuthenticated and UserId stay as they are: what they still do is theirs.
    public bool IsBlocked => _blocks().On(Principal) is not null;

    // Windows auth only exposes DOMAIN\sam as the name; resolve the real AD display name (cached),
    // degrading to the bare username so the UI never shows the domain. Dev auth already sets a real name.
    public string DisplayName => WindowsNames.Friendly(NameOf(Principal)) ?? UserId;

    public string? UserPrincipalName => Principal.FindFirstValue(ClaimTypes.Upn);

    public string? Email => Principal.FindFirstValue(ClaimTypes.Email);

    public IReadOnlySet<AppRole> Roles => IsBlocked ? new HashSet<AppRole>() :
        Principal.FindAll(ClaimTypes.Role)
            .Select(c => RoleDefinitions.TryParseRole(c.Value, out var r) ? (AppRole?)r : null)
            .Where(r => r is not null)
            .Select(r => r!.Value)
            .ToHashSet();

    // BUG-574: from the role claims, as Roles is. A WindowsPrincipal's IsInRole asks AD to translate the name, unbounded.
    public bool IsInRole(AppRole role) => Roles.Contains(role);

    // S-14: role claims that name a CaseBook role — built-in or custom. Windows can also carry group SIDs as role
    // claims; those aren't roles here, so anything the directory doesn't know (and isn't built-in) is dropped.
    public IReadOnlyList<string> RoleNames => IsBlocked ? [] :
        Principal.FindAll(ClaimTypes.Role)
            .Select(c => c.Value)
            .Where(v => RoleDefinitions.TryParseRole(v, out _) || (_roles()?.IsRole(v) ?? false))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    public IReadOnlySet<Permission> Permissions => IsBlocked ? new HashSet<Permission>() :
        Principal.FindAll(AppClaimTypes.Permission)
            .Select(c => Enum.TryParse<Permission>(c.Value, out var p) ? (Permission?)p : null)
            .Where(p => p is not null)
            .Select(p => p!.Value)
            .ToHashSet();

    public bool Has(Permission permission) =>
        Principal.HasClaim(AppClaimTypes.Permission, permission.ToString()) && !IsBlocked;
}
