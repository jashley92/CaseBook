using System.Security.Claims;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Security;
using IncidentManager.Domain.Enums;

namespace IncidentManager.Web.Security;

/// <summary>
/// S-10: re-derives a signed-in principal's CaseBook roles and permissions from the <em>current</em> role directory.
/// A Blazor circuit keeps the principal it started with, so without this an admin removing an AD-group mapping,
/// deleting a role or editing its permissions only reached open sessions when they reconnected. Windows sign-in:
/// roles come from the user's AD groups (the group SIDs/names on the Windows identity) through the current mappings.
/// Dev sign-in: the configured roles stay, their permissions are re-read. AD group membership itself only changes
/// with a new Windows logon — that's the OS token, not something an app can refresh.
/// </summary>
public sealed class SessionPermissionRefresher
{
    private readonly Func<IRoleDirectory> _directoryFactory;
    private readonly bool _windowsMode;

    public SessionPermissionRefresher(IRoleDirectory directory, bool windowsMode)
        : this(() => directory, windowsMode) { }

    /// <param name="directory">
    /// Resolved on first use: the directory loads itself through a DbContext whose audit interceptor needs the current
    /// user, whose auth-state provider needs this — taking it eagerly deadlocks the container at startup (as S-14 found).
    /// </param>
    /// <param name="sids">The group-name lookup (tests stand in for the directory here); the sign-in's by default.</param>
    /// <param name="blocks">S-25: the access blocks in force (null: none). Someone blocked loses everything, whatever AD
    /// says or fails to say.</param>
    public SessionPermissionRefresher(Func<IRoleDirectory> directory, bool windowsMode, SidNames? sids = null, IAccessBlocks? blocks = null)
    {
        _directoryFactory = directory;
        _windowsMode = windowsMode;
        _sids = sids;
        _blocks = blocks;
    }

    private readonly SidNames? _sids;
    private readonly IAccessBlocks? _blocks;

    private IRoleDirectory Directory => _directoryFactory();

    /// <summary>
    /// The principal with its roles and permissions brought up to date, or <c>null</c> when nothing changed (so the
    /// caller doesn't churn the auth state). Identity claims (name, SID, UPN, groups) are kept as they were.
    /// </summary>
    public ClaimsPrincipal? Refresh(ClaimsPrincipal principal) =>
        principal.Identity?.IsAuthenticated != true ? null
            : _blocks.On(principal) is not null ? Stripped(principal)
            : Apply(principal, _windowsMode ? RoleClaimsTransformer.GroupCandidates(principal, _sids) : null);

    /// <summary>As <see cref="Refresh"/>, without holding the caller's thread while group names are looked up.</summary>
    public async Task<ClaimsPrincipal?> RefreshAsync(ClaimsPrincipal principal)
    {
        if (principal.Identity?.IsAuthenticated != true) return null;
        // S-25: first, so a slow directory doesn't hold it up, and a partial answer from it doesn't keep roles
        // (KeptOnPartialAnswer); and again after, as they may have been blocked while the directory was answering.
        if (_blocks.On(principal) is not null) return Stripped(principal);
        var groups = _windowsMode ? await RoleClaimsTransformer.GroupCandidatesAsync(principal, _sids) : null;
        return _blocks.On(principal) is not null ? Stripped(principal) : Apply(principal, groups);
    }

    // S-25: the principal with no role or permission; null when it has none already. A dev sign-in's roles are only on
    // the principal, so its open page doesn't get them back when the block is lifted: a reload does.
    private ClaimsPrincipal? Stripped(ClaimsPrincipal principal) =>
        principal.HasClaim(c => c.Type == AppClaimTypes.Permission || IsAppRoleClaim(c)) ? WithGrants(principal, [], []) : null;

    /// <summary>S-25: the same sign-in holding no CaseBook role and no permission (the no-access page, for someone
    /// blocked). Any role claim and every permission claim go, as the directory can't be asked which are CaseBook's.</summary>
    public static ClaimsPrincipal WithoutGrants(ClaimsPrincipal principal) =>
        Rebuilt(principal, c => c.Type != AppClaimTypes.Permission && c.Type != ClaimTypes.Role, [], []);

    private ClaimsPrincipal? Apply(ClaimsPrincipal principal, RoleClaimsTransformer.GroupNames? groups)
    {
        var heldRoles = AppRoleClaims(principal).Select(c => c.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var heldPerms = principal.FindAll(AppClaimTypes.Permission).Select(c => c.Value).ToHashSet(StringComparer.Ordinal);

        IReadOnlySet<string> roles = groups switch
        {
            null => heldRoles,
            { Complete: true } => Directory.RolesForGroups(groups.Names),
            _ => KeptOnPartialAnswer(heldRoles, groups.Names),
        };
        var perms = Directory.PermissionsForRoles(roles);
        if (!_windowsMode && perms.Count == 0) perms = RoleDefinitions.PermissionsForRoleNames(roles); // dev fallback
        var permNames = perms.Select(p => p.ToString()).ToHashSet(StringComparer.Ordinal);

        if (heldRoles.SetEquals(roles) && heldPerms.SetEquals(permNames)) return null;

        return WithGrants(principal, roles, permNames);
    }

    // Keep each authenticated identity minus the app-role and permission claims, then add the current ones.
    private ClaimsPrincipal WithGrants(ClaimsPrincipal principal, IEnumerable<string> roles, IEnumerable<string> permNames) =>
        Rebuilt(principal, c => c.Type != AppClaimTypes.Permission && !IsAppRoleClaim(c), roles, permNames);

    /// <summary>A plain copy of <paramref name="identity"/>, with the claims <paramref name="keep"/> keeps (each re-owned
    /// by the copy), its authentication type, name and role claim types and label: nothing in it reads from outside.</summary>
    internal static ClaimsIdentity Copied(ClaimsIdentity identity, Func<Claim, bool>? keep = null) =>
        new(keep is null ? identity.Claims : identity.Claims.Where(keep), identity.AuthenticationType, identity.NameClaimType, identity.RoleClaimType)
        {
            Label = identity.Label,
        };

    private static ClaimsPrincipal Rebuilt(ClaimsPrincipal principal, Func<Claim, bool> keep, IEnumerable<string> roles, IEnumerable<string> permNames)
    {
        var identities = principal.Identities
            .Where(i => i.IsAuthenticated)
            .Select(i => Copied(i, keep))
            .ToList();
        var granted = new ClaimsIdentity { Label = RoleClaimsTransformer.GrantsLabel };
        foreach (var r in roles) granted.AddClaim(new Claim(ClaimTypes.Role, r));
        foreach (var p in permNames) granted.AddClaim(new Claim(AppClaimTypes.Permission, p));
        identities.Add(granted);
        return new ClaimsPrincipal(identities);
    }

    // BUG-575: a group whose name didn't come back in time would drop its name-mapped roles from an open session until
    // the next re-check, so a partial answer takes away only what it can rule out. BUG-609: skipping the refresh instead
    // left an admin's revocation unapplied for the whole AD outage. A held role stays while the groups that were named
    // still map to it, or any mapping by name does (an unnamed group may be that one); it's never added on a partial answer.
    private HashSet<string> KeptOnPartialAnswer(HashSet<string> held, IReadOnlySet<string> names)
    {
        var granted = Directory.RolesForGroups(names);
        var byName = Directory.RolesMappedByName;
        return held.Where(r => granted.Contains(r) || byName is null || byName.Contains(r)).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private IEnumerable<Claim> AppRoleClaims(ClaimsPrincipal p) => p.FindAll(ClaimTypes.Role).Where(IsAppRoleClaim);

    // A CaseBook role (built-in or custom) — as opposed to a Windows group SID carried as a role claim.
    private bool IsAppRoleClaim(Claim c) =>
        c.Type == ClaimTypes.Role && (RoleDefinitions.TryParseRole(c.Value, out _) || Directory.IsRole(c.Value));
}
