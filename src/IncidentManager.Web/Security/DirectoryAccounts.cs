using System.Collections.Concurrent;
using System.DirectoryServices.AccountManagement;
using System.Runtime.Versioning;
using System.Security.Principal;
using IncidentManager.Application.Abstractions;

namespace IncidentManager.Web.Security;

/// <summary>
/// S-25: asks AD whether an account is enabled, for <see cref="DirectoryCheck"/> and for a block made by name. Not
/// <see cref="WindowsNames"/> or <see cref="AdTokenOwnerCheck"/>, which keep their answers: here every call asks, and a
/// failure is <see cref="AccountState.NoAnswer"/>, never taken for anything about the account. Bounded like every
/// directory call (<see cref="BoundedDirectoryCalls{T}"/>).
/// </summary>
public sealed class DirectoryAccounts : IDirectoryAccounts
{
    /// <summary>How long one account is waited for.</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    private readonly ConcurrentDictionary<string, (AccountStanding Answer, long At)> _landed = new(StringComparer.OrdinalIgnoreCase);
    private readonly BoundedDirectoryCalls<AccountStanding> _calls;
    private readonly TimeSpan _timeout;
    private readonly ILogger _log;
    private long _clock;

    public DirectoryAccounts(ILogger<DirectoryAccounts> log) : this(log, null) { }

    /// <param name="query">Tests only: stands in for AD, given the account and its SID.</param>
    public DirectoryAccounts(ILogger log, Func<string, string?, AccountStanding>? query, TimeSpan? timeout = null)
    {
        _log = log;
        _timeout = timeout ?? Timeout;
        var ask = query ?? Ask;
        _calls = new BoundedDirectoryCalls<AccountStanding>(
            keys => keys.ToDictionary(k => k, k => Safe(ask, k), StringComparer.OrdinalIgnoreCase),
            (_, answers) =>
            {
                var at = Interlocked.Increment(ref _clock);
                foreach (var (key, answer) in answers) _landed[key] = (answer, at);
            },
            key => key[..key.IndexOf('\\')], WindowsNames.MaxInFlight, WindowsNames.MaxHung);
    }

    public async Task<AccountStanding> LookAsync(string account, string? sid = null)
    {
        var slash = account.IndexOf('\\');
        if (slash <= 0 || slash == account.Length - 1) return new(AccountState.NoAnswer);   // not DOMAIN\sam: nowhere to ask
        var key = account + Separator + sid;
        var asked = Interlocked.Read(ref _clock);
        await _calls.WaitAsync([key], _timeout);
        // Only an answer that came since: one left from an earlier call that was given up on says nothing about now.
        return _landed.TryGetValue(key, out var landed) && landed.At > asked ? landed.Answer : new(AccountState.NoAnswer);
    }

    private const char Separator = '\n';

    private AccountStanding Safe(Func<string, string?, AccountStanding> ask, string key)
    {
        var split = key.IndexOf(Separator);
        try { return ask(key[..split], split == key.Length - 1 ? null : key[(split + 1)..]); }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "AD couldn't say whether {Account} is enabled", key[..split]);
            return new(AccountState.NoAnswer);
        }
    }

    private static AccountStanding Ask(string account, string? sid) =>
        OperatingSystem.IsWindows() ? AskWindows(account, sid) : new(AccountState.NoAnswer);

    [SupportedOSPlatform("windows")]
    private static AccountStanding AskWindows(string account, string? sid)
    {
        var slash = account.IndexOf('\\');
        var (domain, sam) = (account[..slash], account[(slash + 1)..]);
        // The account's own domain, not the server's (BUG-400): a namesake there would answer for someone else.
        using var context = string.Equals(domain, Environment.MachineName, StringComparison.OrdinalIgnoreCase)
            ? new PrincipalContext(ContextType.Machine)
            : new PrincipalContext(ContextType.Domain, domain);
        // Principal, not UserPrincipal: a service signing in with Windows as a gMSA is held by AD as a computer. Looked
        // for among users only it would be "not found", and blocked.
        using var found = sid is null
            ? Principal.FindByIdentity(context, IdentityType.SamAccountName, sam)
            : Principal.FindByIdentity(context, IdentityType.Sid, sid);
        if (found is null) return new(AccountState.NotFound);
        var state = found is not AuthenticablePrincipal { Enabled: { } enabled } holder ? AccountState.NoAnswer   // a flag it won't show is unknown, never "enabled"
            : !enabled ? AccountState.Disabled
            : holder.AccountExpirationDate is { } expires && expires.ToUniversalTime() <= DateTime.UtcNow ? AccountState.Expired
            : AccountState.Enabled;
        return new(state, NameOf(found.Sid) ?? account, found.Sid?.Value);
    }

    // The account's name as a Windows sign-in gives it (DOMAIN\sam, the domain's short name).
    [SupportedOSPlatform("windows")]
    private static string? NameOf(SecurityIdentifier? sid)
    {
        try { return sid?.Translate(typeof(NTAccount)).Value; }
        catch (SystemException) { return null; }
    }
}
