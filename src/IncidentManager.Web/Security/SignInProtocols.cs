using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Principal;
using IncidentManager.Application.Abstractions;

namespace IncidentManager.Web.Security;

/// <summary>The Windows protocol a browser signed in with. Negotiate picks Kerberos when it can and NTLM when it can't.</summary>
public enum SignInProtocol { Kerberos, Ntlm, Unknown }

/// <summary>A person's latest Windows sign-in: the protocol, the host name the browser asked for, and when it was seen.</summary>
public sealed record SignInSeen(SignInProtocol Protocol, string? Host, DateTimeOffset AtUtc);

/// <summary>One protocol, and how many people last signed in with it since the app started.</summary>
public sealed record SignInProtocolCount(SignInProtocol Protocol, string Name, int People);

/// <summary>
/// Which protocol each person's browser signs in with: Kerberos, or NTLM, which Negotiate falls back to when Kerberos
/// can't be used. That happens without an <c>HTTP/&lt;host&gt;</c> SPN on the account that decrypts the tickets, when
/// the site is opened by an IP address or a name with no SPN, from a machine outside the domain, and from the server
/// itself. Nothing fails, so nobody notices. NTLM is slower, can't be delegated, and many domains are turning it off.
/// The latest sign-in per person since the app started, for Administration › Diagnostics. Held in memory only.
/// </summary>
public sealed class SignInProtocols(IClock clock)
{
    /// <summary>How long a person's recorded sign-in stands before a request of theirs is read again.</summary>
    public static readonly TimeSpan Refresh = TimeSpan.FromMinutes(5);

    /// <summary>The protocols in the order they're shown: the one wanted first.</summary>
    public static readonly IReadOnlyList<SignInProtocol> Shown = [SignInProtocol.Kerberos, SignInProtocol.Ntlm, SignInProtocol.Unknown];

    private readonly ConcurrentDictionary<string, SignInSeen> _byUser = new(StringComparer.OrdinalIgnoreCase);

    public static string Name(SignInProtocol protocol) => protocol switch
    {
        SignInProtocol.Kerberos => "Kerberos",
        SignInProtocol.Ntlm => "NTLM",
        _ => "Unknown",
    };

    /// <summary>
    /// The protocol an <c>Authorization</c> header carries: a raw NTLM message (<c>NTLMSSP</c>, sent alone or inside
    /// Negotiate) is NTLM; a Negotiate token with a Kerberos ticket (the Kerberos mechanism's OID, standard or the
    /// Microsoft variant) is Kerberos. Null when there's no Windows token in it to read.
    /// </summary>
    public static SignInProtocol? FromAuthorizationHeader(string? header)
    {
        if (string.IsNullOrWhiteSpace(header)) return null;
        var space = header.IndexOf(' ');
        if (space <= 0) return null;
        var scheme = header[..space];
        if (!scheme.Equals("Negotiate", StringComparison.OrdinalIgnoreCase) && !scheme.Equals("NTLM", StringComparison.OrdinalIgnoreCase)
            && !scheme.Equals("Kerberos", StringComparison.OrdinalIgnoreCase))
            return null;
        byte[] token;
        try { token = Convert.FromBase64String(header[(space + 1)..].Trim()); }
        catch (FormatException) { return SignInProtocol.Unknown; }
        // An NTLM message first: a Negotiate token that offers Kerberos still lists NTLM among its mechanisms, but carries
        // an NTLM message only when it's using NTLM.
        if (token.AsSpan().IndexOf(NtlmSignature) >= 0) return SignInProtocol.Ntlm;
        if (token.AsSpan().IndexOf(KerberosOid) >= 0 || token.AsSpan().IndexOf(MicrosoftKerberosOid) >= 0) return SignInProtocol.Kerberos;
        return scheme.Equals("NTLM", StringComparison.OrdinalIgnoreCase) ? SignInProtocol.Ntlm : SignInProtocol.Unknown;
    }

    // "NTLMSSP\0", the signature every NTLM message starts with.
    private static readonly byte[] NtlmSignature = "NTLMSSP\0"u8.ToArray();
    // 1.2.840.113554.1.2.2, Kerberos v5, and 1.2.840.48018.1.2.2, the variant Windows offers too: each as its DER encoding.
    private static readonly byte[] KerberosOid = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];
    private static readonly byte[] MicrosoftKerberosOid = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02];

    /// <summary>The protocol a Windows logon's package names (<see cref="WindowsIdentity.AuthenticationType"/>).</summary>
    public static SignInProtocol FromPackage(string? package) => package?.Trim() switch
    {
        { } p when p.Equals("Kerberos", StringComparison.OrdinalIgnoreCase) => SignInProtocol.Kerberos,
        { } p when p.Equals("NTLM", StringComparison.OrdinalIgnoreCase) => SignInProtocol.Ntlm,
        _ => SignInProtocol.Unknown,
    };

    /// <summary>Whether a request of this person's should be read: none recorded yet, or not for <see cref="Refresh"/>.</summary>
    public bool Due(string userId) =>
        !_byUser.TryGetValue(userId, out var seen) || clock.UtcNow - seen.AtUtc >= Refresh;

    /// <summary>Records a person's sign-in. An Unknown doesn't replace a protocol already known for them.</summary>
    public void Record(string userId, SignInProtocol protocol, string? host)
    {
        var now = clock.UtcNow;
        _byUser.AddOrUpdate(userId, new SignInSeen(protocol, host, now),
            (_, before) => protocol == SignInProtocol.Unknown && before.Protocol != SignInProtocol.Unknown
                ? before with { AtUtc = now }
                : new SignInSeen(protocol, host, now));
    }

    /// <summary>A person's latest sign-in, or null when none has been seen since the app started.</summary>
    public SignInSeen? For(string userId) => _byUser.TryGetValue(userId, out var seen) ? seen : null;

    /// <summary>How many people last signed in with each protocol, in <see cref="Shown"/> order, with zeros.</summary>
    public IReadOnlyList<SignInProtocolCount> Snapshot()
    {
        var latest = _byUser.Values.ToList();
        return [.. Shown.Select(p => new SignInProtocolCount(p, Name(p), latest.Count(s => s.Protocol == p)))];
    }

    /// <summary>The host names people asked for that ended in NTLM, most used first.</summary>
    public IReadOnlyList<string> NtlmHosts() =>
        [.. _byUser.Values.Where(s => s.Protocol == SignInProtocol.Ntlm && !string.IsNullOrWhiteSpace(s.Host))
            .GroupBy(s => s.Host!, StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Count()).Select(g => g.Key)];

    /// <summary>
    /// What makes Kerberos work: an HTTP/&lt;host&gt; SPN on the account that decrypts the tickets (this server's
    /// computer account with IIS's defaults), and the site opened by that name from a domain machine.
    /// </summary>
    public static string Fix(string? host, string machineAccount)
    {
        var name = string.IsNullOrWhiteSpace(host) ? "<host>" : host;
        return $"Kerberos needs the SPN HTTP/{name} on the account that decrypts the tickets: with IIS's defaults (kernel-mode "
            + $"authentication on, useAppPoolCredentials off) this server's computer account, so a domain admin runs "
            + $"setspn -S HTTP/{name} {machineAccount}. Then open CaseBook by that name, not an IP address, from a domain-joined "
            + "machine; a browser on the server itself uses NTLM even then. Sign out of Windows, or run klist purge, for a client "
            + "to ask for a ticket again.";
    }

    /// <summary>This server's computer account (DOMAIN\NAME$), which decrypts Kerberos tickets with IIS's defaults.</summary>
    public static string MachineAccount => $"{Environment.UserDomainName}\\{Environment.MachineName}$";
}

/// <summary>
/// Records the protocol of each Windows sign-in in <see cref="SignInProtocols"/>, at most once per person per
/// <see cref="SignInProtocols.Refresh"/>. The <c>Authorization</c> header says which, on the request that carries one (the
/// first on a connection); otherwise the logon's package, which Windows may not tell an app pool that isn't an
/// administrator. API tokens and the development sign-in aren't Windows sign-ins and aren't recorded.
/// </summary>
public sealed class SignInProtocolMiddleware(RequestDelegate next, SignInProtocols protocols)
{
    public Task InvokeAsync(HttpContext context)
    {
        if (OperatingSystem.IsWindows()) Observe(context);
        return next(context);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private void Observe(HttpContext context)
    {
        var windows = context.User.Identities.OfType<WindowsIdentity>().FirstOrDefault(i => i.IsAuthenticated);
        if (windows is null) return;
        // The same id UserMirrorMiddleware and CurrentUser use.
        var userId = context.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? windows.Name;
        if (string.IsNullOrEmpty(userId)) return;
        Observe(protocols, userId, context.Request.Headers.Authorization, context.Request.Host.Host, () => Package(windows));
    }

    /// <summary>
    /// Records one Windows sign-in: the header's protocol when it carries a token that says, else, when the person is
    /// <see cref="SignInProtocols.Due"/>, what <paramref name="package"/> reads from the logon (asked only then).
    /// </summary>
    public static void Observe(SignInProtocols protocols, string userId, string? authorization, string? host, Func<SignInProtocol> package)
    {
        var fromHeader = SignInProtocols.FromAuthorizationHeader(authorization);
        if (fromHeader is { } known && known != SignInProtocol.Unknown)
            protocols.Record(userId, known, host);
        else if (protocols.Due(userId))
            protocols.Record(userId, package(), host);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static SignInProtocol Package(WindowsIdentity identity)
    {
        try { return SignInProtocols.FromPackage(identity.AuthenticationType); }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or InvalidOperationException
                                       or System.ComponentModel.Win32Exception)
        {
            return SignInProtocol.Unknown;
        }
    }
}
