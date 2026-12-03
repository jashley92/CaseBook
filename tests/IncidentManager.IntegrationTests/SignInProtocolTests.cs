using System.Text;
using AwesomeAssertions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Web.Security;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>
/// Which protocol a Windows sign-in used, for Diagnostics: Kerberos, or NTLM where Negotiate fell back without saying so
/// (no SPN for the host name, an IP address, a machine outside the domain, the server itself).
/// </summary>
public sealed class SignInProtocolTests
{
    private sealed class Clock : IClock { public DateTimeOffset UtcNow { get; set; } = new(2026, 12, 3, 9, 0, 0, TimeSpan.Zero); }

    // A Negotiate (SPNEGO) token as a browser sends it with a Kerberos ticket: the GSS-API header, SPNEGO's OID, then
    // the mechanisms offered, the Microsoft Kerberos OID first and NTLM's among them, and the ticket.
    private static readonly byte[] SpnegoKerberos =
    [
        0x60, 0x82, 0x01, 0x00, 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02, 0xA0, 0x81, 0xF0, 0x30, 0x81, 0xED, 0xA0, 0x30, 0x30, 0x2E,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02,
        0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A,
        0xA2, 0x10, 0x04, 0x0E, 0x60, 0x0C, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x01, 0x00,
    ];

    // NTLM's first message (NEGOTIATE_MESSAGE), as a browser sends it alone when it can't get a Kerberos ticket.
    private static readonly byte[] NtlmNegotiate = [.. Encoding.ASCII.GetBytes("NTLMSSP\0"), 0x01, 0x00, 0x00, 0x00, 0x97, 0x82, 0x08, 0xE2];

    // The same NTLM message wrapped in SPNEGO, offering NTLM's OID only.
    private static readonly byte[] SpnegoNtlm =
    [
        0x60, 0x40, 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02, 0xA0, 0x36, 0x30, 0x34, 0xA0, 0x0E, 0x30, 0x0C,
        0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A, 0xA2, 0x22, 0x04, 0x20,
        .. NtlmNegotiate,
    ];

    [Fact]
    public void The_Authorization_header_says_Kerberos_or_NTLM()
    {
        SignInProtocols.FromAuthorizationHeader("Negotiate " + Convert.ToBase64String(SpnegoKerberos)).Should().Be(SignInProtocol.Kerberos);
        SignInProtocols.FromAuthorizationHeader("Negotiate " + Convert.ToBase64String(NtlmNegotiate)).Should().Be(SignInProtocol.Ntlm,
            "Windows sends a bare NTLM message under Negotiate when it can't get a ticket");
        SignInProtocols.FromAuthorizationHeader("Negotiate " + Convert.ToBase64String(SpnegoNtlm)).Should().Be(SignInProtocol.Ntlm);
        SignInProtocols.FromAuthorizationHeader("NTLM " + Convert.ToBase64String(NtlmNegotiate)).Should().Be(SignInProtocol.Ntlm);

        SignInProtocols.FromAuthorizationHeader(null).Should().BeNull();
        SignInProtocols.FromAuthorizationHeader("Bearer cbk_abc123").Should().BeNull("an API token isn't a Windows sign-in");
        SignInProtocols.FromAuthorizationHeader("Negotiate !!not-base64!!").Should().Be(SignInProtocol.Unknown);
        // A token that names neither: under the NTLM scheme it can only be NTLM; under Negotiate, nothing to go on.
        var opaque = Convert.ToBase64String([0x01, 0x02, 0x03, 0x04]);
        SignInProtocols.FromAuthorizationHeader("NTLM " + opaque).Should().Be(SignInProtocol.Ntlm);
        SignInProtocols.FromAuthorizationHeader("Negotiate " + opaque).Should().Be(SignInProtocol.Unknown);
        SignInProtocols.FromAuthorizationHeader("Negotiate").Should().BeNull("a scheme with no token says nothing");
    }

    [Fact]
    public void A_request_with_a_token_says_at_once_and_without_one_the_logon_is_asked_only_when_due()
    {
        var clock = new Clock();
        var protocols = new SignInProtocols(clock);
        var asked = 0;
        SignInProtocol Package() { asked++; return SignInProtocol.Ntlm; }

        // The first request on a connection carries the token: it decides, and the logon isn't asked.
        SignInProtocolMiddleware.Observe(protocols, "S-1-5-21-1", "Negotiate " + Convert.ToBase64String(SpnegoKerberos), "casebook.contoso.com", Package);
        protocols.For("S-1-5-21-1")!.Protocol.Should().Be(SignInProtocol.Kerberos);
        asked.Should().Be(0);

        // The connection's later requests carry none: the person isn't due yet, so nothing is read.
        SignInProtocolMiddleware.Observe(protocols, "S-1-5-21-1", null, "casebook.contoso.com", Package);
        asked.Should().Be(0);

        // Someone new with no token: the logon's package is read once, then not again until they're due.
        SignInProtocolMiddleware.Observe(protocols, "S-1-5-21-2", null, "10.0.0.5", Package);
        SignInProtocolMiddleware.Observe(protocols, "S-1-5-21-2", null, "10.0.0.5", Package);
        asked.Should().Be(1);
        protocols.For("S-1-5-21-2").Should().Be(new SignInSeen(SignInProtocol.Ntlm, "10.0.0.5", clock.UtcNow));

        clock.UtcNow += SignInProtocols.Refresh;
        SignInProtocolMiddleware.Observe(protocols, "S-1-5-21-2", null, "10.0.0.5", Package);
        asked.Should().Be(2);
    }

    [Fact]
    public void A_logon_package_names_the_protocol()
    {
        SignInProtocols.FromPackage("Kerberos").Should().Be(SignInProtocol.Kerberos);
        SignInProtocols.FromPackage("NTLM").Should().Be(SignInProtocol.Ntlm);
        SignInProtocols.FromPackage("Negotiate").Should().Be(SignInProtocol.Unknown);
        SignInProtocols.FromPackage(null).Should().Be(SignInProtocol.Unknown);
    }

    [Fact]
    public void Each_persons_latest_sign_in_counts_once_and_an_unknown_keeps_what_was_known()
    {
        var clock = new Clock();
        var protocols = new SignInProtocols(clock);
        protocols.Due("S-1-5-21-1").Should().BeTrue();

        protocols.Record("S-1-5-21-1", SignInProtocol.Ntlm, "casebook.contoso.com");
        protocols.Record("S-1-5-21-2", SignInProtocol.Kerberos, "casebook.contoso.com");
        protocols.Record("S-1-5-21-3", SignInProtocol.Ntlm, "10.0.0.5");
        protocols.Due("S-1-5-21-1").Should().BeFalse("it was just read");

        protocols.Record("S-1-5-21-1", SignInProtocol.Kerberos, "casebook.contoso.com");   // the SPN was added
        protocols.Record("S-1-5-21-2", SignInProtocol.Unknown, "casebook.contoso.com");

        protocols.For("S-1-5-21-1")!.Protocol.Should().Be(SignInProtocol.Kerberos);
        protocols.For("S-1-5-21-2")!.Protocol.Should().Be(SignInProtocol.Kerberos, "an unknown doesn't replace a protocol already known");
        protocols.For("S-1-5-21-9").Should().BeNull();
        protocols.Snapshot().Select(c => (c.Name, c.People)).Should().Equal(("Kerberos", 2), ("NTLM", 1), ("Unknown", 0));
        protocols.NtlmHosts().Should().Equal("10.0.0.5");

        clock.UtcNow += SignInProtocols.Refresh;
        protocols.Due("S-1-5-21-1").Should().BeTrue("a person's sign-in is read again after a while");
    }

    [Fact]
    public void The_fix_names_the_SPN_and_the_account_that_decrypts()
    {
        SignInProtocols.Fix("casebook.contoso.com", @"CONTOSO\WEB01$").Should()
            .Contain(@"setspn -S HTTP/casebook.contoso.com CONTOSO\WEB01$").And.Contain("klist purge");
        SignInProtocols.Fix(null, @"CONTOSO\WEB01$").Should().Contain("HTTP/<host>");
    }
}
