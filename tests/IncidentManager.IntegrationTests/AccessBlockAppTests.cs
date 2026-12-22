using System.Net;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using AwesomeAssertions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Admin;
using IncidentManager.Application.Security;
using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;
using IncidentManager.Web.Security;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>S-25 (ADR 0020): a block over HTTP and on the circuit's own connection, in the real app (dev sign-in, as
/// <c>?as=</c> names someone).</summary>
public sealed class AccessBlockAppTests : IDisposable
{
    private const string Handshake = "{\"protocol\":\"blazorpack\",\"version\":1}\u001e";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "casebook-access-block", Guid.NewGuid().ToString("N"));
    private readonly WebApplicationFactory<Program> _app;
    private readonly HttpClient _client;

    public AccessBlockAppTests()
    {
        Directory.CreateDirectory(_dir);
        _app = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Default", $"Data Source={Path.Combine(_dir, "casebook.db")}");
            b.UseSetting("Database:Provider", "Sqlite");
            b.UseSetting("EvidenceStore:RootPath", Path.Combine(_dir, "evidence"));
            b.UseSetting("ReportOutput:RootPath", Path.Combine(_dir, "reports"));
            b.UseSetting("ReportBranding:RootPath", Path.Combine(_dir, "branding"));
            b.UseSetting("Integrity:SigningKeyPath", Path.Combine(_dir, "keys", "seal-signing.pem"));
            b.UseSetting("Integrity:ExportPath", Path.Combine(_dir, "seals"));
            b.UseSetting("Integrity:AutoSeal:Enabled", "false");
        });
        _client = _app.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    public void Dispose()
    {
        _client.Dispose();
        _app.Dispose();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { /* a file still held; the temp folder keeps it */ }
    }

    private static string Someone(string name) => name + Guid.NewGuid().ToString("N")[..6];

    private OpenConnections Open => _app.Services.GetRequiredService<OpenConnections>();

    private bool Connected(string who) => Open.People.Any(p => p.UserId == "dev:" + who);

    // As an administrator: the service with a stand-in user, as a test has no signed-in circuit to make it from.
    private async Task<T> AsAdmin<T>(Func<AccessBlockService, Task<T>> what)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        var sp = scope.ServiceProvider;
        return await what(new AccessBlockService(sp.GetRequiredService<IAppDbContextFactory>(),
            new TestCurrentUser { UserId = "dev:the-admin", RoleSet = [AppRole.SysAdmin] }, sp.GetRequiredService<IAccessBlocks>(),
            sp.GetRequiredService<IClock>(), sp.GetService<ISecurityEventSink>()));
    }

    private Task<AccessBlock> Block(string who) => AsAdmin(s => s.BlockAsync("dev:" + who, "Under investigation", confirmed: true));

    [Fact]
    public async Task A_blocked_person_is_refused_everywhere_and_sees_the_ordinary_no_access_page_without_a_circuit()
    {
        await RunWithin(async () =>
        {
            var who = Someone("quiet");
            (await _client.GetAsync($"/cases?as={who}")).StatusCode.Should().Be(HttpStatusCode.OK);
            (await _client.GetStringAsync($"/access-denied?as={who}")).Should().Contain("<!--Blazor:", "an interactive page, for someone not blocked");

            var block = await Block(who);

            var page = await _client.GetAsync($"/cases?as={who}");
            page.StatusCode.Should().Be(HttpStatusCode.Redirect);
            page.Headers.Location!.OriginalString.Should().Contain("/access-denied");
            var denied = await _client.GetAsync($"/access-denied?as={who}");
            denied.StatusCode.Should().Be(HttpStatusCode.OK);
            var html = await denied.Content.ReadAsStringAsync();
            html.Should().NotContain("Under investigation").And.NotContain("blocked", "nothing tells them");
            html.Should().NotContain("<!--Blazor:", "drawn without a circuit, which would be refused");
            (await _client.GetAsync($"/export/access-review.csv?as={who}")).IsSuccessStatusCode.Should().BeFalse();
            (await _client.PostAsync($"/_blazor/negotiate?negotiateVersion=1&as={who}", null)).StatusCode.Should().Be(HttpStatusCode.Forbidden);

            (await _client.GetAsync($"/cases?as={who}x")).StatusCode.Should().Be(HttpStatusCode.OK, "nobody else is blocked");
            await AsAdmin(async s => { await s.LiftAsync(block.Id); return true; });
            (await _client.GetAsync($"/cases?as={who}")).StatusCode.Should().Be(HttpStatusCode.OK);
        });
    }

    // The connection Blazor's own script opens, as far as SignalR's handshake.
    private async Task<WebSocket> Connect(string who)
    {
        var socket = await _app.Server.CreateWebSocketClient().ConnectAsync(new Uri(_app.Server.BaseAddress, $"_blazor?as={who}"), CancellationToken.None);
        await socket.SendAsync(Encoding.UTF8.GetBytes(Handshake), WebSocketMessageType.Text, true, CancellationToken.None);
        return socket;
    }

    private static async Task<bool> Ends(WebSocket socket, TimeSpan within)
    {
        using var stop = new CancellationTokenSource(within);
        var buffer = new byte[4096];
        try
        {
            while ((await socket.ReceiveAsync(buffer, stop.Token)).MessageType != WebSocketMessageType.Close) { /* a keep-alive */ }
            return true;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return false; }
        catch (Exception ex) when (ex is WebSocketException or IOException) { return true; }
    }

    [Fact]
    public async Task Blocking_someone_drops_their_open_connection_and_nobody_elses()
    {
        await RunWithin(async () =>
        {
            var who = Someone("cut");
            using var theirs = await Connect(who);
            using var other = await Connect(who + "x");
            await Waits.Until(() => Connected(who) && Connected(who + "x"), what: "both connections to open");

            await Block(who);

            (await Ends(theirs, TimeSpan.FromSeconds(20))).Should().BeTrue("the hub filter aborts it");
            await Waits.Until(() => !Connected(who), what: "their connection to go");
            Connected(who + "x").Should().BeTrue();
            (await Ends(other, TimeSpan.FromMilliseconds(300))).Should().BeFalse();
            await this.Invoking(t => t.Connect(who)).Should().ThrowAsync<Exception>("the reconnect is refused");
        });
    }

    [Fact]
    public async Task Blocking_someone_ends_their_long_polling_connection()
    {
        await RunWithin(async () =>
        {
            var who = Someone("poll");
            var negotiated = await _client.PostAsync($"/_blazor/negotiate?negotiateVersion=1&as={who}", null);
            using var answer = JsonDocument.Parse(await negotiated.Content.ReadAsStringAsync());
            var url = $"/_blazor?id={Uri.EscapeDataString(answer.RootElement.GetProperty("connectionToken").GetString()!)}&as={who}";
            (await _client.GetAsync(url)).StatusCode.Should().Be(HttpStatusCode.OK, "the first poll returns at once");
            await _client.PostAsync(url, new StringContent(Handshake));
            await Waits.Until(() => Connected(who), what: "the connection to open");

            await Block(who);

            await Waits.Until(() => !Connected(who), what: "the connection to be dropped");
            (await _client.GetAsync(url)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        });
    }

    private static async Task RunWithin(Func<Task> test)
    {
        var run = test();
        if (await Task.WhenAny(run, Task.Delay(Waits.Hang)) != run) throw new TimeoutException("the app didn't answer in time (a deadlock?)");
        await run;
    }
}
