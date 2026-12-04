using AwesomeAssertions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.ApiTokens;
using IncidentManager.Application.Security;
using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Persistence;
using IncidentManager.Infrastructure.Persistence.Interceptors;
using IncidentManager.Infrastructure.Realtime;
using IncidentManager.Infrastructure.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Xunit;
using IncidentManager.Web.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace IncidentManager.IntegrationTests;

/// <summary>
/// PROD-34: API-token issuance, validation, and revocation. Tokens are opaque + stored hashed; personal
/// tokens can't exceed the creator's roles; authentication rejects unknown/expired/revoked tokens; create
/// and revoke are recorded in the audit chain.
/// </summary>
public sealed class ApiTokenTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly HashChainService _hasher = new();
    private readonly FixedClock _clock = new(new DateTimeOffset(2026, 9, 20, 12, 0, 0, TimeSpan.Zero));

    /// <summary>The UTC day <paramref name="days"/> after today on the test clock: what the token forms pick.</summary>
    private DateOnly Day(int days) => DateOnly.FromDateTime(_clock.UtcNow.UtcDateTime).AddDays(days);

    public ApiTokenTests()
    {
        _connection = new SqliteConnection("Data Source=:memory:");
        _connection.Open();
        using var _ = NewContext();
    }

    private AppDbContext NewContext()
    {
        var user = new TestCurrentUser { RoleSet = [AppRole.SysAdmin] };
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .AddInterceptors(new AuditChainInterceptor(_hasher, user, _clock, new CaseChangeNotifier()))
            .Options;
        var db = new AppDbContext(options);
        db.Database.EnsureCreated();
        return db;
    }

    private IAppDbContextFactory NewFactory(ICurrentUser user) =>
        new TestDbContextFactory(new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .AddInterceptors(new AuditChainInterceptor(_hasher, user, _clock, new CaseChangeNotifier()))
            .Options);

    private ApiTokenService NewService(AppDbContext db, ICurrentUser user) =>
        new(NewFactory(user), user, _clock, new FakeRoleDirectory());

    private static TestCurrentUser Admin() => new() { UserId = "admin1", DisplayName = "Admin One", RoleSet = [AppRole.SysAdmin] };
    private static TestCurrentUser Analyst() => new() { UserId = "analyst1", DisplayName = "Analyst One", RoleSet = [AppRole.Analyst] };

    /// <summary>Resolves role names to permissions from the code definitions (no DB role rows needed).</summary>
    private sealed class FakeRoleDirectory : IRoleDirectory
    {
        public IReadOnlySet<Permission> PermissionsForRoles(IEnumerable<string> roleNames) =>
            RoleDefinitions.PermissionsForRoleNames(roleNames);
        public IReadOnlySet<string> RolesForGroups(IEnumerable<string> adGroups) => new HashSet<string>();
        public void Invalidate() { }
    }

    [Fact]
    public async Task A_token_is_chained_with_its_hash_in_the_same_save_and_use_isnt_audited(/* REV-05, REV-06 */)
    {
        await using var db = NewContext();
        var svc = NewService(db, Admin());
        var created = await svc.CreateSystemAsync("XSIAM", ["Analyst"], Day(30));
        var row = await db.ApiTokens.AsNoTracking().SingleAsync();

        var entry = await db.AuditLog.AsNoTracking().SingleAsync(a => a.EntityType == nameof(ApiToken) && a.EntityId == row.Id.ToString());
        entry.Action.Should().Be(AuditAction.Create);
        entry.AfterJson.Should().Contain(row.RowHash!, "the chain holds the row's hash, which the record check compares")
            .And.NotContain(row.TokenHash, "the lookup key for the secret isn't copied into the trail");

        var before = await db.AuditLog.CountAsync();
        (await svc.AuthenticateAsync(created.Plaintext)).Should().NotBeNull();
        (await db.AuditLog.CountAsync()).Should().Be(before, "a call's last-used stamp isn't an audited change");
    }

    [Fact]
    public async Task A_system_token_belongs_to_the_admins_not_to_whoever_created_it(/* REV-06 */)
    {
        await using var db = NewContext();
        var admin = Admin();
        var made = await NewService(db, admin).CreateSystemAsync("XSIAM", ["Analyst"], Day(30));

        var demoted = new TestCurrentUser { UserId = admin.UserId, DisplayName = admin.DisplayName, RoleSet = [AppRole.Analyst] };
        var svc = NewService(db, demoted);
        (await svc.ListMineAsync()).Should().BeEmpty();
        var revoke = async () => await svc.RevokeAsync(made.Token.Id);
        await revoke.Should().ThrowAsync<ForbiddenException>();
    }

    [Fact]
    public void A_generated_token_is_opaque_and_its_hash_round_trips()
    {
        var (plaintext, prefix, hash) = ApiTokenService.NewToken();
        plaintext.Should().StartWith("cbk_");
        prefix.Should().Be(plaintext[..12]);
        ApiTokenService.HashToken(plaintext).Should().Be(hash);
        hash.Should().NotContain(plaintext[4..]); // the secret isn't recoverable from the stored hash
        ApiTokenService.NewToken().Plaintext.Should().NotBe(plaintext); // random each time
    }

    [Fact]
    public async Task A_system_token_authenticates_with_its_granted_permissions_and_is_audited()
    {
        await using var db = NewContext();
        var svc = NewService(db, Admin());

        var created = await svc.CreateSystemAsync("XSIAM-Prod", ["IncidentCommander"],
            Day(30));

        var auth = await svc.AuthenticateAsync(created.Plaintext);
        auth.Should().NotBeNull();
        auth!.OwnerUserId.Should().Be("apitoken:xsiam-prod");
        auth.Permissions.Should().Contain(Permission.EditCases);

        var chain = await db.AuditLog.AsNoTracking().OrderBy(a => a.Sequence).ToListAsync();
        chain.Should().Contain(a => a.EntityType == nameof(ApiToken) && a.Action == AuditAction.Create);
        _hasher.VerifyChain(chain).IsValid.Should().BeTrue();
    }

    [Fact]
    public async Task Authentication_rejects_unknown_expired_and_revoked_tokens()
    {
        await using var db = NewContext();
        var svc = NewService(db, Admin());

        (await svc.AuthenticateAsync("cbk_not-a-real-token")).Should().BeNull();

        // Revoked
        var revoked = await svc.CreateSystemAsync("ToRevoke", ["Analyst"], Day(30));
        var revokedId = (await svc.ListAllAsync()).Single(t => t.Name == "ToRevoke").Id;
        await svc.RevokeAsync(revokedId);
        (await svc.AuthenticateAsync(revoked.Plaintext)).Should().BeNull();

        // Expired: valid through the end of the day it was picked for (BUG-717), but not after.
        var shortLived = await svc.CreateSystemAsync("ShortLived", ["Analyst"], Day(1));
        _clock.UtcNow = new DateTimeOffset(Day(1).ToDateTime(new TimeOnly(23, 59, 59)), TimeSpan.Zero);
        (await svc.AuthenticateAsync(shortLived.Plaintext)).Should().NotBeNull();
        _clock.UtcNow = new DateTimeOffset(Day(1).AddDays(1).ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);
        (await svc.AuthenticateAsync(shortLived.Plaintext)).Should().BeNull();
    }

    [Fact]
    public async Task A_personal_token_cannot_grant_roles_the_user_lacks()
    {
        await using var db = NewContext();
        var analyst = Analyst();
        var svc = NewService(db, analyst);

        var tooMuch = async () => await svc.CreatePersonalAsync("mine", ["SysAdmin"], Day(30));
        await tooMuch.Should().ThrowAsync<ArgumentException>();

        var created = await svc.CreatePersonalAsync("mine", ["Analyst"], Day(30));
        var auth = await svc.AuthenticateAsync(created.Plaintext);
        auth!.OwnerUserId.Should().Be("analyst1"); // attributes to the user
        auth.Permissions.Should().Contain(Permission.EditCases);
        auth.Permissions.Should().NotContain(Permission.Administer);
    }

    [Fact]
    public async Task A_personal_token_can_carry_a_custom_role_the_user_holds()
    {
        // S-14: custom roles count as the user's own roles.
        await using var db = NewContext();
        var analyst = Analyst();
        analyst.CustomRoleNames = ["Insider Response"];
        var svc = NewService(db, analyst);

        var created = await svc.CreatePersonalAsync("mine", ["Insider Response"], Day(30));

        created.Token.Roles.Should().Equal("Insider Response");
    }

    [Fact]
    public async Task A_rejected_token_is_streamed_to_the_siem_without_the_secret()
    {
        // S-19: the real auth handler, with a capturing sink.
        await using var db = NewContext();
        var sink = new CapturingSecurityEventSink();
        var sp = new ServiceCollection()
            .AddOptions()
            .AddSingleton<ISecurityEventSink>(sink)
            .AddSingleton(NewService(db, Admin()))
            .BuildServiceProvider();

        var http = new Microsoft.AspNetCore.Http.DefaultHttpContext { RequestServices = sp };
        const string bogus = "cbk_thisIsNotARealTokenAtAll_0123456789";
        http.Request.Headers.Authorization = "Bearer " + bogus;
        http.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("10.1.2.3");

        var handler = new ApiKeyAuthenticationHandler(
            sp.GetRequiredService<IOptionsMonitor<AuthenticationSchemeOptions>>(),
            NullLoggerFactory.Instance, System.Text.Encodings.Web.UrlEncoder.Default);
        await handler.InitializeAsync(new AuthenticationScheme(
            ApiKeyAuthenticationHandler.SchemeName, null, typeof(ApiKeyAuthenticationHandler)), http);

        var result = await handler.AuthenticateAsync();

        result.Succeeded.Should().BeFalse();
        var e = sink.Events.Should().ContainSingle(x => x.Action == "ApiTokenRejected").Subject;
        e.EventId.Should().Be(SecurityEventIds.AuthenticationFailed);
        e.Detail.Should().Contain(bogus[..12]).And.Contain("10.1.2.3").And.NotContain(bogus[12..]);
    }

    [Fact]
    public async Task Token_lifetimes_are_capped()
    {
        // S-11: personal ≤ 90 days, system ≤ 1 year.
        await using var db = NewContext();
        await NewService(db, Analyst()).Invoking(s => s.CreatePersonalAsync("long", ["Analyst"], Day(120)))
            .Should().ThrowAsync<ArgumentException>().WithMessage("*90 days*");
        await NewService(db, Admin()).Invoking(s => s.CreateSystemAsync("Forever", ["Analyst"], Day(3 * 365)))
            .Should().ThrowAsync<ArgumentException>().WithMessage("*365 days*");
        (await NewService(db, Admin()).CreateSystemAsync("Annual", ["Analyst"], Day(365))).Plaintext
            .Should().StartWith("cbk_");
    }

    private sealed class MirrorDirectory : IUserDirectory
    {
        public Dictionary<string, string> Roles { get; } = new();
        public Task TouchAsync(string userId, string displayName, string? upn, string? email, string rolesCsv, CancellationToken ct = default) => Task.CompletedTask;
        public IReadOnlyList<UserSummary> All() => [];
        public UserSummary? Resolve(string userId) =>
            Roles.TryGetValue(userId, out var csv) ? new UserSummary(userId, userId, null, null, csv) : null;
        public string DisplayFor(string? userId) => userId ?? "—";
        public string? EmailFor(string userId) => null;
        public void Invalidate() { }
    }

    [Fact]
    public async Task A_personal_token_only_carries_roles_its_owner_still_holds()
    {
        // S-11: token roles are intersected with the owner's current roles (the user mirror).
        await using var db = NewContext();
        var mirror = new MirrorDirectory();
        mirror.Roles["analyst1"] = "Analyst,IncidentCommander";
        var owner = Analyst();
        owner.RoleSet = [AppRole.Analyst, AppRole.IncidentCommander];
        var svc = new ApiTokenService(NewFactory(owner), owner, _clock, new FakeRoleDirectory(), users: mirror);
        var created = await svc.CreatePersonalAsync("mine", ["Analyst", "IncidentCommander"], Day(30));

        (await svc.AuthenticateAsync(created.Plaintext))!.Permissions.Should().Contain(Permission.ApproveReports);

        mirror.Roles["analyst1"] = "Analyst";   // lost Incident Commander in AD
        var auth = await svc.AuthenticateAsync(created.Plaintext);
        auth!.Permissions.Should().Contain(Permission.EditCases).And.NotContain(Permission.ApproveReports);

        mirror.Roles["analyst1"] = "";          // no CaseBook roles left
        (await svc.AuthenticateAsync(created.Plaintext)).Should().BeNull();

        mirror.Roles.Remove("analyst1");        // unknown to the directory
        (await svc.AuthenticateAsync(created.Plaintext)).Should().BeNull();
    }

    [Fact]
    public async Task Two_active_system_tokens_cant_share_an_identity(/* WF-47 */)
    {
        await using var db = NewContext();
        var svc = NewService(db, Admin());
        await svc.CreateSystemAsync("Splunk SOAR", ["Analyst"], Day(30));

        foreach (var alike in new[] { "Splunk-SOAR", "splunk soar", "Splunk SOAR" })
            await svc.Invoking(s => s.CreateSystemAsync(alike, ["Analyst"], Day(30)))
                .Should().ThrowAsync<ArgumentException>();
        (await svc.CreateSystemAsync("Splunk SOAR 2", ["Analyst"], Day(30))).Token.Name.Should().Be("Splunk SOAR 2");
    }

    [Fact]
    public async Task An_expired_system_token_doesnt_hold_its_name()
    {
        await using var db = NewContext();
        var svc = NewService(db, Admin());
        await svc.CreateSystemAsync("Splunk SOAR", ["Analyst"], Day(1));
        _clock.UtcNow = _clock.UtcNow.AddDays(3);

        var reissued = await svc.CreateSystemAsync("Splunk SOAR", ["Analyst"], Day(30));
        (await svc.AuthenticateAsync(reissued.Plaintext))!.OwnerUserId.Should().Be("apitoken:splunk-soar");
    }

    [Fact]
    public async Task Only_an_admin_can_create_a_system_token()
    {
        await using var db = NewContext();
        var svc = NewService(db, Analyst());
        var act = async () => await svc.CreateSystemAsync("Nope", ["Analyst"], Day(30));
        await act.Should().ThrowAsync<ForbiddenException>();
    }

    [Fact]
    public async Task Only_an_admin_can_list_every_token()
    {
        // Administration → API tokens requires Administer; the service asserts it too, for any other caller.
        await using var db = NewContext();
        await NewService(db, Admin()).CreateSystemAsync("Integration", ["Analyst"], Day(30));

        var manager = new TestCurrentUser { UserId = "mgr1", RoleSet = [AppRole.Manager] };
        await NewService(db, manager).Invoking(s => s.ListAllAsync()).Should().ThrowAsync<ForbiddenException>();
        (await NewService(db, Admin()).ListAllAsync()).Should().ContainSingle(t => t.Name == "Integration");
    }

    [Fact]
    public async Task A_token_picked_to_expire_on_a_day_works_through_the_end_of_that_day(/* BUG-717 */)
    {
        await using var db = NewContext();
        var made = await NewService(db, Analyst()).CreatePersonalAsync("mine", ["Analyst"], Day(90));
        (await NewService(db, Admin()).ListAllAsync()).Single(t => t.Name == "mine").ExpiresAtUtc
            .Should().Be(new DateTimeOffset(Day(90).ToDateTime(TimeOnly.MaxValue), TimeSpan.Zero));
        await NewService(db, Analyst()).Invoking(s => s.CreatePersonalAsync("long", ["Analyst"], Day(91)))
            .Should().ThrowAsync<ArgumentException>().WithMessage("*90 days*");
        made.Plaintext.Should().StartWith("cbk_");
    }

    [Fact]
    public async Task Expiry_must_be_in_the_future()
    {
        await using var db = NewContext();
        var svc = NewService(db, Admin());
        var act = async () => await svc.CreateSystemAsync("Past", ["Analyst"], Day(-1));
        await act.Should().ThrowAsync<ArgumentException>();
    }

    /// <summary>Maps the group "SOC-Commanders" to Analyst + IncidentCommander and "SOC-Analysts" to Analyst.</summary>
    private sealed class GroupRoleDirectory : IRoleDirectory
    {
        public bool CommandersMapped { get; set; } = true;
        public IReadOnlySet<Permission> PermissionsForRoles(IEnumerable<string> roleNames) => RoleDefinitions.PermissionsForRoleNames(roleNames);
        public IReadOnlySet<string> RolesForGroups(IEnumerable<string> adGroups)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var g in adGroups)
            {
                if (g == "S-1-5-21-COMMANDERS" && CommandersMapped) { set.Add("Analyst"); set.Add("IncidentCommander"); }
                if (g == "S-1-5-21-ANALYSTS") set.Add("Analyst");
            }
            return set;
        }
        public void Invalidate() { }
    }

    [Fact]
    public async Task A_personal_token_follows_its_owners_account_in_AD()
    {
        // BUG-20: the mirror only moves when the owner signs in, so a leaver kept their roles on their tokens for up to 90 days.
        await using var db = NewContext();
        AdTokenOwnerCheck.AccountGroups? account = new(true, ["S-1-5-21-COMMANDERS"]);
        var lookups = 0;
        var adDown = false;
        var ad = new AdTokenOwnerCheck(new GroupRoleDirectory(), _clock, lookup: _ =>
        {
            lookups++;
            if (adDown) throw new InvalidOperationException("The server is not operational.");
            return account;
        });
        var owner = Analyst();
        owner.RoleSet = [AppRole.Analyst, AppRole.IncidentCommander];
        var svc = new ApiTokenService(NewFactory(owner), owner, _clock, new FakeRoleDirectory(), users: new MirrorDirectory(), owners: ad);
        var token = (await svc.CreatePersonalAsync("mine", ["Analyst", "IncidentCommander"], Day(30))).Plaintext;

        (await svc.AuthenticateAsync(token))!.Permissions.Should().Contain(Permission.ApproveReports);

        // Removed from the commanders group: once the cached answer is stale, the token keeps Analyst only.
        account = new(true, ["S-1-5-21-ANALYSTS"]);
        (await svc.AuthenticateAsync(token))!.Permissions.Should().Contain(Permission.ApproveReports, "the answer is reused for 15 minutes");
        lookups.Should().Be(1);
        _clock.UtcNow += AdTokenOwnerCheck.Fresh;
        (await svc.AuthenticateAsync(token))!.Permissions.Should().Contain(Permission.EditCases).And.NotContain(Permission.ApproveReports);

        // AD unreachable: the last answer stands for up to a day, then the token is refused rather than trusted.
        adDown = true;
        _clock.UtcNow += AdTokenOwnerCheck.Fresh;
        (await svc.AuthenticateAsync(token)).Should().NotBeNull();
        _clock.UtcNow += AdTokenOwnerCheck.LastKnownLimit;
        (await svc.AuthenticateAsync(token)).Should().BeNull();
        // WF-57: choosing who gets an email doesn't fail closed: with AD out of reach the directory can't say, and the
        // user mirror stands.
        (await ad.CheckRecipientAsync("analyst1")).Should().BeNull();
        (await ad.CheckAsync("analyst1"))!.Active.Should().BeFalse("a token still fails closed");

        // Disabled in AD: refused.
        adDown = false;
        account = new(false, ["S-1-5-21-ANALYSTS"]);
        (await svc.AuthenticateAsync(token)).Should().BeNull();
    }

    [Fact]
    public async Task A_removed_AD_mapping_applies_to_a_personal_token_at_once()
    {
        // BUG-266: the owner's resolved roles were cached for 15 minutes (a day while AD was down), so a group→role mapping
        // an administrator removed kept granting through the token after signed-in sessions had lost it.
        await using var db = NewContext();
        var groups = new GroupRoleDirectory();
        var lookups = 0;
        var ad = new AdTokenOwnerCheck(groups, _clock, lookup: _ => { lookups++; return new(true, ["S-1-5-21-COMMANDERS", "S-1-5-21-ANALYSTS"]); });
        var owner = Analyst();
        owner.RoleSet = [AppRole.Analyst, AppRole.IncidentCommander];
        var svc = new ApiTokenService(NewFactory(owner), owner, _clock, new FakeRoleDirectory(), users: new MirrorDirectory(), owners: ad);
        var token = (await svc.CreatePersonalAsync("mine", ["Analyst", "IncidentCommander"], Day(30))).Plaintext;
        (await svc.AuthenticateAsync(token))!.Permissions.Should().Contain(Permission.ApproveReports);

        groups.CommandersMapped = false;
        (await svc.AuthenticateAsync(token))!.Permissions.Should().NotContain(Permission.ApproveReports);
        lookups.Should().Be(1, "the directory's answer (the groups) is still reused");
    }

    [Fact]
    public async Task An_unreachable_directory_isnt_asked_again_for_a_minute()
    {
        // BUG-292: a failure wasn't remembered, so every call during an outage waited out its own lookup.
        var lookups = 0;
        var ad = new AdTokenOwnerCheck(new GroupRoleDirectory(), _clock, lookup: _ =>
        {
            lookups++;
            throw new InvalidOperationException("The server is not operational.");
        });
        (await ad.CheckRecipientAsync("analyst1")).Should().BeNull();
        (await ad.CheckRecipientAsync("analyst1")).Should().BeNull();
        lookups.Should().Be(1);
        _clock.UtcNow += AdTokenOwnerCheck.RetryAfterFailure;
        (await ad.CheckRecipientAsync("analyst1")).Should().BeNull();
        lookups.Should().Be(2);
    }

    [Fact]
    public async Task A_directory_that_hangs_counts_as_unreachable_and_isnt_asked_again_while_blocked(/* BUG-469 */)
    {
        using var release = new ManualResetEventSlim();
        var lookups = 0;
        var entered = new Entered();
        var ad = new AdTokenOwnerCheck(new GroupRoleDirectory(), _clock, time: new FastTimers(), lookup: _ =>
        {
            Interlocked.Increment(ref lookups);
            entered.Signal();
            release.Wait(TimeSpan.FromSeconds(30));   // the DC hangs
            return new(true, ["S-1-5-21-COMMANDERS"]);
        });

        var token = ad.CheckAsync("analyst1");
        var recipient = ad.CheckRecipientAsync("analyst1");
        (await token)!.Active.Should().BeFalse("a token fails closed");
        (await recipient).Should().BeNull("choosing a recipient fails open");
        // C17: the (fast) timeout can fire before the lookup's thread starts; read the count once it has.
        await entered.WaitAsync();
        lookups.Should().Be(1, "callers for the same account share one lookup");

        _clock.UtcNow += AdTokenOwnerCheck.RetryAfterFailure;
        (await ad.CheckRecipientAsync("analyst1")).Should().BeNull();
        lookups.Should().Be(1, "the blocked lookup isn't joined by another");

        // Once it returns, its place is freed and the next check after the minute asks again.
        release.Set();
        var deadline = DateTime.UtcNow.AddSeconds(10);
        OwnerAccess? again;
        do { _clock.UtcNow += AdTokenOwnerCheck.RetryAfterFailure; again = await ad.CheckAsync("analyst1"); await Task.Delay(20); }
        while (again?.Active != true && DateTime.UtcNow < deadline);
        again!.Active.Should().BeTrue();
        lookups.Should().Be(2);
    }

    [Fact]
    public async Task Once_enough_lookups_are_blocked_no_more_are_started(/* BUG-469 */)
    {
        using var release = new ManualResetEventSlim();
        var lookups = 0;
        var entered = new Entered(AdTokenOwnerCheck.MaxHung);
        var ad = new AdTokenOwnerCheck(new GroupRoleDirectory(), _clock, time: new FastTimers(), lookup: _ =>
        {
            Interlocked.Increment(ref lookups);
            entered.Signal();
            release.Wait(TimeSpan.FromSeconds(30));
            return new(true, []);
        });
        for (var i = 0; i < AdTokenOwnerCheck.MaxHung; i++)
            (await ad.CheckRecipientAsync($"user{i}")).Should().BeNull();

        (await ad.CheckAsync("another"))!.Active.Should().BeFalse();
        await entered.WaitAsync();   // C17: each blocked lookup's thread has started, so the count is settled
        lookups.Should().Be(AdTokenOwnerCheck.MaxHung, "no thread more is given to a directory that isn't answering");
        release.Set();
    }

    [Fact]
    public async Task A_hung_domain_doesnt_stop_lookups_in_another(/* BUG-469 follow-up */)
    {
        using var release = new ManualResetEventSlim();
        var lookups = new System.Collections.Concurrent.ConcurrentBag<string>();
        var ad = new AdTokenOwnerCheck(new GroupRoleDirectory(), _clock, time: new FastTimers(), lookup: id =>
        {
            lookups.Add(id);
            if (id.StartsWith("PARTNER", StringComparison.Ordinal)) release.Wait(TimeSpan.FromSeconds(30));
            return new(true, []);
        });
        for (var i = 0; i < AdTokenOwnerCheck.MaxHung; i++)
            (await ad.CheckRecipientAsync($"PARTNER\\user{i}")).Should().BeNull();

        (await ad.CheckAsync("PARTNER\\another"))!.Active.Should().BeFalse("that domain isn't answering");
        (await ad.CheckAsync("CORP\\alice"))!.Active.Should().BeTrue("a healthy domain is still asked");
        lookups.Should().Contain("CORP\\alice").And.NotContain("PARTNER\\another");
        release.Set();
    }

    // The lookup timeout passes in a moment.
    private sealed class FastTimers : TimeProvider
    {
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            base.CreateTimer(callback, state, dueTime > TimeSpan.Zero ? TimeSpan.FromMilliseconds(50) : dueTime, period);
    }

    public void Dispose() => _connection.Dispose();
}
