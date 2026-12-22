using System.Security.Claims;
using AwesomeAssertions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Admin;
using IncidentManager.Application.Integrity;
using IncidentManager.Application.Security;
using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;
using IncidentManager.Infrastructure.Persistence;
using IncidentManager.Infrastructure.Persistence.Interceptors;
using IncidentManager.Infrastructure.Realtime;
using IncidentManager.Infrastructure.Security;
using IncidentManager.Web.Security;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>S-25: AD as a test sets it: each account's state, "not found" unless named, or no answer at all.</summary>
internal sealed class FakeAccounts : IDirectoryAccounts
{
    public Dictionary<string, AccountStanding> Accounts { get; } = new(StringComparer.OrdinalIgnoreCase);
    public bool Down { get; set; }
    public List<string> Asked { get; } = [];

    /// <summary>How many calls go unanswered before it answers.</summary>
    public int Slow { get; set; }

    public void Set(string account, AccountState state, string? sid = null) => Accounts[account] = new(state, account, sid);

    public Task<AccountStanding> LookAsync(string account, string? sid = null)
    {
        lock (Asked) Asked.Add(account);
        return Task.FromResult(Down || Slow-- > 0 ? new(AccountState.NoAnswer) : Accounts.GetValueOrDefault(account) ?? new(AccountState.NotFound));
    }
}

/// <summary>S-25: a test database with the real role directory over it, and the services that block and unblock.</summary>
internal sealed class BlockBench : IDisposable
{
    public static readonly DateTimeOffset Start = new(2026, 12, 22, 15, 0, 0, TimeSpan.Zero);
    public const string Pat = @"CORP\pat", PatSid = "S-1-5-21-1000-2000-3000-1105";
    public const string AdminGroupSid = "S-1-5-21-1000-2000-3000-500";

    public TestCurrentUser Admin { get; } = new() { UserId = @"CORP\admin", RoleSet = [AppRole.SysAdmin] };
    public FixedClock Clock { get; } = new(Start);
    public FakeAccounts Ad { get; } = new();
    public CapturingSecurityEventSink Siem { get; } = new();
    public TestDatabase Db { get; }
    public ServiceProvider Services { get; }
    public RoleDirectory Directory { get; }

    public BlockBench(string provider = TestDatabase.Sqlite)
    {
        Db = TestDatabase.Open(provider, new AuditChainInterceptor(new HashChainService(), Admin, Clock, new CaseChangeNotifier()));
        using (var db = Db.NewContext())
        {
            RoleSeeder.SeedAsync(db, Clock, new RoleMappingOptions()).GetAwaiter().GetResult();
            db.RoleMappings.Add(new AdGroupRoleMapping { AdGroup = AdminGroupSid, RoleName = "SysAdmin", UpdatedBy = "t", UpdatedAtUtc = Start });
            db.SaveChanges();
        }
        Services = new ServiceCollection().AddScoped(_ => Db.NewContext()).BuildServiceProvider();
        Directory = new RoleDirectory(Services.GetRequiredService<IServiceScopeFactory>(), clock: Clock);
        Directory.Invalidate();
    }

    public AccessBlockService Service(bool ad = false, ICurrentUser? user = null) =>
        new(Db.Factory(), user ?? Admin, Directory, Clock, Siem, ad ? Ad : null);

    public AccessBlockUpkeep Upkeep => new(Db.Factory(), Directory, Clock, Siem);

    public static AccessBlock ARow(string userId = Pat) =>
        new() { UserId = userId, DisplayName = userId, Reason = "why", BlockedAtUtc = Start, BlockedBy = "dba" };

    public async Task Seen(string userId, string name)
    {
        await using var db = Db.NewContext();
        db.Users.Add(new AppUser { Sid = userId, DisplayName = name, Email = name.ToLowerInvariant() + "@example.org", RolesCsv = "Analyst", LastSeenUtc = Start });
        await db.SaveChangesAsync();
    }

    public async Task<List<AccessBlock>> Rows()
    {
        await using var db = Db.NewContext();
        return await db.AccessBlocks.AsNoTracking().ToListAsync();
    }

    public List<SecurityEvent> Events(int id) => Siem.Events.Where(e => e.EventId == id).ToList();

    /// <summary>A sign-in shaped as Windows makes it: a name, a SID and group SIDs, with no NameIdentifier.</summary>
    public static ClaimsPrincipal SignIn(string name = Pat, string? sid = PatSid, params string[] groups)
    {
        var claims = new List<Claim> { new(ClaimTypes.Name, name) };
        if (sid is not null) claims.Add(new Claim(ClaimTypes.PrimarySid, sid));
        claims.AddRange(groups.Select(g => new Claim(ClaimTypes.GroupSid, g)));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "Negotiate", ClaimTypes.Name, ClaimTypes.Role));
    }

    /// <summary>The real current user over <paramref name="principal"/>, as a request sees it.</summary>
    public CurrentUser UserOf(ClaimsPrincipal principal) =>
        new(new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = principal } }, new ServerAuthenticationStateProvider(),
            new ServiceCollection().AddSingleton<IRoleDirectory>(Directory).AddSingleton<IAccessBlocks>(Directory).BuildServiceProvider());

    public void Dispose()
    {
        Services.Dispose();
        Db.Dispose();
    }
}

/// <summary>S-25 (ADR 0020): setting, matching, ending and recording blocks.</summary>
public sealed class AccessBlockServiceTests
{
    public static TheoryData<string> Providers => TestDatabase.Providers;

    [Theory]
    [MemberData(nameof(Providers))]
    public async Task A_block_applies_at_once_is_audited_and_streamed_and_lifting_it_lets_them_back_in(string provider)
    {
        using var b = new BlockBench(provider);
        await b.Seen(BlockBench.Pat, "Pat");

        var block = await b.Service().BlockAsync(@"corp\PAT", "Left the company");

        block.UserId.Should().Be(BlockBench.Pat, "the id CaseBook knows them by, whatever case was typed");
        b.Directory.On(BlockBench.SignIn()).Should().NotBeNull();
        b.Events(SecurityEventIds.UserBlocked).Should().ContainSingle().Which.TargetId.Should().Be(BlockBench.Pat);
        b.Events(SecurityEventIds.UserBlocked).Single().Detail.Should().NotContain("Left the company", "the reason stays in the audit trail");

        await b.Service().LiftAsync(block.Id);
        b.Directory.On(BlockBench.SignIn()).Should().BeNull();
        b.Events(SecurityEventIds.UserUnblocked).Should().ContainSingle().Which.Detail.Should().Be("how=lifted");
        (await b.Rows()).Should().ContainSingle().Which.LiftedBy.Should().Be(b.Admin.UserId, "a lifted block is kept");
        await using var db = b.Db.NewContext();
        (await db.AuditLog.CountAsync(a => a.EntityType == nameof(AccessBlock))).Should().Be(2, "both are in the audit chain");
    }

    [Fact]
    public async Task A_late_answer_from_ad_names_the_account_as_a_sign_in_does_and_never_blocks_whoever_made_it()
    {
        using var b = new BlockBench();
        await b.Seen(BlockBench.Pat, "Pat");
        b.Ad.Accounts[@"corp.example\pat"] = new(AccountState.Enabled, BlockBench.Pat, BlockBench.PatSid);
        b.Ad.Slow = 1;
        var block = await b.Service(ad: true).BlockAsync(@"corp.example\pat", "why", confirmed: true);
        (block.UserId, block.DisplayName, block.WindowsSid).Should().Be((BlockBench.Pat, "Pat", BlockBench.PatSid));

        var admin = b.UserOf(new ClaimsPrincipal(new ClaimsIdentity([new(ClaimTypes.Name, @"CORP\boss"), new(ClaimTypes.PrimarySid, "S-1-5-21-1-2-3-9"),
            new(AppClaimTypes.Permission, nameof(Permission.Administer))], "Negotiate", ClaimTypes.Name, ClaimTypes.Role)));
        b.Ad.Accounts[@"corp.example\boss"] = new(AccountState.Enabled, @"CORP\boss", "S-1-5-21-1-2-3-9");
        b.Ad.Slow = 1;
        await b.Service(ad: true, user: admin).Invoking(x => x.BlockAsync(@"corp.example\boss", "why", confirmed: true))
            .Should().ThrowAsync<InvalidOperationException>().WithMessage("*can't block yourself*");
        admin.IsBlocked.Should().BeFalse();
    }

    [Fact]
    public async Task A_block_follows_the_account_not_its_name()
    {
        using var b = new BlockBench();
        b.Ad.Set(BlockBench.Pat, AccountState.Enabled, BlockBench.PatSid);
        (await b.Service(ad: true).BlockAsync(BlockBench.Pat, "why")).WindowsSid.Should().Be(BlockBench.PatSid);

        b.Directory.On(BlockBench.SignIn(@"CORP\pat.renamed")).Should().NotBeNull("the same account, renamed");
        b.Directory.On(BlockBench.SignIn(BlockBench.Pat, "S-1-5-21-1000-2000-3000-9999")).Should().BeNull("someone else, given the old name");
        b.Directory.On(BlockBench.SignIn(BlockBench.Pat, null)).Should().NotBeNull("by name where the sign-in has no SID");
    }

    [Fact]
    public async Task A_block_by_name_alone_applies_and_learns_the_sid()
    {
        using var b = new BlockBench();
        await b.Seen(BlockBench.Pat, "Pat");
        b.Ad.Down = true;
        var block = await b.Service(ad: true).BlockAsync(BlockBench.Pat, "why");
        block.WindowsSid.Should().BeNull();
        b.Directory.On(BlockBench.SignIn()).Should().NotBeNull("someone CaseBook knows is blocked without AD");

        await b.Upkeep.FillSidAsync(block.Id, BlockBench.PatSid);
        b.Directory.On(BlockBench.SignIn(@"CORP\renamed")).Should().NotBeNull();
    }

    [Fact]
    public async Task An_account_nobody_knows_needs_confirming()
    {
        using var b = new BlockBench();
        var typo = () => b.Service(ad: true).BlockAsync(@"CORP\tpyo", "why");
        (await typo.Should().ThrowAsync<UnknownAccountException>()).Which.Message.Should().Contain("no such account");
        b.Ad.Down = true;
        (await typo.Should().ThrowAsync<UnknownAccountException>()).Which.Message.Should().Contain("didn't answer");
        (await b.Rows()).Should().BeEmpty();

        await b.Service(ad: true).BlockAsync(@"CORP\tpyo", "why", confirmed: true);
        (await b.Rows()).Should().ContainSingle();
    }

    [Fact]
    public async Task Nobody_blocks_themselves_or_without_being_an_administrator_or_twice()
    {
        using var b = new BlockBench();
        await b.Service().Invoking(s => s.BlockAsync(@"corp\ADMIN", "why")).Should().ThrowAsync<InvalidOperationException>().WithMessage("*yourself*");
        await b.Service().Invoking(s => s.BlockAsync(BlockBench.Pat, " ")).Should().ThrowAsync<ArgumentException>();
        await b.Service(user: new TestCurrentUser { RoleSet = [AppRole.Analyst] }).Invoking(s => s.BlockAsync(BlockBench.Pat, "why"))
            .Should().ThrowAsync<ForbiddenException>();

        await b.Service().BlockAsync(BlockBench.Pat, "why", confirmed: true);
        await b.Service().Invoking(s => s.BlockAsync(BlockBench.Pat, "again", confirmed: true)).Should().ThrowAsync<InvalidOperationException>().WithMessage("*already*");
    }

    [Fact]
    public async Task Of_two_administrators_blocking_each_other_the_second_is_refused_and_cant_lift_their_own()
    {
        using var b = new BlockBench();
        var other = new TestCurrentUser { UserId = @"CORP\rogue", RoleSet = [AppRole.SysAdmin] };
        var block = await b.Service().BlockAsync(other.UserId, "why", confirmed: true);

        // This user still holds the permission, as a request already past its check would.
        await b.Service(user: other).Invoking(s => s.BlockAsync(b.Admin.UserId, "revenge", confirmed: true)).Should().ThrowAsync<ForbiddenException>();
        await b.Service(user: other).Invoking(s => s.LiftAsync(block.Id)).Should().ThrowAsync<ForbiddenException>();
        (await b.Rows()).Should().ContainSingle().Which.LiftedAtUtc.Should().BeNull();
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public async Task A_block_with_an_expiry_ends_on_time_and_its_end_is_recorded(string provider)
    {
        using var b = new BlockBench(provider);
        await b.Service().BlockAsync(BlockBench.Pat, "why", TimeSpan.FromDays(1), confirmed: true);
        b.Clock.UtcNow += TimeSpan.FromHours(23);
        await b.Upkeep.CloseExpiredAsync();
        b.Directory.On(BlockBench.SignIn()).Should().NotBeNull();

        b.Clock.UtcNow += TimeSpan.FromHours(1);
        b.Directory.On(BlockBench.SignIn()).Should().BeNull("it ends on time, whenever the upkeep runs");
        await b.Upkeep.CloseExpiredAsync();
        (await b.Rows()).Should().ContainSingle().Which.LiftedBy.Should().Be(AccessBlock.ByExpiry);
        b.Events(SecurityEventIds.UserUnblocked).Should().ContainSingle().Which.Detail.Should().Be("how=expired");
    }

    [Fact]
    public async Task A_row_put_in_on_the_server_is_picked_up_and_a_restart_keeps_blocks()
    {
        using var b = new BlockBench();
        await using (var db = new AppDbContext(b.Db.OptionsWithoutInterceptors))
        {
            db.AccessBlocks.Add(BlockBench.ARow());
            await db.SaveChangesAsync();
        }
        b.Directory.On(BlockBench.SignIn()).Should().BeNull();
        b.Directory.Refresh();
        b.Directory.On(BlockBench.SignIn()).Should().NotBeNull("the break-glass: a row written in SQL");

        var restarted = new RoleDirectory(b.Services.GetRequiredService<IServiceScopeFactory>(), clock: b.Clock);
        restarted.Invalidate();   // as startup does
        restarted.On(BlockBench.SignIn()).Should().NotBeNull();
    }

    [Fact]
    public async Task A_block_holds_when_the_reload_after_it_fails()
    {
        using var b = new BlockBench();
        await using (var db = b.Db.NewContext())
            await db.Database.ExecuteSqlRawAsync("ALTER TABLE AccessBlocks RENAME TO AccessBlocksOffline");
        b.Directory.Enforce(BlockBench.ARow());
        b.Directory.IsCurrent.Should().BeFalse("its reload failed");
        b.Directory.On(BlockBench.SignIn()).Should().NotBeNull("it's in force from memory");
        await using (var db = b.Db.NewContext())
            await db.Database.ExecuteSqlRawAsync("ALTER TABLE AccessBlocksOffline RENAME TO AccessBlocks");
    }
}

/// <summary>S-25: what a block does to a sign-in and an open session.</summary>
public sealed class AccessBlockSessionTests
{
    private static bool Administers(ClaimsPrincipal p) => p.HasClaim(AppClaimTypes.Permission, nameof(Permission.Administer));

    private static SidNames NoNames() => new(_ => new Dictionary<string, string>(), TimeSpan.FromSeconds(5));

    private static Task<ClaimsPrincipal> SignInAsync(BlockBench b, SidNames? sids = null) =>
        new RoleClaimsTransformer(b.Directory, sids: sids ?? NoNames(), blocks: b.Directory)
            .TransformAsync(BlockBench.SignIn(groups: BlockBench.AdminGroupSid));

    [Fact]
    public async Task A_blocked_sign_in_is_granted_nothing_and_ad_isnt_asked()
    {
        using var b = new BlockBench();
        Administers(await SignInAsync(b)).Should().BeTrue();

        await b.Service().BlockAsync(BlockBench.Pat, "why", confirmed: true);
        var asked = false;
        var sids = new SidNames(s => { asked = true; return new Dictionary<string, string>(); }, TimeSpan.FromSeconds(5));
        Administers(await SignInAsync(b, sids)).Should().BeFalse();
        asked.Should().BeFalse();
    }

    [Fact]
    public async Task An_open_session_loses_everything_at_once_even_while_ad_doesnt_answer()
    {
        using var b = new BlockBench();
        var signedIn = await SignInAsync(b);
        using var release = new ManualResetEventSlim();
        using var asked = new ManualResetEventSlim();
        // A DC that hangs, then fails: on a partial answer a session keeps the roles it has.
        var down = new SidNames(_ =>
        {
            asked.Set();
            release.Wait(TimeSpan.FromSeconds(15));
            throw new InvalidOperationException("the DC is down");
        }, TimeSpan.FromSeconds(20));
        using var provider = Session(b, signedIn, down);
        Holds(provider).Should().BeTrue();

        // A re-check waiting on AD as the block is made mustn't leave the old permissions in place.
        var tick = Task.Run(provider.RevalidateAsync);
        await Waits.Until(() => asked.IsSet, what: "the re-check to ask AD");
        await b.Service().BlockAsync(BlockBench.Pat, "why", confirmed: true);
        release.Set();
        await tick;
        await Waits.Until(() => !Holds(provider), what: "the session to lose its permissions without waiting for a tick");
    }

    [Fact]
    public async Task An_open_session_gets_its_access_back_when_the_block_is_lifted()
    {
        using var b = new BlockBench();
        using var provider = Session(b, await SignInAsync(b), NoNames());
        var block = await b.Service().BlockAsync(BlockBench.Pat, "why", confirmed: true);
        await Waits.Until(() => !Holds(provider), what: "the session to lose its permissions");

        await b.Service().LiftAsync(block.Id);
        await Waits.Until(() => Holds(provider), what: "the session to get them back");
        Holds(provider).Should().BeTrue();
    }

    private static PermissionRevalidatingAuthStateProvider Session(BlockBench b, ClaimsPrincipal signedIn, SidNames sids)
    {
        var refresher = new SessionPermissionRefresher(() => b.Directory, windowsMode: true, sids, b.Directory);
        var provider = new PermissionRevalidatingAuthStateProvider(refresher, NullLogger<PermissionRevalidatingAuthStateProvider>.Instance, b.Directory);
        provider.SetAuthenticationState(Task.FromResult(new AuthenticationState(signedIn)));
        return provider;
    }

    private static bool Holds(PermissionRevalidatingAuthStateProvider session) =>
        Administers(session.GetAuthenticationStateAsync().GetAwaiter().GetResult().User);

    [Fact]
    public async Task The_current_user_holds_nothing_from_the_moment_they_are_blocked()
    {
        using var b = new BlockBench();
        var user = b.UserOf(await SignInAsync(b));
        user.Has(Permission.Administer).Should().BeTrue();

        await b.Service().BlockAsync(BlockBench.Pat, "why", confirmed: true);
        user.IsBlocked.Should().BeTrue();
        user.Has(Permission.Administer).Should().BeFalse();
        user.Permissions.Should().BeEmpty();
        user.Roles.Should().BeEmpty();
        user.RoleNames.Should().BeEmpty();
        user.UserId.Should().Be(BlockBench.Pat, "what they still do is recorded as theirs");
    }

    [Fact]
    public async Task An_api_token_is_never_blocked()
    {
        using var b = new BlockBench();
        await b.Service().BlockAsync(BlockBench.Pat, "why", confirmed: true);
        b.Directory.On(new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, BlockBench.Pat)],
            ApiKeyAuthenticationHandler.SchemeName))).Should().BeNull();
    }

    [Fact]
    public async Task The_no_access_page_sees_a_blocked_person_without_any_grant()
    {
        using var b = new BlockBench();
        var signedIn = await SignInAsync(b);
        var stripped = SessionPermissionRefresher.WithoutGrants(signedIn);
        Administers(stripped).Should().BeFalse();
        stripped.FindFirstValue(ClaimTypes.PrimarySid).Should().Be(BlockBench.PatSid, "who they are stays");
    }

    // The dev server's failure: a session signed in with Windows outlives the request that brought its sign-in, whose
    // token is then disposed, and the re-check after a block threw on the identity's name instead of cutting the session.
    [Fact]
    public async Task An_open_windows_session_is_cut_and_let_back_in_after_its_connection_ends()
    {
        using var b = new BlockBench();
        var identity = new WindowsLikeSignIn(BlockBench.SignIn(groups: BlockBench.AdminGroupSid));
        using var provider = Session(b, await SignInAsync(b, identity), NoNames());
        identity.EndRequest();
        Holds(provider).Should().BeTrue();

        // By name only (no AD), so only the name can say it's this person.
        var block = await b.Service().BlockAsync(BlockBench.Pat, "why", confirmed: true);
        block.WindowsSid.Should().BeNull();
        await Waits.Until(() => !Holds(provider), what: "the session to lose its permissions");

        await b.Service().LiftAsync(block.Id);
        await Waits.Until(() => Holds(provider), what: "the session to get them back");
        Holds(provider).Should().BeTrue();
    }

    [Fact]
    public async Task A_sessions_sign_in_is_copied_off_its_connection()
    {
        using var b = new BlockBench();
        var identity = new WindowsLikeSignIn(BlockBench.SignIn(groups: BlockBench.AdminGroupSid));
        using var provider = Session(b, await SignInAsync(b, identity), NoNames());
        await Waits.Until(() => Detached(provider), what: "the session to copy its sign-in off the connection");
        identity.EndRequest();

        var user = (await provider.GetAuthenticationStateAsync()).User;
        user.Identity!.IsAuthenticated.Should().BeTrue();
        user.Identity.AuthenticationType.Should().Be("Negotiate");
        CurrentUser.IdOf(user).Should().Be(BlockBench.Pat);
        CurrentUser.SidOf(user).Should().Be(BlockBench.PatSid);
        user.Identities.Should().ContainSingle(i => !i.IsAuthenticated && i.Label != null && i.HasClaim(AppClaimTypes.Permission, nameof(Permission.Administer)),
            "the grants stay apart from the sign-in, labelled as they were");
        (await provider.RevalidateAsync()).Should().BeFalse("the re-check reads the copy, and nothing changed");
    }

    private static Task<ClaimsPrincipal> SignInAsync(BlockBench b, ClaimsIdentity identity) =>
        new RoleClaimsTransformer(b.Directory, sids: NoNames(), blocks: b.Directory).TransformAsync(new ClaimsPrincipal(identity));

    private static bool Detached(PermissionRevalidatingAuthStateProvider session) =>
        session.GetAuthenticationStateAsync().GetAwaiter().GetResult().User.Identities.All(i => i.GetType() == typeof(ClaimsIdentity));
}

/// <summary>Stands in for a <see cref="System.Security.Principal.WindowsIdentity"/> (Windows-only, so not usable on
/// CI) once its request has ended and its token is disposed: <c>Name</c> asks the token every time, and the claims and
/// <c>IsAuthenticated</c> answer only if something read them while it was valid.</summary>
internal sealed class WindowsLikeSignIn(ClaimsPrincipal signedIn) : ClaimsIdentity((ClaimsIdentity)signedIn.Identity!)
{
    private bool _ended, _read, _authRead;

    public void EndRequest() => _ended = true;

    public override bool IsAuthenticated
    {
        get
        {
            ObjectDisposedException.ThrowIf(_ended && !_authRead, this);
            _authRead = true;
            return base.IsAuthenticated;
        }
    }

    public override string? Name => _ended ? throw new ObjectDisposedException("SafeAccessTokenHandle") : base.Name;

    public override IEnumerable<Claim> Claims
    {
        get
        {
            ObjectDisposedException.ThrowIf(_ended && !_read, this);
            _read = true;
            return base.Claims;
        }
    }
}
