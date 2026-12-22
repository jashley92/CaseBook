using AwesomeAssertions;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Admin;
using IncidentManager.Application.Security;
using IncidentManager.Domain.Entities;
using IncidentManager.TestSupport;
using IncidentManager.Web.BackgroundJobs;
using IncidentManager.Web.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>S-25 (ADR 0020): the check of people's AD accounts. Only a clear answer does anything.</summary>
public sealed class DirectoryCheckTests : IDisposable
{
    private static readonly Person Pat = new(BlockBench.Pat, BlockBench.PatSid);
    private readonly BlockBench _b = new();
    private readonly Messages _log = new();
    private readonly ServiceProvider _scopes;
    private readonly DirectoryCheck _check;

    public DirectoryCheckTests()
    {
        // The check makes its own scope for the upkeep, as it does in the app.
        _scopes = new ServiceCollection()
            .AddSingleton<IAppDbContextFactory>(_b.Db.Factory())
            .AddSingleton<IAccessBlocks>(_b.Directory)
            .AddSingleton<IClock>(_b.Clock)
            .AddSingleton<ISecurityEventSink>(_b.Siem)
            .AddScoped<AccessBlockUpkeep>()
            .BuildServiceProvider();
        _check = new(_b.Ad, _scopes.GetRequiredService<IServiceScopeFactory>(), new Options(new BlockingOptions()), _b.Clock, _log.For<DirectoryCheck>());
    }

    public void Dispose()
    {
        _scopes.Dispose();
        _b.Dispose();
    }

    private Task Now(params Person[] people) => _check.RunAsync(people, everyone: true, default);

    private Task Later(params Person[] people)
    {
        _b.Clock.UtcNow += TimeSpan.FromMinutes(2);
        return Now(people);
    }

    [Theory]
    [InlineData(nameof(AccountState.Disabled))]
    [InlineData(nameof(AccountState.Expired))]
    public async Task A_disabled_or_expired_account_is_blocked_and_let_back_in_once_enabled(string state)
    {
        _b.Ad.Set(BlockBench.Pat, Enum.Parse<AccountState>(state));
        await Now(Pat);
        _b.Directory.On(BlockBench.SignIn())!.Origin.Should().Be(BlockOrigin.Directory);
        _b.Events(SecurityEventIds.UserBlocked).Should().ContainSingle().Which.Detail.Should().Be("origin=Directory");
        await Later(Pat);
        (await _b.Rows()).Should().ContainSingle("one block, however many checks");

        _b.Ad.Down = true;
        await Later();
        _b.Directory.On(BlockBench.SignIn()).Should().NotBeNull("no answer lets nobody back in");

        _b.Ad.Down = false;
        _b.Ad.Set(BlockBench.Pat, AccountState.Enabled);
        await Later();
        _b.Directory.On(BlockBench.SignIn()).Should().BeNull();
        _b.Events(SecurityEventIds.UserUnblocked).Should().ContainSingle().Which.Detail.Should().Be("how=enabled");
    }

    [Fact]
    public async Task An_administrators_block_is_not_lifted_by_an_enabled_account()
    {
        await _b.Service().BlockAsync(BlockBench.Pat, "why", confirmed: true);
        _b.Ad.Set(BlockBench.Pat, AccountState.Enabled);
        await Now(Pat);
        _b.Directory.On(BlockBench.SignIn()).Should().NotBeNull();
    }

    [Fact]
    public async Task No_answer_blocks_nobody_and_is_reported_once()
    {
        _b.Ad.Down = true;
        await Now(Pat);
        await Later(Pat);
        (await _b.Rows()).Should().BeEmpty();
        _check.Status().Unanswered.Should().Equal(BlockBench.Pat);
        _log.Lines.Should().ContainSingle(m => m.Contains("didn't say whether"));
    }

    [Fact]
    public async Task An_account_not_found_is_blocked_only_when_a_second_check_agrees()
    {
        await Now(Pat);
        await Now(Pat);
        (await _b.Rows()).Should().BeEmpty("two looks moments apart are one check");
        await Later(Pat);
        (await _b.Rows()).Should().ContainSingle();
    }

    [Fact]
    public async Task Many_disabled_at_once_is_held_as_a_likely_fault()
    {
        var people = Enumerable.Range(1, 10).Select(n => new Person($@"CORP\user{n}", $"S-1-5-21-1000-2000-3000-{2000 + n}")).ToArray();
        for (var i = 0; i < people.Length; i++) _b.Ad.Set(people[i].UserId, i < 2 ? AccountState.Disabled : AccountState.Enabled);
        await Now(people);
        (await _b.Rows()).Should().HaveCount(2, "two leavers are two leavers");

        foreach (var p in people) _b.Ad.Set(p.UserId, AccountState.Disabled);
        await Later(people);
        (await _b.Rows()).Should().HaveCount(2, "the rest are held");
        _check.Status().Held.Should().HaveCount(8);
        _log.Lines.Should().ContainSingle(m => m.Contains("looks like a fault"));
    }

    [Fact]
    public async Task People_held_are_no_longer_said_to_be_once_an_administrator_blocks_them()
    {
        var people = Enumerable.Range(1, 3).Select(n => new Person($@"CORP\user{n}", $"S-1-5-21-1000-2000-3000-{2000 + n}")).ToArray();
        foreach (var p in people) _b.Ad.Set(p.UserId, AccountState.Disabled);
        await Now(people);
        _check.Status().Held.Should().HaveCount(3);

        foreach (var p in people) await _b.Service().BlockAsync(p.UserId, "why", confirmed: true);
        await Later(people);
        _check.Status().Held.Should().BeEmpty();
    }

    [Fact]
    public async Task A_setting_that_cant_be_read_doesnt_run_the_check_without_a_pause()
    {
        var clock = new ManualClock();
        using var connections = new OpenConnections(_b.Directory, NullLogger<OpenConnections>.Instance, clock);
        using var service = new DirectoryCheckHostedService(_check, new ActivePeople(), connections, new BrokenOptions(),
            _log.For<DirectoryCheckHostedService>(), clock);
        await service.StartAsync(default);
        int Failures() => _log.Lines.Count(m => m.Contains("Checking people's AD accounts failed"));
        await Waits.Until(() => clock.Pending > 0, what: "it to wait for the next check rather than end");
        clock.Advance(TimeSpan.FromMinutes(2));
        await Waits.Until(() => Failures() > 0, what: "the failed check to be logged");
        await Task.Delay(300);
        Failures().Should().Be(1);
        await service.StopAsync(default);
    }

    [Fact]
    public async Task A_dev_sign_in_and_windows_own_accounts_arent_asked_about()
    {
        await Now(new Person("dev:tester", null), new Person(@"NT AUTHORITY\SYSTEM", "S-1-5-18"));
        // Only Windows can read a SID apart; CaseBook asks AD nowhere else.
        if (OperatingSystem.IsWindows()) _b.Ad.Asked.Should().BeEmpty();
        else _b.Ad.Asked.Should().NotContain("dev:tester");
    }

    [Fact]
    public async Task An_answer_is_never_an_earlier_one_and_a_failure_or_a_timeout_is_no_answer()
    {
        var state = AccountState.Enabled;
        var ad = new DirectoryAccounts(NullLogger.Instance,
            (account, sid) => state == AccountState.NoAnswer ? throw new InvalidOperationException("the DC is down") : new(state, account, sid));
        (await ad.LookAsync(BlockBench.Pat)).State.Should().Be(AccountState.Enabled);
        state = AccountState.Disabled;
        (await ad.LookAsync(BlockBench.Pat)).State.Should().Be(AccountState.Disabled);
        state = AccountState.NoAnswer;
        (await ad.LookAsync(BlockBench.Pat)).State.Should().Be(AccountState.NoAnswer);

        using var release = new ManualResetEventSlim();
        var slow = new DirectoryAccounts(NullLogger.Instance, (account, sid) =>
        {
            release.Wait(TimeSpan.FromSeconds(15));
            return new(AccountState.Disabled, account, sid);
        }, TimeSpan.FromMilliseconds(100));
        (await slow.LookAsync(BlockBench.Pat)).State.Should().Be(AccountState.NoAnswer);
        release.Set();
    }

    private sealed class Options(BlockingOptions value) : IOptionsMonitor<BlockingOptions>
    {
        public BlockingOptions CurrentValue => value;
        public BlockingOptions Get(string? name) => value;
        public IDisposable? OnChange(Action<BlockingOptions, string?> listener) => null;
    }

    private sealed class BrokenOptions : IOptionsMonitor<BlockingOptions>
    {
        public BlockingOptions CurrentValue => throw new InvalidOperationException("Failed to convert configuration value 'two'");
        public BlockingOptions Get(string? name) => CurrentValue;
        public IDisposable? OnChange(Action<BlockingOptions, string?> listener) => null;
    }

    /// <summary>Every log line written, for the warnings the check must give once.</summary>
    private sealed class Messages
    {
        private readonly List<string> _lines = [];
        public IReadOnlyList<string> Lines { get { lock (_lines) return [.. _lines]; } }
        public ILogger<T> For<T>() => new Logger<T>(this);

        private sealed class Logger<T>(Messages to) : ILogger<T>
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            {
                lock (to._lines) to._lines.Add(formatter(state, exception));
            }
        }
    }
}
