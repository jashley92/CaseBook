using System.Security.Principal;
using Microsoft.Extensions.Options;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Admin;

namespace IncidentManager.Web.Security;

/// <summary>Who may use CaseBook beyond their AD groups (<c>Blocking</c>). Set on the server only: an administrator who should be
/// kept out can't turn the check off from inside.</summary>
public sealed class BlockingOptions
{
    /// <summary>Whether CaseBook asks AD about the people using it, and blocks those whose account is disabled.</summary>
    public bool DirectoryCheck { get; set; } = true;

    /// <summary>How often each is asked about, in minutes (1 to 60).</summary>
    public int DirectoryCheckMinutes { get; set; } = 2;

    public TimeSpan Interval => TimeSpan.FromMinutes(Math.Clamp(DirectoryCheckMinutes, 1, 60));
}

/// <summary>
/// Blocks the people using CaseBook whose AD account is disabled, expired or gone, and lets them back in once it's enabled again
/// (S-25, ADR 0020): the Windows sign-in is cached by the server, which goes on accepting a disabled account for a good while. Only
/// a clear answer does anything. An AD that doesn't answer changes nothing; "not found" needs two checks to agree, as a new
/// or moved account can be missing from one domain controller; and many people disabled at once is held back as a likely
/// fault. A locked account or an expired password is neither, as anyone can lock a colleague out by mistyping.
/// Singleton: it remembers between checks, and <see cref="BackgroundJobs.DirectoryCheckHostedService"/> runs one at a time.
/// </summary>
public sealed class DirectoryCheck(IDirectoryAccounts directory, IServiceScopeFactory scopes, IOptionsMonitor<BlockingOptions> options,
    IClock clock, ILogger<DirectoryCheck> log)
{
    /// <summary>Blocks are held back when at least this many people...</summary>
    public const int HoldFrom = 3;

    /// <summary>...and more than this share of those checked would be blocked within <see cref="Window"/>.</summary>
    public const double HoldShare = 0.25;

    /// <summary>How far back a check's answers count toward the share, and toward what <see cref="Problem"/> says.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(10);

    /// <summary>How often a lasting problem is logged again.</summary>
    public static readonly TimeSpan WarnEvery = TimeSpan.FromHours(1);

    private readonly Lock _lock = new();

    // What a person's latest answer came to.
    private enum Outcome { Fine, Unanswered, ToBlock, Held }
    private readonly Dictionary<string, (string Name, DateTimeOffset At, Outcome Outcome)> _latest = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _missing = new(StringComparer.OrdinalIgnoreCase);
    private DateTimeOffset _heldWarned = DateTimeOffset.MinValue, _silentWarned = DateTimeOffset.MinValue;

    /// <summary>What Diagnostics shows: who's held back and who AD wouldn't answer about, as of their latest check.</summary>
    public (int Checked, IReadOnlyList<string> Held, IReadOnlyList<string> Unanswered) Status()
    {
        var since = clock.UtcNow - Recent;
        lock (_lock)
        {
            var recent = _latest.Values.Where(v => v.At > since).OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase).ToList();
            return (recent.Count, [.. recent.Where(v => v.Outcome == Outcome.Held).Select(v => v.Name)], [.. recent.Where(v => v.Outcome == Outcome.Unanswered).Select(v => v.Name)]);
        }
    }

    // Long enough to hold the last whole check, however far apart they're set.
    private TimeSpan Recent => options.CurrentValue.Interval * 2 is var two && two > Window ? two : Window;

    private static string KeyOf(Person who) => who.WindowsSid ?? who.UserId;

    /// <summary>Whether AD holds this person's account: not a dev sign-in, nor one of Windows' own (NT AUTHORITY, an app
    /// pool), whose SID belongs to no domain.</summary>
    internal static bool IsAccount(Person who)
    {
        if (!who.UserId.Contains('\\')) return false;
        if (who.WindowsSid is null || !OperatingSystem.IsWindows()) return true;
        try { return new SecurityIdentifier(who.WindowsSid).AccountDomainSid is not null; }
        catch (ArgumentException) { return false; }
    }

    /// <summary>Asks about each of <paramref name="people"/>, and acts on the answers. With <paramref name="everyone"/>, also
    /// about those already blocked for a disabled account, to see whether they're back.</summary>
    public async Task RunAsync(IEnumerable<Person> people, bool everyone, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var upkeep = scope.ServiceProvider.GetRequiredService<AccessBlockUpkeep>();
        var inForce = scope.ServiceProvider.GetRequiredService<IAccessBlocks>();
        ForgetOld();
        var blocked = await upkeep.FromDirectoryAsync(ct);
        var asked = people.Where(IsAccount).Concat(everyone ? blocked.Select(b => new Person(b.UserId, b.WindowsSid)) : [])
            .DistinctBy(KeyOf, StringComparer.OrdinalIgnoreCase).ToList();
        if (asked.Count == 0) return;

        // One at a time in each domain, and the domains side by side: one that's down holds up only its own.
        var answers = (await Task.WhenAll(asked.GroupBy(p => p.UserId[..Math.Max(p.UserId.IndexOf('\\'), 0)], StringComparer.OrdinalIgnoreCase).Select(async domain =>
        {
            var got = new List<(Person Who, AccountStanding Account)>();
            foreach (var who in domain)
            {
                ct.ThrowIfCancellationRequested();
                got.Add((who, await directory.LookAsync(who.UserId, who.WindowsSid)));
            }
            return got;
        }))).SelectMany(a => a).ToList();

        var toBlock = new List<(Person Who, string? Sid, string Reason)>();
        foreach (var (who, account) in answers)
        {
            var sid = who.WindowsSid ?? account.Sid;
            var live = blocked.Where(b => b.IsOf(who.UserId, sid)).ToList();
            if (account.State == AccountState.Enabled)
                foreach (var b in live) await upkeep.LiftFromDirectoryAsync(b.Id, ct);
            var reason = ReasonToBlock(who, account.State);
            if (live.Count > 0 && account.State is not (AccountState.Enabled or AccountState.NoAnswer)) continue;   // blocked already: nothing new to weigh
            if (reason is not null && inForce.Find(who.UserId, sid) is not null)
            {
                // An administrator already has: CaseBook's own block beside it takes nothing more from them, so it isn't weighed.
                lock (_lock) _latest.Remove(KeyOf(who));
                await upkeep.BlockFromDirectoryAsync(who.UserId, sid, reason, ct);
                continue;
            }
            Note(who, reason is not null ? Outcome.ToBlock : account.State == AccountState.NoAnswer ? Outcome.Unanswered : Outcome.Fine);
            if (reason is not null) toBlock.Add((who, sid, reason));
        }

        if (toBlock.Count > 0 && Hold(toBlock.Select(b => b.Who))) toBlock.Clear();
        foreach (var (who, sid, reason) in toBlock) await upkeep.BlockFromDirectoryAsync(who.UserId, sid, reason, ct);
        WarnUnanswered();
    }

    private string? ReasonToBlock(Person who, AccountState state)
    {
        var (key, now) = (KeyOf(who), clock.UtcNow);
        switch (state)
        {
            case AccountState.NoAnswer:
                return null;   // says nothing, about an account missing last time either
            case AccountState.NotFound when _missing.TryGetValue(key, out var first) && now - first <= Recent:
                // Two checks, not two looks moments apart at the same domain controller.
                return now - first >= options.CurrentValue.Interval / 2 ? "Their account is no longer in Active Directory" : null;
            case AccountState.NotFound:
                _missing[key] = now;
                return null;
        }
        _missing.Remove(key);
        return state switch
        {
            AccountState.Disabled => "Their Active Directory account is disabled",
            AccountState.Expired => "Their Active Directory account has expired",
            _ => null,
        };
    }

    // Once a check, not once a person: answers older than a whole check say nothing now.
    private void ForgetOld()
    {
        var since = clock.UtcNow - Recent;
        lock (_lock)
            foreach (var old in _latest.Where(v => v.Value.At <= since).Select(v => v.Key).ToList()) _latest.Remove(old);
    }

    private void Note(Person who, Outcome outcome)
    {
        var now = clock.UtcNow;
        lock (_lock) _latest[KeyOf(who)] = (who.UserId, now, outcome);
    }

    // Counted over a while, not one check: people arrive one by one, and a fault would block them one by one.
    private bool Hold(IEnumerable<Person> people)
    {
        var now = clock.UtcNow;
        int wanted, all;
        lock (_lock)
        {
            var recent = _latest.Values.Where(v => v.At > now - Window && v.Outcome != Outcome.Unanswered).ToList();
            (wanted, all) = (recent.Count(v => v.Outcome is Outcome.ToBlock or Outcome.Held), recent.Count);
            if (wanted < HoldFrom || wanted <= all * HoldShare) return false;
            foreach (var key in people.Select(KeyOf)) _latest[key] = _latest[key] with { Outcome = Outcome.Held };
        }
        if (now - _heldWarned >= WarnEvery)
        {
            _heldWarned = now;
            log.LogWarning("Active Directory says {Wanted} of the {All} people checked lately are disabled or gone. That looks like a fault, so CaseBook isn't " +
                "blocking them. If it's right, block them under Administration > Roles & access.", wanted, all);
        }
        return true;
    }

    private void WarnUnanswered()
    {
        var now = clock.UtcNow;
        if (now - _silentWarned < WarnEvery || Status().Unanswered is not { Count: > 0 } silent) return;
        _silentWarned = now;
        log.LogWarning("Active Directory didn't say whether {Count} people using CaseBook are still enabled ({First}…). Nobody is blocked or let back in on that: " +
            "to keep someone out now, block them under Administration > Roles & access.", silent.Count, silent[0]);
    }
}
