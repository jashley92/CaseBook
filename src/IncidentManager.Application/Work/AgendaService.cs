using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Cases;
using IncidentManager.Domain.Enums;
using Microsoft.EntityFrameworkCore;

namespace IncidentManager.Application.Work;

/// <summary>Which due-date band an agenda item falls into, relative to now (UTC).</summary>
public enum AgendaBucketKind
{
    Overdue,
    Today,
    ThisWeek,
    Later,
    NoDueDate
}

/// <summary>One open after-action item on the agenda board, flattened for display.</summary>
public sealed record AgendaItem(
    Guid CaseId, string CaseNumber, string CaseTitle, Severity Severity,
    Guid ActionItemId, string Title, string? OwnerUserId, DateTimeOffset? DueAtUtc, bool OwnedByMe);

/// <summary>A named band of agenda items (e.g. all overdue), in due order.</summary>
public sealed record AgendaBucket(AgendaBucketKind Kind, IReadOnlyList<AgendaItem> Items);

/// <summary>A selectable owner for the board's owner filter (an owner value + how many open items they hold).</summary>
public sealed record AgendaOwnerOption(string OwnerUserId, int Count);

/// <summary>The agenda board for a scope: the non-empty buckets in order, plus the owner filter options.</summary>
public sealed record AgendaBoard(
    IReadOnlyList<AgendaBucket> Buckets, IReadOnlyList<AgendaOwnerOption> Owners, int TotalCount);

/// <summary>
/// The due-date agenda (E-39): a work-queue view of open after-action items across the caller's visible
/// cases, grouped into due bands (overdue / today / this week / later / undated) and filterable by owner —
/// complementing the personal <see cref="MyWorkService"/> ("my work") and the leadership team view. Also the
/// source for the per-user calendar (ICS) feed. Every read is need-to-know scoped via
/// <see cref="CaseQueryExtensions.ForUser"/>; it records nothing (read-only, out of the audit chain).
/// </summary>
public sealed class AgendaService
{
    private readonly IAppDbContextFactory _factory;
    private readonly ICurrentUser _user;
    private readonly IUserDirectory _users;
    private readonly IClock _clock;
    private readonly IRoleDirectory? _roles;
    private readonly ApiTokens.ITokenOwnerCheck? _owners;

    public AgendaService(IAppDbContextFactory factory, ICurrentUser user, IUserDirectory users, IClock clock,
        IRoleDirectory? roles = null, ApiTokens.ITokenOwnerCheck? owners = null)
    {
        _roles = roles;
        _owners = owners;
        _factory = factory;
        _user = user;
        _users = users;
        _clock = clock;
    }

    /// <summary>Owner-filter sentinel meaning "only items I own" (matched against all my identifiers).</summary>
    public const string MineOwnerFilter = "@me";

    /// <summary>
    /// Builds the board for the current user. <paramref name="ownerFilter"/> is null/empty for everyone,
    /// <see cref="MineOwnerFilter"/> for the caller's own items, or a specific owner value.
    /// </summary>
    /// <paramref name="zone"/> decides where "today" ends (the viewer's display zone); UTC when not given. A due picked as a
    /// bare date is banded on its day on the <paramref name="organization"/>'s calendar (WF-64).
    public async Task<AgendaBoard> GetBoardAsync(string? ownerFilter = null, TimeZoneInfo? zone = null,
        TimeZoneInfo? organization = null, CancellationToken ct = default)
    {
        using var db = _factory.CreateDbContext();
        var now = _clock.UtcNow;

        var rows = await OpenItems(db).ToListAsync(ct);

        // Owner options are over everything the caller can see (before the owner filter narrows the board).
        var owners = rows
            .Where(r => !string.IsNullOrWhiteSpace(r.Owner))
            .GroupBy(r => r.Owner!, StringComparer.OrdinalIgnoreCase)
            .Select(g => new AgendaOwnerOption(g.Key, g.Count()))
            .OrderByDescending(o => o.Count)
            .ThenBy(o => _users.DisplayFor(o.OwnerUserId), StringComparer.OrdinalIgnoreCase)
            .ToList();

        var filtered = rows.Where(r => MatchesOwner(r.Owner, ownerFilter)).ToList();

        var items = filtered
            .Select(r => new AgendaItem(
                r.CaseId, r.CaseNumber, r.CaseTitle, r.Severity, r.ActionItemId, r.Title,
                r.Owner, r.DueAtUtc, OwnedByMe(r.Owner)))
            .ToList();

        var buckets = Enum.GetValues<AgendaBucketKind>()
            .Select(kind => new AgendaBucket(kind, items
                .Where(i => Bucket(i.DueAtUtc, now, zone ?? TimeZoneInfo.Utc, organization) == kind)
                .OrderBy(i => i.DueAtUtc ?? DateTimeOffset.MaxValue)
                .ThenBy(i => i.CaseNumber, StringComparer.OrdinalIgnoreCase)
                .ToList()))
            .Where(b => b.Items.Count > 0)
            .ToList();

        return new AgendaBoard(buckets, owners, items.Count);
    }

    /// <summary>
    /// The open, dated after-action items a specific user should see on their personal calendar feed: items
    /// they own, or on a case they command / are assigned to, excluding restricted cases they can't see (BUG-401: a task
    /// they own on a restricted case they're cleared for, but not on, is included, as its reminder is).
    /// Self-scoping — it only ever returns the user's own work — so it needs no role context.
    /// </summary>
    public async Task<IReadOnlyList<AgendaItem>> GetFeedItemsAsync(string userId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(userId)) return [];
        using var db = _factory.CreateDbContext();

        var rows = await (
            from a in db.ActionItems.AsNoTracking()
            where a.DueAtUtc != null
                  && a.Status != ActionItemStatus.Done && a.Status != ActionItemStatus.Cancelled
            join c in db.Cases.AsNoTracking().ExcludingExercises() on a.CaseId equals c.Id // PROD-43: drills off the digest / calendar feed
            where !c.IsArchived && c.Phase != CasePhase.Closed   // BUG-103: as the reminders (BUG-12)
                  && (!c.IsRestricted || a.Owner != null || c.IncidentCommander == userId || c.Assignments.Any(x => x.UserId == userId))
            select new Row(
                c.Id, c.CaseNumber, c.Title, c.Severity, c.IsRestricted, c.IncidentCommander,
                a.Id, a.Title, a.DueAtUtc, a.Owner,
                c.IncidentCommander == userId || c.Assignments.Any(x => x.UserId == userId)))
            .ToListAsync(ct);

        // "Mine" for an arbitrary user: a task I own (by any identifier), or a case I'm on.
        var ids = Identifiers(userId);
        // BUG-401: a restricted case the user isn't on shows only the tasks they own, and only when they're cleared for
        // restricted cases (the rule the task reminders follow). The digest replaces those reminders, so it lists them.
        bool? cleared = null;
        var kept = new List<Row>(rows.Count);
        foreach (var r in rows)
        {
            if (r.IsMine) { kept.Add(r); continue; }
            if (!OwnerMatches(r.Owner, ids)) continue;
            if (r.IsRestricted && !(cleared ??= await new Notifications.ReminderAudience(_users, _roles, _owners)
                    .CanSeeAsync(userId, true, null, [], ct)))
                continue;
            kept.Add(r);
        }
        return kept
            .OrderBy(r => r.DueAtUtc ?? DateTimeOffset.MaxValue)
            .Select(r => new AgendaItem(
                r.CaseId, r.CaseNumber, r.CaseTitle, r.Severity, r.ActionItemId, r.Title,
                r.Owner, r.DueAtUtc, OwnerMatches(r.Owner, ids)))
            .ToList();
    }

    private IQueryable<Row> OpenItems(IAppDbContext db) =>
        from a in db.ActionItems.AsNoTracking()
        where a.Status != ActionItemStatus.Done && a.Status != ActionItemStatus.Cancelled
        join c in db.Cases.AsNoTracking().ForUser(_user).ExcludingExercises() on a.CaseId equals c.Id // PROD-43: drills off the agenda
        where !c.IsArchived && c.Phase != CasePhase.Closed   // BUG-211: a closed case's tasks aren't work, as in My work and Needs action
        select new Row(
            c.Id, c.CaseNumber, c.Title, c.Severity, c.IsRestricted, c.IncidentCommander,
            a.Id, a.Title, a.DueAtUtc, a.Owner,
            c.IncidentCommander == _user.UserId || c.Assignments.Any(x => x.UserId == _user.UserId));

    private sealed record Row(
        Guid CaseId, string CaseNumber, string CaseTitle, Severity Severity, bool IsRestricted,
        string? IncidentCommander, Guid ActionItemId, string Title, DateTimeOffset? DueAtUtc, string? Owner,
        bool IsMine);

    /// <summary>
    /// Buckets a due date relative to <paramref name="now"/>, with calendar days in <paramref name="zone"/>: today ends
    /// at local midnight, and "this week" runs through the six days after it. Shared with the email digest.
    /// WF-64: given the <paramref name="organization"/>'s zone, a due at 23:59 there (picked as a bare date) falls on that
    /// day, not on the day the instant lands on in <paramref name="zone"/> (a New York "due 4 Dec" is 5 Dec in UTC).
    /// </summary>
    public static AgendaBucketKind Bucket(DateTimeOffset? due, DateTimeOffset now, TimeZoneInfo zone, TimeZoneInfo? organization = null)
    {
        if (due is not { } d) return AgendaBucketKind.NoDueDate;
        if (d < now) return AgendaBucketKind.Overdue;

        var today = ZonedDays.Of(now, zone);
        var day = organization is not null && TimeZoneInfo.ConvertTime(d, organization).TimeOfDay == BareDateDue
            ? ZonedDays.Of(d, organization)
            : ZonedDays.Of(d, zone);
        var ahead = day.DayNumber - today.DayNumber;
        return ahead <= 0 ? AgendaBucketKind.Today : ahead < 7 ? AgendaBucketKind.ThisWeek : AgendaBucketKind.Later; // through end of the week ahead
    }

    // WF-64: the time of day a due picked without a time is stored at, on the organization's calendar (DayValues.EndOfDay).
    private static readonly TimeSpan BareDateDue = new(23, 59, 0);

    private bool MatchesOwner(string? owner, string? ownerFilter)
    {
        if (string.IsNullOrWhiteSpace(ownerFilter)) return true;               // everyone
        if (ownerFilter == MineOwnerFilter) return OwnedByMe(owner);
        return owner is not null && string.Equals(owner.Trim(), ownerFilter.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    private bool OwnedByMe(string? owner) => TaskOwner.IsMine(owner, _user);

    // Another person's identifiers: their id, enriched from the directory.
    private IReadOnlyList<string> Identifiers(string userId)
    {
        var set = new List<string>();
        void Add(string? v) { if (!string.IsNullOrWhiteSpace(v)) set.Add(v.Trim()); }
        Add(userId);
        if (_users.Resolve(userId) is { } summary)
        {
            Add(summary.DisplayName);
            Add(summary.Email);
            Add(summary.UserPrincipalName);
        }
        return set;
    }

    private static bool OwnerMatches(string? owner, IReadOnlyList<string> identifiers) => TaskOwner.Matches(owner, identifiers);
}
