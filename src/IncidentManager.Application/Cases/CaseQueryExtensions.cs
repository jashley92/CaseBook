using IncidentManager.Application.Abstractions;
using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;
using Microsoft.EntityFrameworkCore;

namespace IncidentManager.Application.Cases;

public static class CaseQueryExtensions
{
    /// <summary>Applies need-to-know scoping so a user only sees cases they are entitled to (none without ViewCases).</summary>
    public static IQueryable<Case> ForUser(this IQueryable<Case> query, ICurrentUser user)
    {
        // Need-to-know is keyed on capabilities, not specific roles, so a custom role granting either
        // capability behaves correctly without touching this scoping logic:
        //   • ViewAllCases — full leadership/oversight: every case, restricted or not.
        //   • ViewRestricted (F-22) — clearance to open restricted (need-to-know) cases, held by roles that
        //     work sensitive matters without the org-wide oversight ViewAllCases implies (IncidentCommander,
        //     LegalPrivacy). Under this single scoping gate both converge on "see everything", but they are
        //     distinct grants; wiring ViewRestricted here makes the permission enforce what its name and the
        //     access-review report already claim (it was previously declared and displayed but never consulted).
        // BUG-465: no case at all without ViewCases (as CaseAudience.CanSee). Windows auth signs in every domain user,
        // and a signed-in user with no CaseBook role reached every non-restricted case through the palette and tabs.
        if (!user.Has(Permission.ViewCases)) return query.Where(_ => false);
        if (user.Has(Permission.ViewAllCases) || user.Has(Permission.ViewRestricted)) return query;

        // Otherwise: every non-restricted case, plus any restricted case the user commands or is assigned to.
        var uid = user.UserId;
        return query.Where(c =>
            !c.IsRestricted
            || c.IncidentCommander == uid
            || c.Assignments.Any(a => a.UserId == uid));
    }

    /// <summary>
    /// A case picker's match: the case number or title contains <paramref name="text"/>, ignoring case. Unfiltered for a
    /// blank query. BUG-51: ToLower() translates to SQL LOWER(), so this ignores case on every provider (SQLite's LIKE via
    /// Contains is case-sensitive for non-ASCII; the invariant overload doesn't translate).
    /// </summary>
    public static IQueryable<Case> MatchingNumberOrTitle(this IQueryable<Case> query, string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return query;
        var term = text.Trim().ToLowerInvariant();
#pragma warning disable CA1304, CA1311, CA1862
        return query.Where(c => c.CaseNumber.ToLower().Contains(term) || c.Title.ToLower().Contains(term));
#pragma warning restore CA1304, CA1311, CA1862
    }

    /// <summary>
    /// Which of <paramref name="caseIds"/> the user's need-to-know reaches (removed cases included), for a list that names
    /// only those and counts the rest: Administer alone doesn't clear anyone for restricted matters (BUG-707's rule).
    /// </summary>
    public static async Task<HashSet<Guid>> ClearedCaseIdsAsync(this IAppDbContext db, ICurrentUser user,
        IReadOnlyCollection<Guid> caseIds, CancellationToken ct = default) =>
        caseIds.Count == 0 ? [] : (await db.Cases.AsNoTracking().IgnoreQueryFilters().ForUser(user)
            .Where(c => caseIds.Contains(c.Id)).Select(c => c.Id).ToListAsync(ct)).ToHashSet();

    /// <summary>
    /// PROD-43: drops tabletop/exercise cases. Applied at every org-posture aggregate, automated reminder,
    /// pushed feed, and cross-case IOC-correlation query, so a drill never pollutes real metrics or gets
    /// suggested for linking to a live case. Deliberately NOT part of <see cref="ForUser"/> — an exercise
    /// case must stay fully visible in its own workspace and (on request) the case list; this only strips it
    /// from the aggregate/automation surfaces.
    /// </summary>
    public static IQueryable<Case> ExcludingExercises(this IQueryable<Case> query) =>
        query.Where(c => !c.IsExercise);
}
