using System.Globalization;
using System.Text;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Cases;
using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;
using Microsoft.EntityFrameworkCore;
using static IncidentManager.Application.Common.Csv;

namespace IncidentManager.Application.Compliance;

/// <summary>One case carrying a legal / regulatory obligation, flattened for the register. CAP-07:
/// <paramref name="NoticeReferences"/> is each regulator's reference or confirmation number ("NY: NYDFS-114; CA: 2026-88"). CAP-34:
/// <paramref name="OutsideParties"/> is each outside party by role, with its reference ("Insurer: Acme Mutual (CLM-2207);
/// Law enforcement: FBI IC3"). CAP-38: <paramref name="ReportedAtUtc"/> is set only once every regulator in play has its
/// notice, and <paramref name="NotificationStanding"/> says where the case stands ("Partly reported: NY notified …, CA due …").</summary>
public sealed record LegalRegisterRow(
    string CaseNumber, string Title, Classification? Classification, Severity Severity, CasePhase Phase,
    DateTimeOffset OpenedAtUtc, DateTimeOffset? ReferredAtUtc, string? ReferredBy, string? LegalContact,
    string? RelevanceNote, bool LegalHold, MaterialityStatus Materiality, string? MaterialityDecisionMaker,
    DateTimeOffset? MaterialityDecidedOnUtc, int? AffectedIndividuals, string? AffectedJurisdictions,
    DateTimeOffset? ReportedAtUtc, string? DeadlineJurisdiction, DateTimeOffset? DeadlineDueAtUtc, string? DeadlineState,
    string? NoticeReferences = null, string? OutsideParties = null, string? NotificationStanding = null, bool PartlyReported = false);

/// <summary>
/// PROD-12 (Legal/Privacy half): the obligations register as an <b>export</b> — Legal and Privacy don't use the
/// app, so their interface is a file the SOC hands over. Every visible case with a legal-facing obligation: a
/// Legal referral, a legal hold, a Breach classification, or a materiality determination in progress or made —
/// with the referral, hold, materiality, affected-population, regulator-report and notification-deadline facts
/// side by side. Need-to-know scoped; exercises excluded; read-only. The CSV is formula-injection guarded.
/// </summary>
public sealed class LegalRegisterService
{
    private readonly IAppDbContextFactory _factory;
    private readonly ICurrentUser _user;
    private readonly NotificationDeadlineService _deadlines;
    private readonly IUserDirectory _users;

    public LegalRegisterService(IAppDbContextFactory factory, ICurrentUser user, NotificationDeadlineService deadlines,
        IUserDirectory users)
    {
        _factory = factory;
        _user = user;
        _deadlines = deadlines;
        _users = users;
    }

    public async Task<IReadOnlyList<LegalRegisterRow>> BuildAsync(CancellationToken ct = default)
    {
        using var db = _factory.CreateDbContext();
        var scope = db.Cases.AsNoTracking().ForUser(_user).ExcludingExercises()
            .Where(c => c.LegalReferral.IsReferred || c.LegalHold || c.Classification == Classification.Breach
                        || c.Materiality.Status != MaterialityStatus.Undetermined);
        // BUG-11: every case's headline deadline in one pass, reported ones included (met or missed).
        var heads = await _deadlines.HeadlinesNowAsync(db, scope, includeReported: true, ct);
        // CAP-38: which regulators in play are notified, by the reading every view uses, and each outstanding one's deadline.
        var standings = await NotificationDeadlineService.StandingsAsync(db, scope, ct);
        var clocks = await _deadlines.AllNowAsync(db, scope, ct);
        var cases = await scope
            .Select(c => new
            {
                c.Id, c.CaseNumber, c.Title, c.Classification, c.Severity, c.Phase, c.CreatedAtUtc,
                c.LegalReferral.ReferredAtUtc, c.LegalReferral.ReferredBy, c.LegalReferral.ReferredToContact,
                c.LegalReferral.RegulatoryRelevanceNote, c.LegalHold, MaterialityStatus = c.Materiality.Status,
                c.Materiality.DecisionMaker, c.Materiality.DecidedOnUtc, c.AffectedIndividualsCount, c.AffectedStates,
                c.ReportedAtUtc,
                References = c.JurisdictionNotices.Where(n => n.Reference != null)
                    .Select(n => new { n.Jurisdiction, n.Reference }).ToList(),   // CAP-07
                Parties = c.Parties.Select(p => new { p.Role, p.Name, p.Reference, p.EngagedAtUtc, p.CreatedAtUtc }).ToList(),   // CAP-34
            })
            .ToListAsync(ct);

        var rows = new List<LegalRegisterRow>(cases.Count);
        foreach (var c in cases.OrderBy(x => x.CaseNumber, StringComparer.Ordinal))
        {
            // The headline (most urgent) jurisdiction, when the deadline feature is on and a clock applies.
            var h = heads.GetValueOrDefault(c.Id);
            var standing = standings.GetValueOrDefault(c.Id) ?? NoticeStanding.None;
            var dues = clocks.GetValueOrDefault(c.Id) ?? [];
            rows.Add(new LegalRegisterRow(
                c.CaseNumber, c.Title, c.Classification, c.Severity, c.Phase, c.CreatedAtUtc,
                c.ReferredAtUtc, c.ReferredBy is { } by ? _users.DisplayFor(by) : null, c.ReferredToContact,
                c.RegulatoryRelevanceNote, c.LegalHold, c.MaterialityStatus, c.DecisionMaker, c.DecidedOnUtc,
                c.AffectedIndividualsCount, c.AffectedStates, standings.ContainsKey(c.Id) ? standing.ReportedAtUtc : c.ReportedAtUtc,
                h?.JurisdictionLabel, h?.DueAtUtc, h?.State.ToString(),
                c.References.Count == 0 ? null : string.Join("; ", c.References.OrderBy(n => n.Jurisdiction, StringComparer.Ordinal)
                    .Select(n => $"{n.Jurisdiction}: {n.Reference}")),
                c.Parties.Count == 0 ? null : string.Join("; ", c.Parties.OrderBy(p => p.EngagedAtUtc ?? p.CreatedAtUtc)
                    .Select(p => $"{PartyText.Label(p.Role)}: {p.Name}{(p.Reference is null ? "" : $" ({p.Reference})")}")),
                NoticeDetailText.Standing(standing,
                    code => dues.FirstOrDefault(x => string.Equals(x.JurisdictionCode, code, StringComparison.OrdinalIgnoreCase))?.DueAtUtc,
                    // Labelled: the register page shows this line beside a deadline in the viewer's zone.
                    t => t.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC"),
                standing.IsPartlyReported));
        }
        return rows;
    }

    /// <summary>The register as CSV. <paramref name="labels"/> are the organization's display names (the export passes
    /// the same ones the register page shows); without them, the built-in names, never the enum names.</summary>
    public static string ToCsv(IReadOnlyList<LegalRegisterRow> rows, DateTimeOffset generatedAtUtc, MilestoneLabels? labels = null)
    {
        labels ??= new MilestoneLabels(
            c => Admin.TaxonomyCatalog.DefaultLabel("Classification", c?.ToString() ?? "ComplexEvent"),
            s => s.ToString(), p => Admin.TaxonomyCatalog.DefaultLabel("CasePhase", p.ToString()),
            m => m switch { MaterialityStatus.UnderReview => "Under review", MaterialityStatus.NotMaterial => "Not material", _ => m.ToString() });
        var inv = CultureInfo.InvariantCulture;
        static string T(DateTimeOffset? t) => t?.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "";
        var sb = new StringBuilder();
        sb.Append("# CaseBook legal & regulatory obligations register, generated ")
          .Append(generatedAtUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm", inv)).Append(" UTC. Times are UTC.\r\n");
        sb.Append("case_number,title,classification,severity,phase,opened_utc,legal_referred_utc,referred_by,legal_contact," +
                  "regulatory_relevance,legal_hold,materiality,materiality_decision_maker,materiality_decided_utc," +
                  "affected_individuals,affected_jurisdictions,reported_to_regulators_utc,deadline_jurisdiction," +
                  "deadline_due_utc,deadline_status,notice_references,outside_parties,notification_status\r\n");
        foreach (var r in rows)
        {
            string[] f =
            [
                r.CaseNumber, r.Title, labels.Classification(r.Classification), labels.Severity(r.Severity), labels.Phase(r.Phase),
                T(r.OpenedAtUtc), T(r.ReferredAtUtc), r.ReferredBy ?? "", r.LegalContact ?? "", r.RelevanceNote ?? "",
                r.LegalHold ? "Yes" : "No", labels.Materiality(r.Materiality), r.MaterialityDecisionMaker ?? "", T(r.MaterialityDecidedOnUtc),
                r.AffectedIndividuals?.ToString(inv) ?? "", r.AffectedJurisdictions ?? "", T(r.ReportedAtUtc),
                r.DeadlineJurisdiction ?? "", T(r.DeadlineDueAtUtc), r.DeadlineState ?? "", r.NoticeReferences ?? "", r.OutsideParties ?? "",
                r.NotificationStanding ?? "",   // CAP-38
            ];
            sb.Append(string.Join(",", f.Select(Escape))).Append("\r\n");
        }
        return sb.ToString();
    }
}
