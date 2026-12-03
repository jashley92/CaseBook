using IncidentManager.Domain.Entities;
using IncidentManager.Domain.Enums;

namespace IncidentManager.IntegrationTests.QueryBudget;

/// <summary>
/// CAP-46: the data the query budget runs on, the same every time: <see cref="Cases"/> cases (a tenth restricted to
/// people the analyst isn't among, a third with the analyst as incident commander, half moved on to Containment), each
/// with timeline entries, working notes, tasks (some the analyst's, some overdue), indicators and a colleague's audit trail.
/// Big enough that a read growing with the data shows, small enough to write in a few seconds. Written through the audit
/// chain, as the app writes it, by a colleague (<see cref="Other"/>).
/// </summary>
public static class Seed
{
    public const string Me = "analyst1";
    public const string Other = "analyst2";
    public const int Cases = 60;
    public const int EntriesPerCase = 12;
    public const int NotesPerCase = 6;
    public const int TasksPerCase = 4;
    public const int IndicatorsPerCase = 3;

    /// <summary>Writes the cases in a fixed order; returns their ids in that order.</summary>
    public static async Task<IReadOnlyList<Guid>> WriteAsync(TestDatabase database, FixedClock clock)
    {
        var at = clock.UtcNow;
        var ids = new List<Guid>();
        for (var c = 0; c < Cases; c++)
        {
            var opened = at.AddHours(-24 * 30 + c * 6);
            clock.UtcNow = opened;
            var k = Case.Open(2026, c + 1, $"Budget_{c:D3}", $"Budget case {c}", c % 7 == 0 ? Classification.Breach : Classification.Incident,
                (Severity)(c % 4), CaseOrigin.InternalDetection, Other, opened);
            k.IsRestricted = c % 10 == 9;
            k.Assign(c % 3 == 0 ? Me : Other, c % 3 == 0 ? "Analyst One" : "Analyst Two", CaseAssignmentRole.IncidentCommander, Other, opened);
            for (var i = 0; i < EntriesPerCase; i++)
            {
                var when = opened.AddMinutes(10 * i);
                k.TimelineEntries.Add(new TimelineEntry
                {
                    Kind = TimelineKind.Event, OccurredAtUtc = when, CreatedBy = Other, CreatedAtUtc = when, Source = "EDR",
                    Description = $"Credential dumping on WS-{c:D3}{i:D2}: lsass memory read by an unsigned binary.",
                });
            }
            for (var i = 0; i < NotesPerCase; i++)
                k.Notes.Add(new AnalystNote
                {
                    CreatedBy = Other, CreatedAtUtc = opened.AddMinutes(5 + 10 * i),
                    Body = $"Beaconing from WS-{c:D3}{i:D2} to 203.0.113.{(c + i) % 250}; isolated it and pulled the EDR timeline.",
                });
            for (var i = 0; i < TasksPerCase; i++)
                k.ActionItems.Add(new ActionItem
                {
                    Title = $"Follow up {i} on case {c}", Owner = i % 2 == 0 ? Me : Other, DueAtUtc = at.AddDays(i - 2 + c % 3),
                    Status = i == 3 ? ActionItemStatus.Done : ActionItemStatus.Open, CreatedBy = Other, CreatedAtUtc = opened,
                });
            for (var i = 0; i < IndicatorsPerCase; i++)
                k.Entities.Add(new CaseEntity
                {
                    Type = EntityType.IpAddress, Value = $"203.0.113.{(c + i) % 250}", Disposition = EntityDisposition.Malicious,
                    CreatedBy = Other, CreatedAtUtc = opened,
                });
            await using (var db = database.NewContext())
            {
                db.Cases.Add(k);
                await db.SaveChangesAsync();
            }
            if (c % 2 == 1)
            {
                clock.UtcNow = opened.AddHours(2);
                await using var db = database.NewContext();
                var saved = await db.Cases.FindAsync(k.Id);
                saved!.ChangePhase(CasePhase.Containment, null, Other, clock.UtcNow);
                await db.SaveChangesAsync();
            }
            ids.Add(k.Id);
        }
        // The analyst pinned two of their cases.
        await using (var db = database.NewContext())
        {
            db.PinnedCases.Add(new PinnedCase { UserId = Me, CaseId = ids[0], PinnedAtUtc = at.AddDays(-3) });
            db.PinnedCases.Add(new PinnedCase { UserId = Me, CaseId = ids[3], PinnedAtUtc = at.AddDays(-2) });
            await db.SaveChangesAsync();
        }
        clock.UtcNow = at;
        return ids;
    }
}
