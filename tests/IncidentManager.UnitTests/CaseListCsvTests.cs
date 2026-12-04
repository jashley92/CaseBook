using AwesomeAssertions;
using IncidentManager.Application.Cases;
using IncidentManager.Domain.Enums;
using Xunit;

namespace IncidentManager.UnitTests;

public sealed class CaseListCsvTests
{
    private static string[] Row(CaseListItem item)
    {
        var csv = CaseListCsv.Build([item], DateTimeOffset.UnixEpoch, false, _ => "Incident", _ => "Recovery", _ => "High", _ => "");
        var lines = csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        var header = lines[1].Split(',');
        var row = lines[2].Split(',');
        return [row[Array.IndexOf(header, "contained_utc")], row[Array.IndexOf(header, "containment_not_needed")]];
    }

    private static CaseListItem Item(bool notNeeded) =>
        new(Guid.NewGuid(), "IRP-2026-001", "t", Classification.Incident, CasePhase.Recovery, Severity.High, CaseOrigin.InternalDetection,
            false, false, false, DateTimeOffset.UnixEpoch, null, DateTimeOffset.UnixEpoch.AddHours(1),
            new DateTimeOffset(2026, 10, 5, 9, 0, 0, TimeSpan.Zero), null, ContainmentNotNeeded: notNeeded);

    [Fact]
    public void A_case_that_needed_no_containment_has_no_contained_time_and_says_so()
    {
        // Skipping containment stamps ContainedAtUtc with the decision time; that is not a containment.
        Row(Item(notNeeded: true)).Should().Equal("", "yes");
    }

    [Fact]
    public void A_contained_case_keeps_its_contained_time()
    {
        Row(Item(notNeeded: false)).Should().Equal("2026-10-05 09:00:00", "no");
    }
}
