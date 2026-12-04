using AwesomeAssertions;
using IncidentManager.Application.Compliance;
using IncidentManager.Domain.Enums;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>The register CSV Legal receives names classification, severity, phase and materiality the way the
/// register page does, not by their enum names ("ComplexEvent", "PostIncident", "UnderReview").</summary>
public class LegalRegisterCsvTests
{
    private static readonly DateTimeOffset At = new(2026, 8, 10, 14, 30, 0, TimeSpan.Zero);

    private static LegalRegisterRow Row(Classification? classification) => new(
        "2026-08_01", "Vendor breach", classification, Severity.High, CasePhase.PostIncident, At, null, null, null, null,
        LegalHold: false, MaterialityStatus.UnderReview, null, null, null, null, null, null, null, null);

    private static string[] DataCells(string csv) => csv.Split("\r\n")[2].Split(',');

    [Fact]
    public void Without_labels_the_csv_uses_the_built_in_display_names()
    {
        var cells = DataCells(LegalRegisterService.ToCsv([Row(null)], At));
        cells[2].Should().Be("Complex Event");
        cells[4].Should().Be("Post-Incident");
        cells[11].Should().Be("Under review");
    }

    [Fact]
    public void With_labels_the_csv_uses_the_organizations_names()
    {
        var csv = LegalRegisterService.ToCsv([Row(Classification.AdverseEvent)], At,
            new(c => $"C:{c}", s => $"S:{s}", p => $"P:{p}", m => $"M:{m}"));
        var cells = DataCells(csv);
        cells[2].Should().Be("C:AdverseEvent");
        cells[3].Should().Be("S:High");
        cells[4].Should().Be("P:PostIncident");
        cells[11].Should().Be("M:UnderReview");
    }
}
