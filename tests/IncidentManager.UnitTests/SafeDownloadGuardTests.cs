using System.Text.RegularExpressions;
using AwesomeAssertions;
using Xunit;
using static IncidentManager.UnitTests.ComponentSourceScanner;

namespace IncidentManager.UnitTests;

/// <summary>
/// PROD-58: a file that can run (or every file, under Evidence:SafeDownload = Always) downloads first inside a zip with
/// the password "infected", and its plain file only after a confirmation. The evidence side panel (RD-06) offered one
/// plain "Download" link for any file, so invoice.exe arrived as a bare executable from the panel while the Evidence tab
/// zipped it. Every component that links to a file's plain download (evidence/{id}) asks EvidenceRisk.ZipFirst first.
/// </summary>
public class SafeDownloadGuardTests
{
    // href="evidence/@x.Id" with nothing after the id (not /safe, /inline, ...).
    private static readonly Regex PlainLink = new(@"href=""evidence/@[\w.()]+""", RegexOptions.None, TimeSpan.FromSeconds(1));

    // Known and reported separately: the screenshot viewer offers its image's plain download (an image isn't risky by
    // type, but under Always it should be zipped too).
    private static readonly HashSet<string> Pending = new(StringComparer.Ordinal)
    {
        "Pages/Workspace/WorkspaceDialogs.razor",
    };

    [Fact]
    public void Every_plain_evidence_download_link_follows_the_safe_download_policy()
    {
        var offenders = Components()
            .Where(c => !Pending.Contains(c.File))
            .Where(c => c.Parts.Any(p => PlainLink.IsMatch(p.Raw)))
            .Where(c => !c.Parts.Any(p => p.Raw.Contains("EvidenceRisk.ZipFirst(", StringComparison.Ordinal)))
            .Select(c => c.File)
            .ToList();

        offenders.Should().BeEmpty(
            "a plain download of a file that can run must sit behind EvidenceRisk.ZipFirst and the plain-file confirmation (PROD-58)");
    }

    [Fact]
    public void The_evidence_panel_offers_the_safe_download()
    {
        var panel = Sources().Single(s => s.File == "Pages/CaseTabs/EvidencePanel.razor").Raw;
        panel.Should().Contain("Evidence.Limits.SafeDownloadMode", "the administrator's policy applies in the panel too");
        panel.Should().Contain("href=\"evidence/@ev.Id/safe\"", "the zip with the password \"infected\" is offered");
        panel.Should().Contain("EvidenceRisk.PlainFileWarning(", "the plain file's confirmation says why it's risky");
    }
}
