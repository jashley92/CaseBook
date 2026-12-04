using System.Text.RegularExpressions;
using AwesomeAssertions;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// The Settings page saves each setting whole (a list setting such as the legal distribution list with every line). A save
/// without the stored value the page loaded wrote a stale page's whole list over a colleague's addition, and neither was
/// told. So every save on the page carries that stamp, or is reviewed below.
/// </summary>
public class AdminSettingsStaleSaveTests
{
    // Saves that pass no stamp, with why.
    private static readonly Dictionary<string, string> Reviewed = new(StringComparer.Ordinal)
    {
        ["\"Branding:AccentColor\""] = "one hex color picked from the brand card; the last choice stands and each change is audited",
        ["\"Branding:InkColor\""] = "one hex color picked from the brand card; the last choice stands and each change is audited",
    };

    [Fact]
    public void Every_settings_save_on_the_page_carries_the_value_it_loaded()
    {
        var page = File.ReadAllText(Path.Combine(ComponentSourceScanner.ComponentsRoot(), "Pages", "Admin.razor"));
        var calls = Regex.Matches(page, @"Settings\.SetAsync\(([^()]*(?:\([^()]*\)[^()]*)*)\)").Select(m => m.Groups[1].Value).ToList();
        calls.Should().HaveCountGreaterThan(1, "the scan must find the page's saves");

        var offenders = calls
            .Select(args => args.Split(',').Select(a => a.Trim()).ToList())
            .Where(args => args.Count < 3 && !Reviewed.ContainsKey(args[0]))
            .Select(args => string.Join(", ", args))
            .ToList();
        offenders.Should().BeEmpty("a setting is saved whole, so the save carries the stored value the page loaded: {0}",
            string.Join("; ", offenders));
    }
}
