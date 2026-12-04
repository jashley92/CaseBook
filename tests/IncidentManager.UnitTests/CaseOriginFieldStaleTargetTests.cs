using System.Text.RegularExpressions;
using AwesomeAssertions;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// The origin editor only ever flips the origin, so which way it goes is decided by what the case was when the form was
/// opened. Working it out again at save time from the live case meant a colleague's origin change, reaching the open form,
/// turned the save into the opposite change: it undid theirs, cleared their vendor details and put this reason on it. The
/// direction is kept from when the form opened, so such a save is refused ("already has that origin") instead.
/// </summary>
public class CaseOriginFieldStaleTargetTests
{
    [Fact]
    public void The_origin_save_goes_the_way_the_form_was_opened_for()
    {
        var src = ComponentSourceScanner.Sources().Single(s => s.File.EndsWith("CaseTabs/CaseOriginField.razor", StringComparison.Ordinal));
        var methods = ComponentSourceScanner.Methods(src.Code).ToList();
        var save = methods.Single(m => m.Name == "SaveCore").Body;
        var begin = methods.Single(m => m.Name == "Begin").Body;

        var call = Regex.Match(save, @"ChangeOriginAsync\(\s*Case\.Id\s*,\s*(?<to>[^,]+),");
        call.Success.Should().BeTrue("the scan must find the save");
        var to = call.Groups["to"].Value.Trim();
        if (Regex.Match(save, @"var\s+" + Regex.Escape(to) + @"\s*=\s*(?<v>[^;]+);") is { Success: true } local)
            to = local.Groups["v"].Value.Trim();

        to.Should().MatchRegex(@"^_\w+$", "the save must send the origin chosen when the form opened, held in a field, not one worked out from the live case");
        begin.Should().Contain(to, "Begin must record which way the form changes the origin");
    }
}
