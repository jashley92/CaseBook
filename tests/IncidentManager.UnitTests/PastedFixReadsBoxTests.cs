using AwesomeAssertions;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// The import paste box isn't bound, and the "Fix the quotes" repair was built from the text read at the last Preview.
/// Pressed after the analyst had started fixing the text by hand, it replaced the box with the repair of the old text and
/// the hand edits were lost. The fix reads the box first, and only puts the repair in when the box still holds the text
/// it was made from; otherwise what the box holds now is read again.
/// </summary>
public class PastedFixReadsBoxTests
{
    [Fact]
    public void The_fix_button_reads_the_box_before_replacing_it()
    {
        var parts = ComponentSourceScanner.Components().Single(c => c.File == "Pages/CaseImport.razor").Parts;
        var body = parts.SelectMany(p => ComponentSourceScanner.Methods(p.Code)).Single(m => m.Name == "FixPasted").Body;

        body.Should().Contain("ReadBox(", "the box may have been edited since Preview");
        body.IndexOf("ReadBox(", StringComparison.Ordinal).Should().BeLessThan(
            body.IndexOf("ShowInBox(", StringComparison.Ordinal), "the box is checked before the repair overwrites it");
    }
}
