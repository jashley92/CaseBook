using AwesomeAssertions;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// The email template editor previews half a second after typing stops, and a preview that worked cleared the page's
/// error. Save pressed inside that half second could be refused (a colleague saved meanwhile) or land saved but not in
/// effect; the pending preview then wiped that message. A preview now clears only the error a preview put up.
/// </summary>
public class TemplatePreviewKeepsSaveErrorTests
{
    [Fact]
    public void A_working_preview_clears_only_its_own_error()
    {
        var parts = ComponentSourceScanner.Components().Single(c => c.File == "Pages/AdminEmailTemplates.razor").Parts;
        var body = parts.SelectMany(p => ComponentSourceScanner.Methods(p.Code)).Single(m => m.Name == "UpdatePreview").Body;

        var clears = body.Split('\n').Select(l => l.Trim()).Where(l => l.Contains("_error = null", StringComparison.Ordinal)).ToList();
        clears.Should().NotBeEmpty("a preview that works again takes down its own failure");
        clears.Should().AllSatisfy(l => l.Should().StartWith("if (ReferenceEquals(_error, _previewError))",
            "a Save, Reset or Send test error set while the preview waited must stay"));
    }
}
