using AwesomeAssertions;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// "Assign to me" is offered when the page's copy of the case doesn't have the viewer on it, which can be out of date.
/// Clicked after a colleague had named the viewer incident commander, the old full assign changed their role to Analyst
/// and left the case with no incident commander. The self-assign only adds (REV-26's AddAssigneeAsync), so someone
/// already on the case keeps their seat.
/// </summary>
public class AssignToMeAddOnlyTests
{
    [Fact]
    public void Assign_to_me_only_adds_and_never_changes_an_existing_seat()
    {
        var parts = ComponentSourceScanner.Components().Single(c => c.File == "Pages/CaseWorkspace.razor").Parts;
        var body = parts.SelectMany(p => ComponentSourceScanner.Methods(p.Code)).Single(m => m.Name == "AssignToMeCore").Body;

        body.Should().Contain("Cases.AddAssigneeAsync(", "a self-assign from a stale page must not demote an incident commander");
        body.Should().NotContain("Cases.AssignAsync(", "the full assign changes the role of someone already on the case");
    }
}
