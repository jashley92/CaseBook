using AwesomeAssertions;
using Bunit;
using IncidentManager.Domain.Entities;
using IncidentManager.Web.Components.Pages.CaseTabs;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;

namespace IncidentManager.IntegrationTests.Components;

/// <summary>
/// E-14: the related-case picker on the case page (the Connections part of <see cref="CaseOverviewTab"/>), over the
/// real case service: search, pick, change, and BUG-482's guard that an older, slower search doesn't land last.
/// </summary>
public sealed class CaseLinkPickerTests : ComponentTest
{
    // The search's own query (case number or title, lower-cased); the tab's other reads don't lower anything.
    private readonly GatedReadInterceptor _slowSearch = new("lower(");

    public CaseLinkPickerTests() => Interceptors.Add(_slowSearch);

    private async Task<IRenderedComponent<CaseOverviewTab>> RenderConnections(Case open)
    {
        var cut = Render<CaseOverviewTab>(p => p
            .Add(x => x.Case, open)
            .Add(x => x.CaseId, open.Id)
            .Add(x => x.CanEdit, true)
            .Add(x => x.Section, "Connections"));
        await cut.WaitForElement("button:contains('Link a case')").ClickAsync(new MouseEventArgs());
        return cut;
    }

    private static IReadOnlyList<string> Results(IRenderedComponent<CaseOverviewTab> cut) =>
        cut.FindAll(".list-group-item-action").Select(b => b.TextContent).ToList();

    [Fact]
    public async Task Typing_finds_other_cases_by_title_and_picking_one_readies_the_link()
    {
        var open = await CreateCaseAsync("Phishing at the front desk");
        var other = await CreateCaseAsync("Phishing kit reused");
        await CreateCaseAsync("Ransomware on the file server");
        var cut = await RenderConnections(open);

        cut.Find("#ov-link-query").Input("PHISH");

        cut.WaitForAssertion(() => Results(cut).Should().ContainSingle()
            .Which.Should().Contain("Phishing kit reused", "the search ignores case and leaves out the case it's on"));
        cut.Find("button:contains('Add link')").HasAttribute("disabled").Should().BeTrue("no case is picked yet");

        await cut.Find(".list-group-item-action").ClickAsync(new MouseEventArgs());   // waits for the render, unlike Click()

        cut.Find(".im-badge.im-b-info").TextContent.Should().Be($"{other.CaseNumber} — {other.Title}");
        cut.FindAll("#ov-link-query").Should().BeEmpty("the box gives way to the picked case");
        cut.Find("button:contains('Add link')").HasAttribute("disabled").Should().BeFalse();

        await cut.Find("button:contains('Change')").ClickAsync(new MouseEventArgs());
        cut.Find("#ov-link-query").GetAttribute("value").Should().BeEmpty("Change starts the search again");
        Results(cut).Should().BeEmpty();
    }

    [Fact]
    public async Task A_search_with_no_match_says_so()
    {
        var open = await CreateCaseAsync("Phishing at the front desk");
        var cut = await RenderConnections(open);

        cut.Find("#ov-link-query").Input("nothing like this");

        cut.WaitForAssertion(() => cut.Markup.Should().Contain("No matching cases that you have access to."));
    }

    [Fact]
    public async Task An_older_search_that_answers_last_does_not_replace_the_newer_results()
    {
        var open = await CreateCaseAsync("Current incident");
        await CreateCaseAsync("Phishing kit reused");
        await CreateCaseAsync("Ransomware on the file server");
        var cut = await RenderConnections(open);

        // "phish" goes out first and is slow; "ransom" goes out after it and answers at once.
        _slowSearch.Arm();
        var slow = cut.InvokeAsync(() => cut.Find("#ov-link-query").InputAsync(new ChangeEventArgs { Value = "phish" }));
        await _slowSearch.Held.WaitAsync(Waits.Hang);
        cut.Find("#ov-link-query").Input("ransom");
        cut.WaitForAssertion(() => Results(cut).Should().ContainSingle().Which.Should().Contain("Ransomware"));

        _slowSearch.Release();
        await slow.WaitAsync(Waits.Hang);

        cut.WaitForAssertion(() => Results(cut).Should().ContainSingle()
            .Which.Should().Contain("Ransomware", "the phishing results came back last but are for a search no longer typed"));
    }
}
