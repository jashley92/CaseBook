using AwesomeAssertions;
using Bunit;
using IncidentManager.Domain.Enums;
using IncidentManager.Web.Components.Shared;

namespace IncidentManager.IntegrationTests.Components;

/// <summary>The timeline step's ATT&amp;CK box: type-ahead over techniques and tactics, the chip, and a custom T-id.</summary>
public sealed class AttackStepPickerTests : ComponentTest
{
    private string _technique = "";
    private MitreTactic _tactic = MitreTactic.Unspecified;

    private IRenderedComponent<AttackStepPicker> RenderPicker() => Render<AttackStepPicker>(p => p
        .Add(x => x.TechniqueId, _technique)
        .Add(x => x.TechniqueIdChanged, v => _technique = v)
        .Add(x => x.Tactic, _tactic)
        .Add(x => x.TacticChanged, v => _tactic = v));

    private static IReadOnlyList<string> Items(IRenderedComponent<AttackStepPicker> cut) =>
        cut.FindAll(".atk-item").Select(b => b.TextContent.Trim()).ToList();

    [Fact]
    public void Typing_shows_matching_techniques_and_tactics_in_their_own_groups()
    {
        var cut = RenderPicker();
        cut.FindAll(".atk-menu").Should().BeEmpty("nothing is typed yet");

        cut.Find("input").Input("phish");
        cut.FindAll(".atk-group").Select(g => g.TextContent).Should().Equal("Techniques");
        Items(cut).Should().Contain(i => i.Contains("T1566") && i.Contains("Phishing"));

        cut.Find("input").Input("initial");
        cut.FindAll(".atk-group").Select(g => g.TextContent).Should().StartWith("Tactics");
        Items(cut).Should().Contain(i => i.Contains("Initial Access") && i.Contains("TA0001"));
    }

    [Fact]
    public void Picking_a_technique_sets_it_and_its_tactic_and_shows_the_chip()
    {
        var cut = RenderPicker();
        cut.Markup.Should().Contain("No technique or tactic yet.");

        cut.Find("input").Input("T1566");
        cut.FindAll(".atk-item").First(b => b.TextContent.Contains("Phishing")).Click();

        _technique.Should().Be("T1566");
        _tactic.Should().Be(MitreTactic.InitialAccess, "a technique brings its primary tactic");
        cut.FindAll(".atk-menu").Should().BeEmpty("the menu closes on a pick");
        cut.Find("input").GetAttribute("value").Should().BeEmpty("the box clears for the next search");
        var chip = cut.Find(".im-chip");
        chip.QuerySelector("code")!.TextContent.Should().Be("T1566");
        chip.TextContent.Should().Contain("Phishing").And.Contain("Initial Access");
    }

    [Fact]
    public void Picking_a_tactic_records_a_tactic_only_step_and_clears_the_technique()
    {
        _technique = "T1566";
        _tactic = MitreTactic.InitialAccess;
        var cut = RenderPicker();

        cut.Find("input").Input("exfil");
        cut.FindAll(".atk-item").First(b => b.TextContent.Contains("TA0010")).Click();

        _technique.Should().BeEmpty();
        _tactic.Should().Be(MitreTactic.Exfiltration);
        cut.Find(".im-chip").TextContent.Should().Contain("tactic only").And.NotContain("T1566");
    }

    [Fact]
    public void An_id_not_in_the_catalogue_is_offered_as_a_custom_technique()
    {
        var cut = RenderPicker();

        cut.Find("input").Input("t9999.123");
        var custom = cut.FindAll(".atk-item").Should().ContainSingle().Subject;
        custom.TextContent.Should().Contain("T9999.123").And.Contain("Use as a custom technique");

        custom.Click();
        _technique.Should().Be("T9999.123", "the id is upper-cased");
        _tactic.Should().Be(MitreTactic.Unspecified, "a custom id has no known tactic");
        cut.Find(".im-chip code").TextContent.Should().Be("T9999.123");
    }

    [Fact]
    public void Clearing_the_chip_empties_the_choice()
    {
        _technique = "T1566";
        _tactic = MitreTactic.InitialAccess;
        var cut = RenderPicker();

        cut.Find("button[aria-label='Clear selection']").Click();

        _technique.Should().BeEmpty();
        _tactic.Should().Be(MitreTactic.Unspecified);
        cut.Markup.Should().Contain("No technique or tactic yet.");
    }
}
