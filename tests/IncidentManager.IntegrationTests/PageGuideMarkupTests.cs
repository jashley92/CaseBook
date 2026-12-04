using System.Text.RegularExpressions;
using AwesomeAssertions;
using IncidentManager.Web.Components.Shared;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>
/// CAP-44: the "Show me around" guides are data (<see cref="PageGuides"/>). Every step's target must be in its page's
/// markup (or the component it names, which the page must use), so renaming a control can't silently leave a step that
/// points at nothing. Each guide has three to six steps and is offered somewhere.
/// </summary>
public sealed partial class PageGuideMarkupTests
{
    public static TheoryData<string> Keys()
    {
        var keys = new TheoryData<string>();
        foreach (var g in PageGuides.All) keys.Add(g.Key);
        return keys;
    }

    [Fact]
    public void The_main_pages_each_have_a_guide()
    {
        PageGuides.All.Select(g => g.Key).Should().BeEquivalentTo(["desk", "case-list", "case", "find", "program-report"]);
        PageGuides.All.Select(g => g.Key).Should().OnlyHaveUniqueItems();
    }

    [Theory]
    [MemberData(nameof(Keys))]
    public void Every_step_names_a_control_in_its_page_markup(string key)
    {
        var guide = PageGuides.For(key)!;
        guide.Steps.Count.Should().BeInRange(3, 6, "a guide is short");
        var page = Markup(guide.Page);
        foreach (var step in guide.Steps)
        {
            step.Text.Should().EndWith(".", "each step is one short sentence");
            step.Text.Length.Should().BeLessThan(130, $"'{step.Text}' is short enough to read at a glance");
            var source = step.Source ?? guide.Page;
            if (step.Source is not null)
                page.Should().Contain($"<{Path.GetFileNameWithoutExtension(step.Source)} ",
                    $"{guide.Page} draws {step.Source}, where {step.Target} is");
            InMarkup(Markup(source), step.Target).Should().BeTrue($"{step.Target} ({key}) is in {source}");
        }
    }

    [Theory]
    [MemberData(nameof(Keys))]
    public void Every_guide_is_offered_by_a_show_me_around_button(string key)
    {
        var offered = Directory.EnumerateFiles(Path.Combine(WebRoot(), "Components"), "*.razor", SearchOption.AllDirectories)
            .Select(File.ReadAllText)
            .Any(text => text.Contains($"Guide=\"{key}\"", StringComparison.Ordinal)
                         || text.Contains($"<ShowMeAround Key=\"{key}\"", StringComparison.Ordinal));
        offered.Should().BeTrue($"a page offers the '{key}' guide");
    }

    [Fact]
    public void The_checker_reads_ids_classes_and_attributes_and_nothing_looser()
    {
        const string markup = """<div id="a-b" class="x im-y @(on ? "z" : "")" data-guide="q"><Card Class="desk-needs"></div>""";
        InMarkup(markup, "#a-b").Should().BeTrue();
        InMarkup(markup, ".im-y").Should().BeTrue();
        InMarkup(markup, ".y").Should().BeFalse("a class is a whole token");
        InMarkup(markup, ".desk-needs").Should().BeTrue("a component's Class parameter is its class");
        InMarkup(markup, "[data-guide=\"q\"]").Should().BeTrue();
        InMarkup(markup, "#nope").Should().BeFalse();
        InMarkup(markup, "div > .x").Should().BeFalse("only simple selectors are checked, so only they are allowed");
    }

    [Fact]
    public void The_script_closes_on_escape_follows_its_control_and_respects_reduced_motion()
    {
        var js = File.ReadAllText(Path.Combine(WebRoot(), "wwwroot", "js", "guide.js"));
        js.Should().Contain("e.key !== 'Escape'").And.Contain("stopImmediatePropagation", "the page's own Escape doesn't also fire");
        js.Should().Contain("opener.focus()", "focus goes back to the button");
        js.Should().Contain("addEventListener'").And.Contain("'scroll', soon, { capture: true").And.Contain("'resize', soon")
            .And.Contain("new ResizeObserver(soon)").And.Contain("new MutationObserver(", "the ring follows its control");
        js.Should().Contain("prefers-reduced-motion: reduce");
        File.ReadAllText(Path.Combine(WebRoot(), "Components", "Shared", "ShowMeAround.razor.css"))
            .Should().Contain("var(--im-move-", "the card's fade and the ring's pulse stop with the one reduced-motion switch")
            .And.NotContain("prefers-reduced-motion");
        File.ReadAllText(Path.Combine(WebRoot(), "Components", "App.razor")).Should().MatchRegex(@"js/guide\.js\?v=\d");
    }

    // Whether a simple selector (#id, .class or [attribute="value"]) is in the markup. A component's Class parameter
    // counts as its class.
    private static bool InMarkup(string markup, string selector)
    {
        if (IdSelector().Match(selector) is { Success: true } id)
            return markup.Contains($"id=\"{id.Groups[1].Value}\"", StringComparison.Ordinal);
        if (ClassSelector().Match(selector) is { Success: true } cls)
            return ClassAttribute().Matches(markup).Any(m => m.Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Contains(cls.Groups[1].Value, StringComparer.Ordinal));
        if (AttributeSelector().Match(selector) is { Success: true } attr)
            return markup.Contains($"{attr.Groups[1].Value}=\"{attr.Groups[2].Value}\"", StringComparison.Ordinal);
        return false;
    }

    private static string Markup(string relative) => File.ReadAllText(Path.Combine(WebRoot(), "Components", relative));

    private static string WebRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var web = Path.Combine(dir.FullName, "src", "IncidentManager.Web");
            if (Directory.Exists(web)) return web;
        }
        throw new DirectoryNotFoundException("src/IncidentManager.Web not found above the test output.");
    }

    [GeneratedRegex(@"^#([\w-]+)$")]
    private static partial Regex IdSelector();

    [GeneratedRegex(@"^\.([\w-]+)$")]
    private static partial Regex ClassSelector();

    [GeneratedRegex(@"^\[([\w-]+)=""([^""]+)""\]$")]
    private static partial Regex AttributeSelector();

    [GeneratedRegex(@"\b[Cc]lass=""([^""]*)""")]
    private static partial Regex ClassAttribute();
}
