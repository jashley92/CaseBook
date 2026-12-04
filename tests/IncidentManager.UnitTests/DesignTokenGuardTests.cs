using System.Text.RegularExpressions;
using AwesomeAssertions;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// UX-51: one visual language. Sizes, colours and corner radii come from the design tokens in app.css's <c>:root</c>
/// (in app.css, the components' scoped *.razor.css and their style attributes)
/// (<c>--im-text-*</c>, <c>--im-*</c> colours, <c>--im-radius*</c>), not from values written into a rule or a
/// component's <c>style</c>. The 2026-10-21 audit found 31 font sizes in use and 9 label styles because screens wrote
/// their own. This is a ratchet: the counts may only go down. A new raw value fails (use a token, or add one); a screen
/// moved onto the tokens lowers its count, and the baseline here must be lowered with it, so the gain is kept.
/// </summary>
public sealed partial class DesignTokenGuardTests
{
    // The counts as of the design-system branch's start (v1.15.0). Lower them as screens move onto the tokens.
    private const int CssRawFontSizes = 9;
    private const int CssRawColours = 117;
    private const int CssRawRadii = 31;
    private const int InlineRawFontSizes = 3;
    private const int InlineRawColours = 9;

    [Fact]
    public void Stylesheet_sizes_colours_and_radii_come_from_the_tokens()
    {
        // app.css and the components' scoped stylesheets (*.razor.css).
        var css = StripComments(string.Join('\n',
            Directory.EnumerateFiles(Path.Combine(WebRoot(), "Components"), "*.razor.css", SearchOption.AllDirectories)
                .Append(Path.Combine(WebRoot(), "wwwroot", "app.css"))
                .Select(File.ReadAllText)));
        var decls = Declaration().Matches(css).Select(m => (Prop: m.Groups[1].Value, Value: m.Groups[2].Value.Trim())).ToList();

        var sizes = decls.Count(d => d.Prop == "font-size" && Digit().IsMatch(d.Value) && !d.Value.Contains("var(", StringComparison.Ordinal));
        var colours = decls.Count(d => !d.Prop.StartsWith("--", StringComparison.Ordinal) && LiteralColour().IsMatch(d.Value));
        var radii = decls.Count(d => d.Prop.Contains("radius", StringComparison.Ordinal) && !d.Prop.StartsWith("--", StringComparison.Ordinal)
                                     && !d.Value.Contains("var(", StringComparison.Ordinal) && !AllowedRadius.Contains(d.Value));

        Ratchet("raw font sizes in the stylesheets (use --im-text-*)", sizes, CssRawFontSizes);
        Ratchet("raw colours in the stylesheets (use the --im-* colour tokens)", colours, CssRawColours);
        Ratchet("raw corner radii in the stylesheets (use --im-radius*)", radii, CssRawRadii);
    }

    [Fact]
    public void Components_set_no_sizes_or_colours_inline()
    {
        int sizes = 0, colours = 0;
        foreach (var file in Directory.EnumerateFiles(Path.Combine(WebRoot(), "Components"), "*.razor", SearchOption.AllDirectories))
            foreach (Match m in StyleAttribute().Matches(File.ReadAllText(file)))
            {
                var style = m.Groups[1].Value;
                if (InlineFontSize().IsMatch(style) && !style.Contains("var(", StringComparison.Ordinal)) sizes++;
                if (LiteralColour().IsMatch(style)) colours++;
            }

        Ratchet("raw font sizes in a component's style attribute", sizes, InlineRawFontSizes);
        Ratchet("raw colours in a component's style attribute", colours, InlineRawColours);
    }

    [Fact]
    public void Case_numbers_are_not_set_in_code(/* UX-53 */)
    {
        // A case is shown title first with its number small and quiet under it (im-casenum), never in the data face: the
        // number is a long generated slug, and in <code> it led every list it was in.
        var offenders = Directory.EnumerateFiles(Path.Combine(WebRoot(), "Components"), "*.razor", SearchOption.AllDirectories)
            .SelectMany(f => CodeCaseNumber().Matches(File.ReadAllText(f)).Select(m => $"{Path.GetFileName(f)}: {m.Value}"))
            .ToList();

        offenders.Should().BeEmpty("a case number is <span class=\"im-casenum\">, not <code>");
    }

    [GeneratedRegex(@"<code[^>]*>@\(?[\w.?!]*CaseNumber")]
    private static partial Regex CodeCaseNumber();

    [Fact]
    public void Classification_severity_and_phase_are_marks_not_pills(/* UX-54 */)
    {
        // Colour is for what needs attention: a case's classification and severity are the header's marks (RungMark,
        // SeverityMark) and its phase a word. A coloured pill each made orange mean Incident, Containment and Medium at
        // once. The style guide still shows the old helpers, as reference.
        var offenders = Directory.EnumerateFiles(Path.Combine(WebRoot(), "Components"), "*.razor", SearchOption.AllDirectories)
            .Where(f => Path.GetFileName(f) != "StyleGuide.razor")
            .SelectMany(f => StatePill().Matches(File.ReadAllText(f)).Select(m => $"{Path.GetFileName(f)}: {m.Value}"))
            .ToList();

        offenders.Should().BeEmpty("classification and severity are RungMark and SeverityMark, and the phase a word");
    }

    [GeneratedRegex(@"Ui\.(ClassificationBadge|SeverityBadge|PhaseBadge)\(")]
    private static partial Regex StatePill();

    // Motion: every transition and animation takes its time and curve from the --im-dur-*, --im-move-* and --im-ease-*
    // tokens, and one prefers-reduced-motion block (the switch) turns movement off; there were 16 such blocks, each
    // covering some of the rules, and about 50 durations written into rules.

    [Fact]
    public void Transitions_and_animations_take_their_time_from_the_motion_tokens()
    {
        var offenders = StylesheetDeclarations()
            .Where(d => d.Prop is "transition" or "animation" or "transition-duration" or "animation-duration"
                        or "transition-timing-function" or "animation-timing-function")
            .Where(d => LiteralDuration().IsMatch(VarCall().Replace(d.Value, "")) || LiteralCurve().IsMatch(d.Value))
            .Select(d => $"{d.File}: {d.Prop}: {d.Value}")
            .ToList();

        offenders.Should().BeEmpty("a duration is var(--im-dur-*) or var(--im-move-*), a curve var(--im-ease-*) (app.css's Motion tokens)");
    }

    [Fact]
    public void One_switch_turns_motion_off_for_reduced_motion()
    {
        var blocks = Stylesheets()
            .SelectMany(s => ReducedMotion().Matches(s.Css).Select(m => (s.File, Body: m.Groups[1].Value)))
            .ToList();

        blocks.Should().ContainSingle("app.css's one switch answers prefers-reduced-motion for every stylesheet")
            .Which.File.Should().Be("app.css");
        var body = blocks[0].Body;
        body.Should().Contain("--im-motion: 0", "the switch stops whatever moves");
        Declaration().Matches(body).Select(m => m.Groups[1].Value).Should().OnlyContain(p => p.StartsWith("--im-", StringComparison.Ordinal),
            "the switch sets tokens, not rules, so nothing escapes it by having a rule of its own");
    }

    [Fact]
    public void Something_that_moves_stops_under_reduced_motion()
    {
        // Moving properties and the entrance and pulse animations take an --im-move-* time (a duration times the switch).
        // Colours on hover, the arrival wash (it steps instead) and the spinner (it slows) keep theirs.
        var moving = new[] { "transform", "width", "flex-basis", "opacity", "margin", "outline-color" };
        var offenders = StylesheetDeclarations()
            .Where(d => d.Prop == "transition")
            .SelectMany(d => d.Value.Split(',').Select(part => (d.File, Part: part.Trim())))
            .Where(t => moving.Any(m => t.Part.StartsWith(m, StringComparison.Ordinal)) && !t.Part.Contains("--im-move-", StringComparison.Ordinal))
            .Select(t => $"{t.File}: transition: {t.Part}")
            .Concat(StylesheetDeclarations()
                .Where(d => d.Prop == "animation")
                .SelectMany(d => d.Value.Split(',').Select(part => (d.File, Part: part.Trim())))
                .Where(t => !t.Part.Contains("--im-move-", StringComparison.Ordinal) && !StillAnimations.Any(a => t.Part.StartsWith(a, StringComparison.Ordinal)))
                .Select(t => $"{t.File}: animation: {t.Part}"))
            .ToList();

        offenders.Should().BeEmpty("it moves, so it takes var(--im-move-*), which the reduced-motion switch sets to 0");
    }

    // Animations that carry information rather than movement, so they run under reduced motion too: the arrival wash
    // (stepped), the wash on a row you were sent to, and the reconnect spinner (slower).
    private static readonly string[] StillAnimations = ["im-flash ", "im-focus-pulse ", "reconnect-spin "];

    [Fact]
    public void Layers_over_the_page_take_their_z_index_from_the_scale()
    {
        // Numbers inside one component (a sticky heading over its own rows: 1, 2, 5) stay local; a layer over the page is
        // one of the --im-z-* tokens, so two of them can't quietly collide.
        var offenders = StylesheetDeclarations()
            .Where(d => d.Prop == "z-index" && int.TryParse(d.Value.Replace("!important", "").Trim(), out var z) && z >= 10)
            .Select(d => $"{d.File}: z-index: {d.Value}")
            .ToList();

        offenders.Should().BeEmpty("a layer over the page is var(--im-z-*), app.css's stacking scale");
    }

    [Fact]
    public void Every_motion_and_stacking_token_used_is_defined()
    {
        var all = string.Join('\n', Stylesheets().Select(s => s.Css));
        var defined = TokenDefinition().Matches(all).Select(m => m.Groups[1].Value).ToHashSet(StringComparer.Ordinal);
        var used = TokenUse().Matches(all).Select(m => m.Groups[1].Value).Distinct(StringComparer.Ordinal);

        used.Where(t => !defined.Contains(t)).Should().BeEmpty("a var() naming a token that isn't defined falls back to nothing: no motion, or the wrong layer");
    }

    private static IEnumerable<(string File, string Css)> Stylesheets() =>
        Directory.EnumerateFiles(Path.Combine(WebRoot(), "Components"), "*.razor.css", SearchOption.AllDirectories)
            .Append(Path.Combine(WebRoot(), "wwwroot", "app.css"))
            .Select(f => (Path.GetFileName(f), StripComments(File.ReadAllText(f))));

    private static IEnumerable<(string File, string Prop, string Value)> StylesheetDeclarations() =>
        Stylesheets().SelectMany(s => Declaration().Matches(s.Css).Select(m => (s.File, m.Groups[1].Value, m.Groups[2].Value.Trim())));

    [GeneratedRegex(@"var\([^()]*(?:\([^()]*\))?[^()]*\)")]
    private static partial Regex VarCall();

    [GeneratedRegex(@"(?<![\w.-])\d*\.?\d+m?s\b")]
    private static partial Regex LiteralDuration();

    [GeneratedRegex(@"cubic-bezier\(|steps\(")]
    private static partial Regex LiteralCurve();

    [GeneratedRegex(@"@media\s*\(\s*prefers-reduced-motion[^{]*\{((?:[^{}]|\{[^{}]*\})*)\}")]
    private static partial Regex ReducedMotion();

    [GeneratedRegex(@"(--im-(?:dur|move|ease|z|motion|scroll)[\w-]*)\s*:")]
    private static partial Regex TokenDefinition();

    [GeneratedRegex(@"var\(\s*(--im-(?:dur|move|ease|z|motion|scroll)[\w-]*)")]
    private static partial Regex TokenUse();


    private static readonly HashSet<string> AllowedRadius = new(StringComparer.Ordinal) { "0", "50%", "999px", "inherit", "0 !important" };

    private static void Ratchet(string what, int actual, int baseline)
    {
        actual.Should().BeLessThanOrEqualTo(baseline,
            $"there are {actual} {what}, more than the {baseline} allowed: use a token (UX-51)");
        actual.Should().Be(baseline,
            $"there are now {actual} {what}, fewer than the baseline of {baseline}: lower the baseline in DesignTokenGuardTests so it stays down");
    }

    private static string StripComments(string css) => CssComment().Replace(css, "");

    private static string WebRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var web = Path.Combine(dir.FullName, "src", "IncidentManager.Web");
            if (Directory.Exists(web)) return web;
        }
        throw new DirectoryNotFoundException("src/IncidentManager.Web not found above the test output.");
    }

    [GeneratedRegex(@"/\*.*?\*/", RegexOptions.Singleline)]
    private static partial Regex CssComment();

    [GeneratedRegex(@"(?<![-\w])([a-z-]+)\s*:\s*([^;{}]+)")]
    private static partial Regex Declaration();

    [GeneratedRegex(@"\d")]
    private static partial Regex Digit();

    [GeneratedRegex(@"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(")]
    private static partial Regex LiteralColour();

    [GeneratedRegex("style=\"([^\"]*)\"")]
    private static partial Regex StyleAttribute();

    [GeneratedRegex(@"font-size\s*:\s*[^;]*\d")]
    private static partial Regex InlineFontSize();
}
