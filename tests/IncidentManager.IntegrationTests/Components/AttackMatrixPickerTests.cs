using System.Net;
using AngleSharp.Dom;
using AwesomeAssertions;
using Bunit;
using IncidentManager.Application.Mitre;
using IncidentManager.Domain.Enums;
using IncidentManager.Web.Components.Shared;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;

namespace IncidentManager.IntegrationTests.Components;

/// <summary>
/// The ATT&amp;CK matrix picker's filter box: a keystroke waits out the typing pause before the matrix changes, and until
/// then the picker doesn't render at all (the box already shows what's typed), so the matrix isn't diffed per letter.
/// When it does render, the box keeps what was typed, so newer keystrokes aren't lost; a clear empties it. Also the
/// retired and custom tag strips.
/// </summary>
public sealed class AttackMatrixPickerTests : ComponentTest
{
    private IRenderedComponent<AttackMatrixPicker> RenderPicker(Dictionary<string, MitreTactic>? current = null,
        Action<IReadOnlyDictionary<string, MitreTactic>>? onApply = null) => Render<AttackMatrixPicker>(p =>
    {
        p.Add(x => x.Current, (IReadOnlyDictionary<string, MitreTactic>)(current ?? new Dictionary<string, MitreTactic>()));
        if (onApply is not null) p.Add(x => x.OnApply, onApply);
    });

    private static IElement Box(IRenderedComponent<AttackMatrixPicker> cut) => cut.Find("input[aria-label='Filter techniques']");

    // What the box holds as the server last drew it.
    private static string? Drawn(IRenderedComponent<AttackMatrixPicker> cut) => Box(cut).GetAttribute("value");

    // A keystroke, as the browser sends it: the input event with the box's text. Hands back the handler, which may still
    // be waiting out the typing pause.
    private static Task Type(IRenderedComponent<AttackMatrixPicker> cut, string text) =>
        Box(cut).InputAsync(new ChangeEventArgs { Value = text });

    private static bool Shows(IRenderedComponent<AttackMatrixPicker> cut, string text) =>
        WebUtility.HtmlDecode(cut.Markup).Contains(text, StringComparison.Ordinal);

    private static Task Click(IRenderedComponent<AttackMatrixPicker> cut, string label) =>
        cut.FindAll("button").Single(b => b.TextContent.Trim() == label).ClickAsync(new MouseEventArgs());

    [Fact]
    public async Task A_keystroke_does_not_render_the_matrix_until_typing_pauses_and_the_box_keeps_what_was_typed()
    {
        var cut = RenderPicker();
        Shows(cut, "atkm-col-hidden").Should().BeFalse("with nothing typed every tactic shows");

        // Each render as it lands, so what a keystroke drew before its pause ran out is checked whatever the timing.
        var drawn = new List<(string? Box, bool Clear, bool Filtered)>();
        cut.OnMarkupUpdated += (_, _) => drawn.Add((Drawn(cut), Shows(cut, "Clear"), Shows(cut, "atkm-filterline")));

        // The first letter brings the Clear button, so it draws at once; the matrix filters once typing pauses.
        await Type(cut, "phish");
        drawn.Should().Equal([("phish", true, false), ("phish", true, true)],
            "the keystroke draws the Clear button and keeps what's typed in the box; the pause draws the filter");
        Shows(cut, "atkm-col-hidden").Should().BeTrue();

        // A later keystroke: nothing renders while it pauses, not the box's value and not the matrix; only the filter does.
        var renders = cut.RenderCount;
        await Type(cut, "phishing");
        cut.RenderCount.Should().Be(renders + 1);

        // Two quick keystrokes: the first is superseded and draws nothing; the second filters.
        var a = Type(cut, "T1566");
        var b = Type(cut, "T1566.001");
        await Task.WhenAll(a, b);
        Shows(cut, "T1566.001").Should().BeTrue();
        Drawn(cut).Should().Be("T1566.001");

        // Clear empties the box, and a second clear after typing again does too.
        await Click(cut, "Clear");
        Drawn(cut).Should().BeEmpty();
        Shows(cut, "atkm-filterline").Should().BeFalse();
        await Type(cut, "lure");
        Drawn(cut).Should().Be("lure");
        await Click(cut, "Clear");
        Drawn(cut).Should().BeEmpty();
    }

    [Fact]
    public async Task Enter_filters_at_once_and_nothing_matching_says_so()
    {
        var cut = RenderPicker();
        var pending = Type(cut, "qqzzxv");
        await Box(cut).KeyDownAsync(new KeyboardEventArgs { Key = "Enter" });
        Shows(cut, "No techniques match 'qqzzxv'").Should().BeTrue();
        await pending; // the pause it started is superseded: still the same view
        Shows(cut, "No techniques match 'qqzzxv'").Should().BeTrue();
    }

    [Fact]
    public async Task A_retired_id_in_the_filter_says_where_it_went_and_shows_the_replacement()
    {
        var cut = RenderPicker();
        await Type(cut, "T1574.002");
        Shows(cut, "is no longer in ATT&CK v19.1: it was replaced by T1574.001 DLL.").Should().BeTrue();
        await Click(cut, "Show T1574.001");
        Drawn(cut).Should().Be("T1574.001", "the box now holds the replacement");
        Shows(cut, "is no longer in ATT&CK").Should().BeFalse();
        Shows(cut, "Showing ").Should().BeTrue();
    }

    [Fact]
    public async Task A_retired_tag_is_replaced_under_a_tactic_the_replacement_has()
    {
        IReadOnlyDictionary<string, MitreTactic>? applied = null;
        var cut = RenderPicker(new()
        {
            ["T1574.002"] = MitreTactic.Persistence, // T1574.001 isn't under Persistence: it takes its primary tactic
            ["T1999.123"] = MitreTactic.Execution,   // custom: never in ATT&CK, stays in its own strip
        }, d => applied = d);
        Shows(cut, "No longer in ATT").Should().BeTrue();
        Shows(cut, "Custom:").Should().BeTrue();

        await Click(cut, "Replace with T1574.001");
        Shows(cut, "No longer in ATT").Should().BeFalse();
        await Click(cut, "Apply");

        applied.Should().NotBeNull();
        applied!["T1574.001"].Should().Be(AttackCatalog.Find("T1574.001")!.PrimaryTactic);
        applied.Should().NotContainKey("T1574.002");
        applied["T1999.123"].Should().Be(MitreTactic.Execution);
    }

    [Fact]
    public async Task Expand_buttons_and_column_heads_say_what_they_are()
    {
        var cut = RenderPicker();
        Shows(cut, "Expand the sub-techniques of T1059").Should().BeTrue();
        Shows(cut, "TA0002: ").Should().BeTrue("a column head names its tactic id");
        await Type(cut, "powershell");
        Shows(cut, "Collapse the sub-techniques of T1059").Should().BeTrue("a sub-technique match opens its parent");
        Shows(cut, "Showing ").Should().BeTrue();
    }
}
