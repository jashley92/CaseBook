using System.Text.RegularExpressions;
using AwesomeAssertions;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// UX-57: one way to write a date on screen. Times go through TimeDisplay: Short or Long ("20 Oct 2026, 21:04 UTC"),
/// Stamp under a header that names the zone, Brief where recency matters, and TimeDisplay.Utc on the audit and system
/// pages. The 2026-10-21 audit found four formats (2026-10-20, Tue 9:04 PM, 2026-10-20 9:04 PM UTC-04:00, …Z) because
/// screens formatted their own. A component that writes ToString("u") or a "yyyy-MM-dd HH:mm" pattern fails here.
/// Machine values (query strings, a date input's min and max) keep yyyy-MM-dd and aren't matched; the report preview
/// mirrors the Word report (ADR-0013), which keeps its own fixed format.
/// </summary>
public sealed partial class DateFormatGuardTests
{
    private static readonly string[] Exempt = ["ReportPreview.razor"];

    [Fact]
    public void Components_format_times_through_TimeDisplay()
    {
        var offenders = Directory.EnumerateFiles(Path.Combine(WebRoot(), "Components"), "*.razor", SearchOption.AllDirectories)
            .Where(f => !Exempt.Contains(Path.GetFileName(f)))
            .SelectMany(f => File.ReadAllLines(f).Select((line, i) => (File: Path.GetFileName(f), Line: i + 1, Text: line)))
            .Where(l => RawStamp().IsMatch(l.Text))
            .Select(l => $"{l.File}:{l.Line}: {l.Text.Trim()}")
            .ToList();

        offenders.Should().BeEmpty("times on screen go through TimeDisplay (UX-57), not a format written in the component");
    }

    // A task due picked as a bare date is 23:59 on the organization's calendar (WF-64). The Brief card printed it with
    // DateOnly, its date in the viewer's zone, so a New York organization's "due 4 Dec" read "due 5 Dec" east of New York
    // while the Tasks tab said 4 Dec. It prints the day the due stands for, as the Tasks tab does.
    [Fact]
    public void Brief_card_prints_a_task_due_on_the_organizations_calendar()
    {
        var card = File.ReadAllText(Path.Combine(WebRoot(), "Components", "Pages", "CaseTabs", "CaseBriefCard.razor"));
        card.Should().NotContain("TimeDisp.DateOnly(due)");
        card.Should().Contain("TimeDisp.Day(due, OrgZone.Current)");
    }

    // WF-64: the Desk and the Agenda grouped and printed a bare-date due in the viewer's zone, so a New York organization's
    // "due 4 Dec" sat under Tomorrow (Desk) or This week (Agenda) at "5 Dec 04:59" for a viewer on UTC. Both read the
    // organization's calendar, as the Tasks tab does.
    [Fact]
    public void Desk_and_Agenda_group_and_print_a_task_due_on_the_organizations_calendar()
    {
        var pages = Path.Combine(WebRoot(), "Components", "Pages");
        var desk = File.ReadAllText(Path.Combine(pages, "DeskPage.razor"));
        desk.Should().Contain("DayValues.DayOf(d, TimeDisp.Zone, OrgZone.Current)");
        desk.Should().Contain("TimeDisp.BriefDue(due, now, OrgZone.Current)");
        var agenda = File.ReadAllText(Path.Combine(pages, "AgendaPage.razor"));
        agenda.Should().Contain("TimeDisp.Zone, OrgZone.Current)");
        agenda.Should().NotContain("TimeDisp.Short(d)");
    }

    // WF-64: the Now/Next panel, the Briefing and Find printed a task due through Brief, in the viewer's zone, so a New
    // York organization's bare-date "due Sat 5 Dec" read "Sun 04:59" for a viewer on UTC while the Tasks tab said 5 Dec.
    [Fact]
    public void Now_next_Briefing_and_Find_print_a_task_due_on_the_organizations_calendar()
    {
        var pages = Path.Combine(WebRoot(), "Components", "Pages");
        foreach (var page in new[] { Path.Combine("CaseTabs", "CaseNowNext.razor"), Path.Combine("CaseTabs", "CaseBriefing.razor"), "FindPage.razor" })
        {
            var text = File.ReadAllText(Path.Combine(pages, page));
            text.Should().Contain("TimeDisp.BriefDue(due, now, OrgZone.Current)", page);
            text.Should().NotContain("\"overdue · \" : \"\")@TimeDisp.Brief(due, now)", page);
            text.Should().NotContain("\"overdue, was due \" : \"\")@TimeDisp.Brief(due, now)", page);
            text.Should().NotContain("· due @TimeDisp.Brief(due, now)</span> }", page);
        }
    }

    // The access log labelled its First/Last seen columns with today's offset (TimeDisp.Label) but printed each row at
    // that row's own offset (TimeDisp.Stamp), so in Local mode a row from the other side of a DST change read an hour
    // off. It is an audit page, filtered by UTC days: it shows UTC, like the case audit tab.
    [Fact]
    public void Access_log_shows_its_times_in_UTC()
    {
        var page = File.ReadAllText(Path.Combine(WebRoot(), "Components", "Pages", "AccessLogPage.razor"));
        page.Should().NotContain("TimeDisp.Label").And.NotContain("TimeDisp.Stamp");
        page.Should().Contain("First seen (UTC)").And.Contain("TimeDisplay.Utc(r.FirstSeenUtc)").And.Contain("TimeDisplay.Utc(r.LastSeenUtc)");
    }

    // The case timeline's day headers named today's offset (TimeDisp.Label) over entries printed at their own offset
    // (TimeDisp.Stamp), so in Local mode a day from the other side of a DST change read an hour off. Each header now
    // names the offset of the entries under it, and a DST change within a day starts a second header.
    [Fact]
    public void Case_timeline_day_headers_name_their_own_entries_offset()
    {
        var tab = File.ReadAllText(Path.Combine(WebRoot(), "Components", "Pages", "CaseTabs", "CaseTimelineTab.razor"));
        var header = tab.Split('\n').Single(l => l.Contains("class=\"tl-day\""));
        tab.Should().Contain("var dayZone = TimeDisp.LabelAt(row.At);");
        header.Should().Contain("@dayZone");
        header.Should().NotContain("TimeDisp.Label");
    }

    // ToString("u"), and a date written with a time ("yyyy-MM-dd HH:mm", "yyyy-MM-dd h:mm tt").
    [GeneratedRegex("""ToString\("u"\)|yyyy-MM-dd[ ,]+h""", RegexOptions.IgnoreCase)]
    private static partial Regex RawStamp();

    private static string WebRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var web = Path.Combine(dir.FullName, "src", "IncidentManager.Web");
            if (Directory.Exists(web)) return web;
        }
        throw new DirectoryNotFoundException("src/IncidentManager.Web not found above the test output.");
    }
}
