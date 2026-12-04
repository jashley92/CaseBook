namespace IncidentManager.Web.Components.Shared;

/// <summary>
/// One step of a page's guide: the control it rings (<see cref="Target"/>, a CSS selector: <c>#id</c>, <c>.class</c> or
/// <c>[attribute="value"]</c>) and one short sentence about it. <see cref="Source"/> is the component file that draws the
/// control when it isn't the page's own (relative to Components/), so the guide test can find it in the markup.
/// </summary>
public sealed record GuideStep(string Target, string Text, string? Source = null);

/// <summary>
/// CAP-44: a page's "Show me around" guide. <see cref="Page"/> is the page's markup file (relative to Components/);
/// <see cref="Title"/> heads every step's card.
/// </summary>
public sealed record PageGuide(string Key, string Title, string Page, IReadOnlyList<GuideStep> Steps);

/// <summary>
/// CAP-44: the guides, as data. Three to six steps each, for someone who opens CaseBook only during an incident (an IC,
/// a Legal or Privacy reviewer) and needs to know where things are. A step whose control isn't on the page when the guide
/// starts (a menu the person can't use, a section with nothing in it) is left out. <c>PageGuideMarkupTests</c> checks
/// every target is in its page's markup, so a renamed control fails the build instead of leaving a step behind.
/// </summary>
public static class PageGuides
{
    private const string Header = "Pages/Workspace/CaseHeader.razor";
    private const string ViewBar = "Pages/Workspace/CaseViewBar.razor";

    public static readonly IReadOnlyList<PageGuide> All =
    [
        new("desk", "Your Desk", "Pages/DeskPage.razor",
        [
            new(".im-desk-since", "What has changed on your cases since you last looked at them, and who changed it."),
            new(".desk-needs", "Needs you: what is waiting on you now, the most consequential first. Each row's button takes you to it."),
            new(".desk-cases", "Your cases: the open cases you own or are assigned to. Preview one here, or open it."),
            new(".desk-next", "Your next: your open tasks across your cases. You can add one of your own here."),
            new(".im-desk-side", "The clocks running on your cases, quieter changes, and the cases you have pinned."),
        ]),
        new("case-list", "Cases", "Pages/Cases.razor",
        [
            new(".im-seg", "Mine lists the cases you own or are assigned to. All lists every case you can see."),
            new(".im-counts", "Quick filters: open cases, breaches, response times over or near their target, and overdue tasks."),
            new("#cases-search", "Filter the list by case number, title, an indicator, or words in the timeline, notes and tasks."),
            new("[data-guide=\"cases-views\"]", "Views keep a set of filters under a name. Open one, or one a colleague shared."),
            new(".im-case-list", "The list. Open a case from its row, or use j and k to move, p to preview and Enter to open."),
        ]),
        new("case", "This case", "Pages/CaseWorkspace.razor",
        [
            new(".im-casehead-main", "The case number and title. Cases, before the number, takes you back to the list as you left it.", Header),
            new(".im-casehead-state", "Where the case stands: rung, severity, phase, outcome, the commander and the most urgent clock.", Header),
            new("#case-actions-btn", "Actions: reclassify, add someone to the team, change severity or phase, refer to Legal / Privacy.", Header),
            new(".im-workspace-tabs", "The case's views: the record, the work, the briefing and the paper. Number keys switch between them.", ViewBar),
            new(".im-rail-toggle", "Show or hide Now and Next: what is running and what is due on this case.", ViewBar),
        ]),
        new("find", "Find", "Pages/FindPage.razor",
        [
            new(".im-find-bar", "Type an indicator, a case number, a person or words from the record, then press Enter."),
            new(".im-find-read", "How Find read what you typed, and how many of each kind it found."),
            new(".im-find-main", "Results by kind: entities, cases, record entries, tasks and evidence, from cases you can see."),
            new(".im-find-side", "Narrow the results by kind, open or closed, rung and team."),
            new("#find-grammar", "Examples of what Find understands. Select one to try it."),
        ]),
        new("program-report", "Program report", "Pages/ProgramReportPage.razor",
        [
            new("#pr-quarter", "Choose the quarter. Each figure is shown beside the quarter before it."),
            new("[data-guide=\"pr-exercises\"]", "Exercise cases are left out unless you include them here."),
            new("[data-guide=\"pr-export\"]", "Export the quarter as CSV, or print it or save it as a PDF."),
            new("[data-guide=\"pr-report\"]", "The report: case volumes, response times, SLA attainment, regulatory reporting and follow-through."),
        ]),
    ];

    /// <summary>The guide with this key, or null.</summary>
    public static PageGuide? For(string? key) => All.FirstOrDefault(g => g.Key == key);
}
