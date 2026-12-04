using IncidentManager.Application.Admin;
using IncidentManager.Application.Content;
using IncidentManager.Domain.Entities;

namespace IncidentManager.Web.Components.Pages.Workspace;

/// <summary>
/// RD-14 (RD-27: lifted out of CaseWorkspace): a close-out in progress. The workspace owns it, so the draft survives
/// looking at the rest of the case (the Close-out view is rebuilt on every visit); it belongs to one case and is
/// dropped when another case opens, when the case closes, or when the analyst discards it.
/// </summary>
public sealed class CloseOutDraft
{
    /// <summary>A draft exists (the Close-out tab stays in the bar until it's closed or discarded).</summary>
    public bool Open { get; set; }

    public string? Outcome { get; set; }
    /// <summary>What happened: the case summary, printed in the report.</summary>
    public string? Summary { get; set; }
    /// <summary>What the team concluded, and on what basis (the working assessment's closing version).</summary>
    public string? Conclusion { get; set; }
    /// <summary>HR-18: the reply pasted back from the analyst's own AI tool.</summary>
    public string? AiReply { get; set; }
    public string? Error { get; set; }
    /// <summary>FR-51: closing straight from Containment before it was marked contained says when it was (wall clock).</summary>
    public DateTime? ContainedAt { get; set; }

    public List<CaseOutcomeView> Outcomes { get; set; } = [];
    public TransitionDraft Transition { get; } = new();

    // Entity tags and evidence citations show as [[name]] in the plain boxes, and turn back into links on save. WF-102:
    // one table per box, as the brief card keeps (tags are counted per text, so a shared table re-points them).
    private readonly Dictionary<string, string> _summaryRefs = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _conclusionRefs = new(StringComparer.Ordinal);
    private Guid? _prefilledFor;

    /// <summary>The brief version the text started from (<see cref="Guid.Empty"/> for none), sent with the close so one
    /// a colleague revised meanwhile is refused rather than superseded unseen.</summary>
    public Guid BriefId { get; set; }

    /// <summary>Starts a draft at "now" (an existing one keeps its time, ticks and text).</summary>
    public void Begin(DateTime nowWall)
    {
        if (Open) return;
        Transition.Reset(nowWall);
        ContainedAt = nowWall;
        Open = true;
    }

    /// <summary>Starts the text from the current brief, once per case, so the analyst edits rather than retypes it.</summary>
    public void Prefill(Case c)
    {
        if (_prefilledFor == c.Id) return;
        var brief = c.Briefs.FirstOrDefault(b => b.IsCurrent);
        _summaryRefs.Clear();
        _conclusionRefs.Clear();
        BriefId = brief?.Id ?? Guid.Empty;
        Summary = TagText.ToEditable(brief?.Summary ?? c.Summary, _summaryRefs);
        Conclusion = TagText.ToEditable(brief?.WorkingAssessment, _conclusionRefs);
        Outcome = null;
        _prefilledFor = c.Id;
    }

    /// <summary>BUG-337: whether the draft is still the one started for this case (a switch discards and re-prefills it).</summary>
    public bool IsFor(Guid caseId) => _prefilledFor == caseId;

    /// <summary>The draft is spent (closed) or thrown away.</summary>
    public void Discard()
    {
        Open = false;
        _prefilledFor = null;
        AiReply = null;
        Error = null;
    }

    /// <summary>The summary with its [[name]] tags turned back into entity links and citations.</summary>
    public string? LinkedSummary(Case c) => Linked(c, Summary, _summaryRefs, _conclusionRefs);

    /// <summary>The conclusion with its [[name]] tags turned back into entity links and citations.</summary>
    public string? LinkedConclusion(Case c) => Linked(c, Conclusion, _conclusionRefs, _summaryRefs);

    /// <summary>BUG-450: every label the boxes resolve from their refs (either box's, as <see cref="Linked"/> does), for
    /// their data-tag-refs: text-box.js inserts a pick with one of those names as its link, not a [[tag]] these
    /// refs would point at another target.</summary>
    public string TagRefLabels => TagText.RefLabels(_summaryRefs.Keys.Concat(_conclusionRefs.Keys));

    // A box's own targets first; a tag moved in from the other box keeps that box's first target for its label.
    private static string? Linked(Case c, string? text, Dictionary<string, string> own, Dictionary<string, string> other)
    {
        var refs = new Dictionary<string, string>(own, StringComparer.Ordinal);
        foreach (var (label, targets) in other) refs.TryAdd(label, targets.Split('|')[0]);
        return TagText.FromEditable(text, refs, c.Entities.Select(e => (e.Id, e.Label, e.Value)));
    }

    /// <summary>Close is refused until the outcome, the text and the gate are in order (and, from Containment not yet
    /// marked contained, when it was).</summary>
    public bool CloseDisabledFor(Case c) => CloseDisabled || (c.LeavesContainmentUncontained(IncidentManager.Domain.Enums.CasePhase.Closed) && ContainedAt is null);

    public bool CloseDisabled =>
        (Transition.NeedsOverride && string.IsNullOrWhiteSpace(Transition.Override))
        || Transition.RationaleError(Conclusion) is not null
        || Transition.When is null
        || string.IsNullOrWhiteSpace(Outcome) || string.IsNullOrWhiteSpace(Summary) || string.IsNullOrWhiteSpace(Conclusion);
}
