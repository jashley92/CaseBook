using System.Globalization;
using IncidentManager.Application.Sla;

namespace IncidentManager.Application.Dashboards;

/// <summary>
/// CAP-43: what moved this quarter. Two to four plain sentences above the program report's tables, naming the figures
/// that changed most against the previous quarter: "Cases opened rose from 12 to 19. Median time to contain fell from
/// 6 h to 4 h. SLA attainment for containment held at 92%." Worked out from the <see cref="ProgramReport"/> already built,
/// so it costs no reads, and the page, the CSV and the quarterly email say the same thing.
/// <para>
/// Neutral wording (ADR 0012): a figure rose, fell or held. Nothing says better, worse, improved or slipped; the reader
/// decides what a move means. Nothing is said when the previous quarter has no data, since there is nothing to compare.
/// </para>
/// </summary>
public static class ProgramHighlights
{
    /// <summary>The most sentences said.</summary>
    public const int Most = 4;

    /// <summary>A count must reach this in one quarter or the other to be a move: 1 to 2 means nothing.</summary>
    public const int MinCount = 3;

    /// <summary>A count must change by at least this much, and by at least <see cref="MinShare"/> of what it was.</summary>
    public const int MinCountChange = 2;

    /// <summary>The share of the previous figure a count or a time must change by to be a move.</summary>
    public const double MinShare = 0.2;

    /// <summary>A median time must change by at least this many hours, and by <see cref="MinShare"/>.</summary>
    public const double MinHoursChange = 1;

    /// <summary>A within-target percentage must change by at least this many points to be a move.</summary>
    public const int MinPointsChange = 5;

    /// <summary>A time or a percentage needs this many cases behind it in both quarters to be compared at all.</summary>
    public const int MinSample = 3;

    // A rise from nothing has no ratio; it counts as tripling, so 0 to 3 doesn't outrank 4 to 12.
    private const double RatioCap = 2;

    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    /// <summary>The sentences, biggest move first; empty when the previous quarter has no data or nothing moved.</summary>
    public static IReadOnlyList<string> From(ProgramReport report)
    {
        var (c, p) = (report.Current, report.Previous);
        if (!HasData(p)) return [];
        // A quarter still under way has counted only part of its cases: a count that is lower so far hasn't fallen.
        var partial = report.GeneratedAtUtc < report.Period.EndUtc(report.ReportingZone);

        var moves = new List<(double Score, string Sentence)>();
        void Count(string name, int cur, int prev, bool cumulative = true)
        {
            if (cur == prev || Math.Max(cur, prev) < MinCount) return;
            var change = Math.Abs(cur - prev);
            if (change < MinCountChange || change < prev * MinShare) return;
            if (partial && cumulative && cur < prev) return;
            moves.Add((Ratio(change, prev), $"{name} {Verb(cur, prev)} from {Num(prev)} to {Num(cur)}."));
        }
        void Median(string name, Interval cur, Interval prev)
        {
            if (cur.MedianHours is not { } now || prev.MedianHours is not { } before) return;
            if (cur.Count < MinSample || prev.Count < MinSample) return;
            var change = Math.Abs(now - before);
            if (change < MinHoursChange || change < before * MinShare) return;
            var (from, to) = (Duration(before), Duration(now));
            if (from == to) return;
            moves.Add((Ratio(change, before), $"Median {name} {Verb(now, before)} from {from} to {to}."));
        }
        void Percent(string name, int? cur, int? prev, int curSample, int prevSample)
        {
            if (cur is not { } now || prev is not { } before || curSample < MinSample || prevSample < MinSample) return;
            var change = Math.Abs(now - before);
            if (change < MinPointsChange) return;
            moves.Add((Ratio(change, before), $"{name} {Verb(now, before)} from {before.ToString(Inv)}% to {now.ToString(Inv)}%."));
        }

        Count("Cases opened", c.Opened, p.Opened);
        Count("Cases closed", c.Closed, p.Closed);
        Count("Cases open at quarter end", c.OpenAtEnd, p.OpenAtEnd, cumulative: false);
        Count("Cases classified as breach", c.BreachesOpened, p.BreachesOpened);
        Count("Cases reported to regulators", c.ReportedToRegulators, p.ReportedToRegulators);
        Median("time to detect", c.TimeToDetect, p.TimeToDetect);
        Median("time to contain", c.TimeToContain, p.TimeToContain);
        Median("time to resolve", c.TimeToResolve, p.TimeToResolve);
        Median("time from detection to regulatory report", c.DetectToReport, p.DetectToReport);
        foreach (var s in c.Sla)
        {
            if (p.Sla.FirstOrDefault(x => x.Clock == s.Clock) is not { } ps) continue;
            Percent("SLA attainment for " + ClockNoun(s.Clock), s.Percent, ps.Percent, s.Met + s.Missed, ps.Met + ps.Missed);
        }
        Percent("Notices made inside their window", c.NoticesPercent, p.NoticesPercent,
            c.NoticesMet + c.NoticesMissed, p.NoticesMet + p.NoticesMissed);
        Count("Improvement actions completed", c.ActionsCompleted, p.ActionsCompleted);
        Count("Improvement actions open at quarter end", c.ActionsOpenAtEnd, p.ActionsOpenAtEnd, cumulative: false);
        Count("Improvement actions past target at quarter end", c.ActionsPastTargetAtEnd, p.ActionsPastTargetAtEnd, cumulative: false);

        // Stable: ties keep the order above, which is the report's own.
        var said = moves.Select((m, i) => (m, i)).OrderByDescending(x => x.m.Score).ThenBy(x => x.i)
            .Take(Most).Select(x => x.m.Sentence).ToList();

        // Room left, and containment within target didn't move: that it held is worth saying too.
        if (said.Count is > 0 and < Most
            && c.Sla.FirstOrDefault(x => x.Clock == SlaClock.Containment) is { Percent: { } now } curSla
            && p.Sla.FirstOrDefault(x => x.Clock == SlaClock.Containment) is { Percent: { } before } prevSla
            && now == before && curSla.Met + curSla.Missed >= MinSample && prevSla.Met + prevSla.Missed >= MinSample)
            said.Add($"SLA attainment for containment held at {now.ToString(Inv)}%.");
        return said;
    }

    /// <summary>Whether a quarter recorded anything at all: a case, a milestone, a review or an action.</summary>
    public static bool HasData(ProgramSnapshot s) =>
        s.Opened + s.Closed + s.OpenAtEnd + s.BreachesOpened + s.ReportedToRegulators + s.ReviewsRecorded
            + s.ActionsOpened + s.ActionsCompleted + s.ActionsNotPursued + s.ActionsOpenAtEnd > 0
        || s.TimeToDetect.Count + s.TimeToContain.Count + s.TimeToResolve.Count + s.DetectToReport.Count > 0
        || s.Sla.Any(x => x.Met + x.Missed > 0);

    /// <summary>
    /// A median time as people say it: minutes under an hour, hours under a day, days after that, with the
    /// unit counted ("1 day", "2.5 days").
    /// </summary>
    public static string Duration(double hours)
    {
        if (hours < 1)
        {
            var min = (int)Math.Round(hours * 60);
            return min < 1 ? "under a minute" : $"{min.ToString(Inv)} min";
        }
        if (Math.Round(hours, 1, MidpointRounding.AwayFromZero) < 24) return $"{Math.Round(hours, 1, MidpointRounding.AwayFromZero).ToString("0.#", Inv)} h";
        var days = Math.Round(hours / 24, 1, MidpointRounding.AwayFromZero);
        var shown = days.ToString("0.#", Inv);
        return $"{shown} {(shown == "1" ? "day" : "days")}";
    }

    private static string ClockNoun(SlaClock clock) => clock switch
    {
        SlaClock.Containment => "containment",
        SlaClock.Resolution => "resolution",
        SlaClock.Detection => "detection",
        _ => clock.ToString().ToLowerInvariant(),
    };

    private static string Verb(double cur, double prev) => cur > prev ? "rose" : "fell";

    private static string Num(int n) => n == 0 ? "none" : n.ToString(Inv);

    private static double Ratio(double change, double before) => before <= 0 ? RatioCap : Math.Min(RatioCap, change / before);
}
