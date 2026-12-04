using AwesomeAssertions;
using IncidentManager.Application.Dashboards;
using IncidentManager.Application.Sla;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>CAP-43: the program report's "what moved" sentences: thresholds, neutral wording, counted units.</summary>
public sealed class ProgramHighlightsTests
{
    private static readonly ProgramPeriod Q2 = new(2026, 2);
    // Generated after Q2 ended: a whole quarter.
    private static readonly DateTimeOffset After = new(2026, 7, 15, 0, 0, 0, TimeSpan.Zero);

    private static readonly Interval None = new(null, null, 0);

    private static ProgramSnapshot Snap(int opened = 0, int closed = 0, int openAtEnd = 0, Interval? contain = null,
        Interval? resolve = null, (int Met, int Missed)? containSla = null, int breaches = 0, int actionsCompleted = 0,
        int pastTarget = 0) =>
        new(opened, closed, openAtEnd, [], [], None, contain ?? None, resolve ?? None,
            [
                new SlaAttainment(SlaClock.Containment, containSla?.Met ?? 0, containSla?.Missed ?? 0),
                new SlaAttainment(SlaClock.Resolution, 0, 0),
                new SlaAttainment(SlaClock.Detection, 0, 0),
            ],
            breaches, 0, None, 0, 0, actionsCompleted, 0, 0, pastTarget, []);

    private static ProgramReport Report(ProgramSnapshot cur, ProgramSnapshot prev, DateTimeOffset? at = null) =>
        new(Q2, cur, prev, [], false, at ?? After);

    private static Interval Median(double hours, int count = 5) => new(hours, hours, count);

    [Fact]
    public void The_example_reads_as_three_plain_sentences()
    {
        var said = ProgramHighlights.From(Report(
            Snap(opened: 19, contain: Median(4), containSla: (23, 2)),
            Snap(opened: 12, contain: Median(6), containSla: (23, 2))));

        said.Should().Equal(
            "Cases opened rose from 12 to 19.",
            "Median time to contain fell from 6 h to 4 h.",
            "SLA attainment for containment held at 92%.");
    }

    [Fact]
    public void Nothing_is_said_when_the_previous_quarter_has_no_data()
    {
        ProgramHighlights.From(Report(Snap(opened: 40, closed: 30, contain: Median(3)), Snap())).Should().BeEmpty();
        ProgramHighlights.HasData(Snap()).Should().BeFalse();
        ProgramHighlights.HasData(Snap(openAtEnd: 1)).Should().BeTrue();
    }

    [Fact]
    public void Small_moves_are_not_moves()
    {
        var said = ProgramHighlights.From(Report(
            // 1 to 2: under the minimum count. 100 to 110: under a fifth. 10 to 11: a change of one.
            Snap(opened: 2, closed: 110, openAtEnd: 11, contain: Median(10.5), containSla: (88, 12)),
            Snap(opened: 1, closed: 100, openAtEnd: 10, contain: Median(10), containSla: (90, 10))));

        said.Should().BeEmpty("2 points of SLA and half an hour of containment are under their thresholds too");
    }

    [Fact]
    public void A_time_or_a_percentage_needs_enough_cases_behind_it()
    {
        ProgramHighlights.From(Report(
            Snap(opened: 5, contain: Median(2, count: 2), containSla: (1, 1)),
            Snap(opened: 5, contain: Median(20, count: 2), containSla: (2, 0)))).Should().BeEmpty();
    }

    [Fact]
    public void At_most_four_and_the_biggest_first()
    {
        var said = ProgramHighlights.From(Report(
            Snap(opened: 30, closed: 12, openAtEnd: 20, breaches: 6, actionsCompleted: 9, contain: Median(5)),
            Snap(opened: 10, closed: 10, openAtEnd: 10, breaches: 3, actionsCompleted: 6, contain: Median(4))));

        said.Should().HaveCount(ProgramHighlights.Most);
        said[0].Should().Be("Cases opened rose from 10 to 30.");
        said.Should().NotContain(s => s.StartsWith("Cases closed", StringComparison.Ordinal), "10 to 12 is the smallest move");
    }

    [Fact]
    public void A_move_to_or_from_nothing_says_none()
    {
        ProgramHighlights.From(Report(Snap(opened: 1, breaches: 3), Snap(opened: 1, breaches: 0)))
            .Should().Equal("Cases classified as breach rose from none to 3.");
        ProgramHighlights.From(Report(Snap(opened: 1, pastTarget: 0), Snap(opened: 1, pastTarget: 4)))
            .Should().Equal("Improvement actions past target at quarter end fell from 4 to none.");
    }

    [Fact]
    public void Wording_stays_neutral()
    {
        var said = ProgramHighlights.From(Report(
            Snap(opened: 4, closed: 3, contain: Median(30), resolve: Median(200), containSla: (40, 60), pastTarget: 9),
            Snap(opened: 12, closed: 9, contain: Median(5), resolve: Median(60), containSla: (95, 5), pastTarget: 2)));

        said.Should().NotBeEmpty();
        var text = string.Join(" ", said).ToLowerInvariant();
        foreach (var word in new[] { "better", "worse", "improved", "declin", "slip", "fail", "gap", "good", "bad", "concern" })
            text.Should().NotContain(word);
        said.Should().OnlyContain(s => s.Contains(" rose from ") || s.Contains(" fell from ") || s.Contains(" held at "));
    }

    [Fact]
    public void Units_are_counted_singular_and_plural()
    {
        ProgramHighlights.Duration(0.5).Should().Be("30 min");
        ProgramHighlights.Duration(6).Should().Be("6 h");
        ProgramHighlights.Duration(23.5).Should().Be("23.5 h");
        ProgramHighlights.Duration(24).Should().Be("1 day");
        ProgramHighlights.Duration(25).Should().Be("1 day");
        ProgramHighlights.Duration(36).Should().Be("1.5 days");
        ProgramHighlights.Duration(48).Should().Be("2 days");

        ProgramHighlights.From(Report(Snap(opened: 5, resolve: Median(24 * 3)), Snap(opened: 5, resolve: Median(24 * 6))))
            .Should().Equal("Median time to resolve fell from 6 days to 3 days.");
        ProgramHighlights.From(Report(Snap(opened: 5, resolve: Median(24)), Snap(opened: 5, resolve: Median(24 * 4))))
            .Should().Equal("Median time to resolve fell from 4 days to 1 day.");
        ProgramHighlights.From(Report(Snap(opened: 5, contain: Median(36)), Snap(opened: 5, contain: Median(9))))
            .Should().Equal("Median time to contain rose from 9 h to 1.5 days.");
    }

    [Fact]
    public void A_quarter_still_under_way_has_not_fallen_in_its_counts()
    {
        var during = new DateTimeOffset(2026, 5, 15, 0, 0, 0, TimeSpan.Zero);
        var said = ProgramHighlights.From(Report(
            Snap(opened: 4, openAtEnd: 9, contain: Median(2)),
            Snap(opened: 20, openAtEnd: 3, contain: Median(6)), during));

        said.Should().Equal(
            "Cases open at quarter end rose from 3 to 9.",
            "Median time to contain fell from 6 h to 2 h.");
    }

    [Fact]
    public void The_csv_carries_the_same_sentences_as_a_comment_line()
    {
        var r = Report(Snap(opened: 19), Snap(opened: 12));
        var csv = ProgramReportService.ToCsv(r, c => c?.ToString() ?? "", s => s.ToString());
        var lines = csv.Split("\r\n");
        lines[1].Should().Be("# What moved since Q1 2026: Cases opened rose from 12 to 19.");
        lines[2].Should().StartWith("section,metric,");

        ProgramReportService.ToCsv(Report(Snap(opened: 19), Snap()), c => "", s => "")
            .Should().NotContain("What moved");
    }
}
