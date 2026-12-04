using AwesomeAssertions;
using IncidentManager.Web.Services;

namespace IncidentManager.IntegrationTests;

/// <summary>
/// U-29: the on-screen time-zone display service. Pure formatting logic (no I/O) — lives here because
/// the type is in the Web project, which only this test project references. DST-free <c>Etc/GMT±N</c>
/// zones are used so the expected offsets are deterministic across platforms/ICU data.
/// </summary>
public class TimeDisplayTests
{
    // POSIX sign is inverted: Etc/GMT+5 is five hours *behind* UTC (UTC-05:00).
    private static readonly DateTimeOffset Instant = new(2026, 8, 17, 0, 33, 0, TimeSpan.Zero);

    [Fact]
    public void Default_is_utc_and_leaves_the_instant_unconverted()
    {
        var t = new TimeDisplay();

        t.Mode.Should().Be(TimeDisplayMode.Utc);
        t.Label.Should().Be("UTC");
        t.Long(Instant).Should().Be("17 Aug 2026, 00:33:00 UTC");
    }

    [Fact]
    public void Local_mode_converts_and_labels_with_the_offset()
    {
        var t = new TimeDisplay();
        t.Configure("Etc/GMT+5", TimeDisplayMode.Local); // UTC-05:00

        t.Long(Instant).Should().Be("16 Aug 2026, 19:33:00 UTC-05:00");
        t.Short(Instant).Should().Be("16 Aug 2026, 19:33 UTC-05:00");
        t.TimeOnly(Instant).Should().Be("19:33 UTC-05:00");
        t.DateOnly(Instant).Should().Be("16 Aug 2026");
    }

    [Fact]
    public void Twelve_hour_clock_reformats_times_but_not_dates(/* U-48 */)
    {
        var t = new TimeDisplay();
        t.Configure("Etc/GMT+5", TimeDisplayMode.Local, twelveHourClock: true);

        t.Long(Instant).Should().Be("16 Aug 2026, 7:33:00 PM UTC-05:00");
        t.Short(Instant).Should().Be("16 Aug 2026, 7:33 PM UTC-05:00");
        t.TimeOnly(Instant).Should().Be("7:33 PM UTC-05:00");
        t.DateOnly(Instant).Should().Be("16 Aug 2026");

        var changed = 0;
        t.Changed += () => changed++;
        t.SetClock(false);
        changed.Should().Be(1);
        t.TimeOnly(Instant).Should().Be("19:33 UTC-05:00");
        new TimeDisplay().TwelveHourClock.Should().BeFalse("24-hour is the default");
    }

    [Fact]
    public void Configuring_the_display_it_already_shows_raises_no_change(/* REV-21 */)
    {
        var t = new TimeDisplay();
        var changed = 0;
        t.Changed += () => changed++;

        t.Configure("America/New_York", TimeDisplayMode.Utc);   // a browser on UTC mode: the default, nothing to redraw
        changed.Should().Be(0);
        t.Configure("America/New_York", TimeDisplayMode.Local);
        changed.Should().Be(1);
        t.Configure("America/New_York", TimeDisplayMode.Local, twelveHourClock: true);
        changed.Should().Be(2);
    }

    [Fact]
    public void Positive_offset_zone_labels_with_a_plus_sign()
    {
        var t = new TimeDisplay();
        t.Configure("Etc/GMT-5", TimeDisplayMode.Local); // UTC+05:00

        t.Long(Instant).Should().Be("17 Aug 2026, 05:33:00 UTC+05:00");
    }

    [Fact]
    public void Configured_local_but_still_utc_zone_labels_as_utc()
    {
        var t = new TimeDisplay();
        t.Configure("Etc/UTC", TimeDisplayMode.Local);

        t.Label.Should().Be("UTC");
        t.Long(Instant).Should().Be("17 Aug 2026, 00:33:00 UTC");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Not/AZone")]
    public void Unknown_or_missing_zone_falls_back_to_utc(string? zoneId)
    {
        var t = new TimeDisplay();
        t.Configure(zoneId, TimeDisplayMode.Local);

        t.Long(Instant).Should().Be("17 Aug 2026, 00:33:00 UTC");
    }

    [Fact]
    public void SetMode_flips_between_utc_and_the_detected_zone()
    {
        var t = new TimeDisplay();
        t.Configure("Etc/GMT+5", TimeDisplayMode.Utc);

        t.Long(Instant).Should().EndWith("UTC"); // still UTC while mode is Utc

        t.SetMode(TimeDisplayMode.Local);
        t.Long(Instant).Should().Be("16 Aug 2026, 19:33:00 UTC-05:00");

        t.SetMode(TimeDisplayMode.Utc);
        t.Long(Instant).Should().Be("17 Aug 2026, 00:33:00 UTC");
    }

    [Fact]
    public void Nullable_overloads_render_a_dash_when_absent()
    {
        var t = new TimeDisplay();

        t.Long((DateTimeOffset?)null).Should().Be("—");
        t.DateOnly((DateTimeOffset?)null).Should().Be("—");
        t.Long((DateTimeOffset?)Instant).Should().Be("17 Aug 2026, 00:33:00 UTC");
    }

    [Fact]
    public void Configure_marks_the_circuit_initialized_and_records_the_browser_zone()
    {
        var t = new TimeDisplay();
        t.Initialized.Should().BeFalse();

        t.Configure("Etc/GMT+5", TimeDisplayMode.Local);

        t.Initialized.Should().BeTrue();
        t.BrowserZoneId.Should().Be("Etc/GMT+5");
    }

    [Fact]
    public void Dates_use_the_gregorian_calendar_on_any_server_culture(/* BUG-530 */)
    {
        var was = System.Globalization.CultureInfo.CurrentCulture;
        try
        {
            // th-TH counts years in the Buddhist era (2026 is 2569); the stamps must not.
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("th-TH");
            var t = new TimeDisplay();
            var endOfDay = new DateTimeOffset(2026, 8, 16, 23, 59, 0, TimeSpan.Zero);   // a bare day on a UTC calendar

            t.DateOnly(Instant).Should().Be("17 Aug 2026");
            t.Due(endOfDay, TimeZoneInfo.Utc).Should().Be("16 Aug 2026");
            t.Day(endOfDay, TimeZoneInfo.Utc).Should().Be("16 Aug 2026");
            t.Short(Instant).Should().Be("17 Aug 2026, 00:33 UTC", "the helpers agree on one screen");
        }
        finally { System.Globalization.CultureInfo.CurrentCulture = was; }
    }

    // WF-64: the Desk printed a New York organization's "due 16 Aug" (23:59 EDT, 03:59 UTC on the 17th) as "Mon 03:59" to
    // a viewer on UTC, the next day. A bare-date due reads as its day; a due with a time stays a Brief time.
    [Fact]
    public void BriefDue_prints_a_bare_date_due_as_the_organizations_day()
    {
        var t = new TimeDisplay();
        var newYork = TimeZoneInfo.FindSystemTimeZoneById("America/New_York");
        var due = new DateTimeOffset(2026, 8, 17, 3, 59, 0, TimeSpan.Zero);
        t.BriefDue(due, Instant, newYork).Should().Be("Sun 16 Aug");
        t.BriefDue(due.AddYears(1), Instant, newYork).Should().Be("16 Aug 2027");
        t.BriefDue(Instant, Instant, newYork).Should().Be(t.Brief(Instant, Instant));
    }

    [Fact]
    public void Audit_times_are_utc_whatever_the_display(/* UX-57 */)
    {
        var t = new TimeDisplay();
        t.Configure("Etc/GMT+5", TimeDisplayMode.Local, twelveHourClock: true);

        TimeDisplay.Utc(Instant).Should().Be("17 Aug 2026, 00:33:00");
        TimeDisplay.UtcLabelled(Instant).Should().Be("17 Aug 2026, 00:33:00 UTC");
        TimeDisplay.UtcDay(Instant).Should().Be("17 Aug 2026");
        t.Stamp(Instant).Should().Be("16 Aug 2026, 7:33 PM", "a column header names the zone once");
    }

    // The case timeline's day headers: the offset in force at the instant, not today's.
    [Fact]
    public void LabelAt_names_the_offset_in_force_at_the_instant()
    {
        var t = new TimeDisplay();
        t.LabelAt(Instant).Should().Be("UTC");
        t.Configure("America/New_York", TimeDisplayMode.Local);
        t.LabelAt(new DateTimeOffset(2026, 7, 1, 14, 0, 0, TimeSpan.Zero)).Should().Be("UTC-04:00");
        t.LabelAt(new DateTimeOffset(2026, 1, 15, 14, 0, 0, TimeSpan.Zero)).Should().Be("UTC-05:00");
    }
}
