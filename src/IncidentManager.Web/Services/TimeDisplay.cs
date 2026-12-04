using System.Globalization;

namespace IncidentManager.Web.Services;

/// <summary>Whether on-screen absolute timestamps render in UTC or the viewer's local time zone.</summary>
public enum TimeDisplayMode { Utc, Local }

/// <summary>
/// Circuit-scoped display preference for on-screen timestamps (U-29). This affects <em>rendering only</em>:
/// stored data stays UTC, and forensic artifacts (reports, exports, the compliance bundle, the stored
/// audit trail) always remain UTC so evidence is unambiguous. Every stamp this service produces carries an
/// explicit zone label (e.g. "UTC", "UTC-04:00"), so a value is never ambiguous whichever mode is active.
/// The mode is persisted in the browser (localStorage) and the zone is detected from the browser; both are
/// pushed in once per circuit by <c>TimeSetup</c>.
/// </summary>
public sealed class TimeDisplay
{
    private TimeZoneInfo _zone = TimeZoneInfo.Utc;

    /// <summary>Active display mode. Defaults to UTC until the circuit is configured from the browser.</summary>
    public TimeDisplayMode Mode { get; private set; } = TimeDisplayMode.Utc;

    /// <summary>
    /// U-48: render times on a 12-hour AM/PM clock instead of the default 24-hour one. Display-only, like the
    /// zone: reports, exports and the audit/integrity views keep a fixed 24-hour UTC format for examiners.
    /// </summary>
    public bool TwelveHourClock { get; private set; }

    /// <summary>True once the browser preference/zone has been read for this circuit (guards re-init on refresh).</summary>
    public bool Initialized { get; private set; }

    /// <summary>Raised when the mode or zone changes, so the layout can re-render every visible timestamp.</summary>
    public event Action? Changed;

    /// <summary>The IANA id the browser reported (e.g. "America/New_York"), or null if unknown/not yet detected.</summary>
    public string? BrowserZoneId { get; private set; }

    /// <summary>The zone timestamps are shown in: the browser zone when Mode=Local and it resolved, else UTC.</summary>
    public TimeZoneInfo Zone => Mode == TimeDisplayMode.Local ? _zone : TimeZoneInfo.Utc;

    /// <summary>Push the browser-detected zone and stored mode into this circuit.</summary>
    public void Configure(string? ianaZoneId, TimeDisplayMode mode, bool twelveHourClock = false)
    {
        var before = (Zone.Id, TwelveHourClock);
        BrowserZoneId = ianaZoneId;
        _zone = Resolve(ianaZoneId);
        Mode = mode;
        TwelveHourClock = twelveHourClock;
        Initialized = true;
        // REV-21: the layout redraws the page on Changed, which drops anything typed and builds every component again.
        // Reading the browser's preference at the start of each circuit mostly confirms the UTC default; only a display
        // that actually differs is worth that.
        if ((Zone.Id, TwelveHourClock) != before) Changed?.Invoke();
    }

    /// <summary>Flip the display mode (the zone stays whatever was last detected).</summary>
    public void SetMode(TimeDisplayMode mode)
    {
        Mode = mode;
        Initialized = true;
        Changed?.Invoke();
    }

    /// <summary>U-48: switch between the 24-hour and 12-hour clock.</summary>
    public void SetClock(bool twelveHour)
    {
        TwelveHourClock = twelveHour;
        Changed?.Invoke();
    }

    // Time-of-day patterns for the active clock. Invariant culture so AM/PM reads the same for everyone.
    private string Hm => TwelveHourClock ? "h:mm tt" : "HH:mm";
    private string Hms => TwelveHourClock ? "h:mm:ss tt" : "HH:mm:ss";
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    // UX-57: one way to write an exact date ("20 Oct 2026") and an exact time ("20 Oct 2026, 21:04"), everywhere on screen.
    // Invariant month names, so it reads the same whatever the server's culture.
    private const string DayPattern = "d MMM yyyy";

    private static TimeZoneInfo Resolve(string? id)
    {
        if (string.IsNullOrWhiteSpace(id)) return TimeZoneInfo.Utc;
        // .NET 6+ resolves IANA ids on every platform via ICU. Fall back to UTC for anything unrecognised.
        try { return TimeZoneInfo.FindSystemTimeZoneById(id!); }
        catch { return TimeZoneInfo.Utc; }
    }

    private DateTimeOffset ToZone(DateTimeOffset ts) => TimeZoneInfo.ConvertTime(ts, Zone);

    // A per-timestamp offset label (honours DST for the specific instant), e.g. "UTC", "UTC-04:00".
    private static string OffsetLabel(TimeSpan offset)
    {
        if (offset == TimeSpan.Zero) return "UTC";
        var sign = offset < TimeSpan.Zero ? "-" : "+";
        var a = offset.Duration();
        return $"UTC{sign}{a.Hours:D2}:{a.Minutes:D2}";
    }

    /// <summary>The active zone label at the current moment (e.g. "UTC", "UTC-04:00") — for column headers.</summary>
    public string Label => OffsetLabel(ToZone(DateTimeOffset.UtcNow).Offset);

    /// <summary>The active zone label in force at <paramref name="ts"/>, for a header over times from one stretch
    /// (a timeline day) that may sit on the other side of a DST change from today.</summary>
    public string LabelAt(DateTimeOffset ts) => OffsetLabel(ToZone(ts).Offset);

    /// <summary>
    /// The viewer's detected local-zone offset label at the current moment (e.g. "UTC-04:00"), independent of
    /// the active display mode — so the "Local" option in the display toggle can be labelled even while UTC is
    /// active. Falls back to "UTC" when no browser zone was detected (local would then equal UTC anyway).
    /// </summary>
    public string LocalLabel => OffsetLabel(TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, _zone).Offset);

    /// <summary>Full stamp: date, time to the second, and an explicit zone label. Replaces the old ToString("u").</summary>
    public string Long(DateTimeOffset ts)
    {
        var z = ToZone(ts);
        return $"{z.ToString(DayPattern + ", " + Hms, Inv)} {OffsetLabel(z.Offset)}";
    }

    public string Long(DateTimeOffset? ts, string dash = "—") => ts is { } t ? Long(t) : dash;

    /// <summary>Compact stamp for lists and rails: the full date, time to the minute, zone label. Same order as
    /// <see cref="Long"/> so columns of times sort and compare by eye.</summary>
    public string Short(DateTimeOffset ts)
    {
        var z = ToZone(ts);
        return $"{z.ToString(DayPattern + ", " + Hm, Inv)} {OffsetLabel(z.Offset)}";
    }

    /// <summary>UX-57: <see cref="Short"/> without the zone, for a column or section whose header names it once
    /// (<c>When (@Label)</c>).</summary>
    public string Stamp(DateTimeOffset ts) => ToZone(ts).ToString(DayPattern + ", " + Hm, Inv);

    public string Stamp(DateTimeOffset? ts, string dash = "—") => ts is { } t ? Stamp(t) : dash;

    /// <summary>UX-57: the audit and system pages' time: always UTC, 24-hour, to the second, whatever the viewer's
    /// display settings (examiners compare it with logs). Without a label: the column or line names UTC once.</summary>
    public static string Utc(DateTimeOffset ts) => ts.ToUniversalTime().ToString(DayPattern + ", HH:mm:ss", Inv);

    /// <summary>UX-57: <see cref="Utc(DateTimeOffset)"/> with its label, for a time in running text.</summary>
    public static string UtcLabelled(DateTimeOffset ts) => Utc(ts) + " UTC";

    public static string UtcLabelled(DateTimeOffset? ts, string dash = "—") => ts is { } t ? UtcLabelled(t) : dash;

    /// <summary>UX-57: a UTC calendar date (an expiry, the day a secret was set), in the one date form.</summary>
    public static string UtcDay(DateTimeOffset ts) => ts.ToUniversalTime().ToString(DayPattern, Inv);

    /// <summary>Time of day only, with a zone label (e.g. "04:57 UTC") — for the dashboard "as of" line.</summary>
    public string TimeOnly(DateTimeOffset ts)
    {
        var z = ToZone(ts);
        return $"{z.ToString(Hm, Inv)} {OffsetLabel(z.Offset)}";
    }

    /// <summary>
    /// RD-03: a short stamp that reads as speech, relative to now: within the coming or past six days the weekday
    /// and time ("Tue 15:02"); otherwise the day and month ("29 Sep"), with the year when it isn't this year
    /// ("14 Nov 2025"). No zone label: callers put the full stamp (<see cref="Short"/>) in the title.
    /// </summary>
    public string Brief(DateTimeOffset ts, DateTimeOffset nowUtc)
    {
        var z = ToZone(ts);
        var n = ToZone(nowUtc);
        var days = Math.Abs((z.Date - n.Date).TotalDays);
        if (days < 6) return z.ToString("ddd " + Hm, Inv);
        return z.Year == n.Year ? z.ToString("ddd d MMM", Inv) : z.ToString("d MMM yyyy", Inv);
    }

    /// <summary>WF-64: <see cref="Brief"/> for a due: a due picked without a time (23:59 on the organization's calendar)
    /// reads as its day there ("Fri 4 Dec"), not as a time on the next day in the viewer's zone.</summary>
    public string BriefDue(DateTimeOffset ts, DateTimeOffset nowUtc, TimeZoneInfo organization)
    {
        if (Components.Pages.Workspace.DayValues.FromUtc(ts, Zone, organization) is not (var d, null)) return Brief(ts, nowUtc);
        return d.Year == ToZone(nowUtc).Year ? d.ToString("ddd d MMM", Inv) : d.ToString(DayPattern, Inv);
    }

    /// <summary>Calendar date in the active zone (no time), for due dates and month labels.</summary>
    // BUG-530: invariant like the other helpers, so a non-Gregorian server calendar can't print a different year here.
    public string DateOnly(DateTimeOffset ts) => ToZone(ts).ToString(DayPattern, Inv);

    public string DateOnly(DateTimeOffset? ts, string dash = "—") => ts is { } t ? DateOnly(t) : dash;

    /// <summary>WF-64: a due date or target as the day it stands for: a bare date on the organization's calendar
    /// (<see cref="Components.Pages.Workspace.DayValues"/>), else its date in the active zone.</summary>
    /// <summary>WF-103: a due time as its form shows it: a bare day when it's 23:59 on the organization's calendar (picked
    /// without a time), else <see cref="Short"/>.</summary>
    public string Due(DateTimeOffset ts, TimeZoneInfo organization) =>
        Components.Pages.Workspace.DayValues.FromUtc(ts, Zone, organization) is (var d, null) ? d.ToString(DayPattern, Inv) : Short(ts);

    public string Day(DateTimeOffset? ts, TimeZoneInfo organization, string dash = "—") =>
        ts is { } t ? Components.Pages.Workspace.DayValues.DayOf(t, Zone, organization).ToString(DayPattern, Inv) : dash;
}
