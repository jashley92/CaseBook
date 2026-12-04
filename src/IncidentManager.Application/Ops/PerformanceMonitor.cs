using IncidentManager.Application.Abstractions;

namespace IncidentManager.Application.Ops;

/// <summary>What a timing is of (CAP-45): a request the browser made, an event on an open page (a click, typing the page
/// handles), or a database command.</summary>
public enum TimedKind { Request, PageEvent, DbCommand }

/// <summary>One kind's or one name's timings since start-up: how many, the median, the 95th percentile and the slowest.</summary>
public sealed record TimingSummary(string Name, long Count, double P50Ms, double P95Ms, double MaxMs);

/// <summary>Something that took longer than its threshold: when, how long, what it was (a route, a page or a command's
/// text, never a value), and its kind.</summary>
public sealed record SlowTiming(DateTimeOffset AtUtc, TimedKind Kind, double Ms, string What);

/// <summary>
/// CAP-45: the thresholds past which a database command (<c>Diagnostics:SlowSqlMs</c>) or a page (<c>Diagnostics:SlowPageMs</c>:
/// a request, or an event on an open page) is logged as a Warning and listed on Diagnostics. 0 turns that warning off;
/// everything is still timed. Admin-editable (SettingsCatalog, group "Performance"); read per timing, so a save applies at once.
/// </summary>
public sealed class PerformanceOptions
{
    public const int DefaultSlowSqlMs = 1000;
    public const int DefaultSlowPageMs = 2000;

    public int SlowSqlMs { get; set; } = DefaultSlowSqlMs;
    public int SlowPageMs { get; set; } = DefaultSlowPageMs;
}

/// <summary>
/// CAP-45: how fast this process has been since it started, for Diagnostics' "How fast it's been" panel. Durations of
/// requests (by route), page events (by page) and database commands go into a log-scaled histogram per name, so a
/// percentile is read without keeping every timing; the last few slow ones are kept, newest first. Fed by
/// <c>RequestTimingMiddleware</c>, <c>PageTimingCircuitHandler</c> and <c>SlowCommandInterceptor</c>. Kept in memory only:
/// a restart clears it, nothing leaves the server, and no query string, search term or parameter value is kept.
/// </summary>
public sealed class PerformanceMonitor
{
    /// <summary>The most names (routes, pages) kept apart per kind; past it, timings go under <see cref="Other"/>.</summary>
    public const int MaxNames = 100;

    /// <summary>The slow timings kept per kind, newest first.</summary>
    public const int MaxSlow = 20;

    public const string Other = "(other)";

    /// <summary>The name a kind's timings are kept under all together.</summary>
    public const string All = "*";

    // Bin i holds durations up to Edges[i] ms: 0.25 ms doubling by √2, to about 4 minutes; anything longer is in the last.
    private const int Bins = 42;
    private static readonly double[] Edges = Enumerable.Range(0, Bins).Select(i => 0.25 * Math.Pow(Math.Sqrt(2), i)).ToArray();

    private readonly IClock _clock;
    private readonly Lock _gate = new();
    private readonly Dictionary<(TimedKind, string), Histogram> _series = [];
    private readonly int[] _names = new int[Enum.GetValues<TimedKind>().Length];
    private readonly Dictionary<TimedKind, LinkedList<SlowTiming>> _slow = Enum.GetValues<TimedKind>().ToDictionary(k => k, _ => new LinkedList<SlowTiming>());

    public PerformanceMonitor(IClock clock)
    {
        _clock = clock;
        SinceUtc = clock.UtcNow;
    }

    /// <summary>When counting began: this process's start, near enough.</summary>
    public DateTimeOffset SinceUtc { get; }

    /// <summary>Records one timing, under its kind and, when given, its name.</summary>
    public void Record(TimedKind kind, string? name, double ms)
    {
        if (double.IsNaN(ms) || ms < 0) ms = 0;
        var bin = Array.BinarySearch(Edges, ms);
        bin = bin >= 0 ? bin : Math.Min(~bin, Bins - 1);
        lock (_gate)
        {
            Get(kind, All).Add(bin, ms);
            if (name is not null) Get(kind, name).Add(bin, ms);
        }
    }

    /// <summary>Keeps a slow timing for the panel (the log has its own line).</summary>
    public void Slow(TimedKind kind, double ms, string what)
    {
        lock (_gate)
        {
            var list = _slow[kind];
            list.AddFirst(new SlowTiming(_clock.UtcNow, kind, ms, what));
            while (list.Count > MaxSlow) list.RemoveLast();
        }
    }

    /// <summary>A kind's slow timings, newest first.</summary>
    public IReadOnlyList<SlowTiming> SlowOnes(TimedKind kind) { lock (_gate) return [.. _slow[kind]]; }

    /// <summary>A kind's timings since start-up: all of them first (named <see cref="All"/>), then the
    /// <paramref name="take"/> names timed most often. Empty when nothing of the kind was timed.</summary>
    public IReadOnlyList<TimingSummary> Summary(TimedKind kind, int take = 8)
    {
        lock (_gate)
        {
            var rows = _series.Where(s => s.Key.Item1 == kind).Select(s => s.Value.Summarize(s.Key.Item2)).Where(r => r.Count > 0).ToList();
            return [.. rows.Where(r => r.Name == All),
                .. rows.Where(r => r.Name != All).OrderByDescending(r => r.Count).ThenBy(r => r.Name, StringComparer.Ordinal).Take(take)];
        }
    }

    private Histogram Get(TimedKind kind, string name)
    {
        if (_series.TryGetValue((kind, name), out var h)) return h;
        if (name is not (All or Other))
        {
            if (_names[(int)kind] >= MaxNames) return Get(kind, Other);
            _names[(int)kind]++;
        }
        return _series[(kind, name)] = new Histogram();
    }

    private sealed class Histogram
    {
        private readonly long[] _counts = new long[Bins];
        private long _count;
        private double _max;

        public void Add(int bin, double ms)
        {
            _counts[bin]++;
            _count++;
            _max = Math.Max(_max, ms);
        }

        public TimingSummary Summarize(string name) =>
            new(name, _count, Percentile(0.5), Percentile(0.95), _max);

        // The upper edge of the bin the percentile falls in, never past the slowest seen: an estimate within a factor of √2.
        private double Percentile(double p)
        {
            if (_count == 0) return 0;
            // The first bin whose running total reaches the rank; the rank is at most the count, so one does.
            var rank = (long)Math.Ceiling(p * _count);
            var b = 0;
            for (var seen = _counts[0]; seen < rank; seen += _counts[++b]) { }
            return Math.Min(Edges[b], _max);
        }
    }
}
