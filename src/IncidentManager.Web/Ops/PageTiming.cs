using System.Diagnostics;
using System.Text.RegularExpressions;
using IncidentManager.Application.Ops;
using IncidentManager.Application.Security;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

namespace IncidentManager.Web.Ops;

/// <summary>
/// CAP-45: times every request for Diagnostics' "How fast it's been" panel (<see cref="PerformanceMonitor"/>), by its route
/// template, and logs one that takes longer than <see cref="PerformanceOptions.SlowPageMs"/> (2,000 ms by default; 0 turns
/// the warning off) as a Warning under <see cref="SecurityEventIds.SlowRequest"/>. A request is named by its route
/// (<c>/cases/{Id:guid}</c>), never its path or query string, so no case number, id or search term is logged. The Blazor
/// connection (<c>/_blazor</c>) is left out: it lasts as long as the page is open; what happens on it is timed by
/// <see cref="PageTimingCircuitHandler"/>.
/// </summary>
public sealed class RequestTimingMiddleware(RequestDelegate next, PerformanceMonitor monitor, IOptionsMonitor<PerformanceOptions> options,
    ILogger<RequestTimingMiddleware> log)
{
    public async Task InvokeAsync(HttpContext context)
    {
        if (context.Request.Path.StartsWithSegments("/_blazor"))
        {
            await next(context);
            return;
        }
        var started = Stopwatch.GetTimestamp();
        try { await next(context); }
        finally
        {
            var ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            var route = RouteOf(context);
            monitor.Record(TimedKind.Request, route, ms);
            var threshold = options.CurrentValue.SlowPageMs;
            if (threshold > 0 && ms >= threshold)
            {
                var what = $"{context.Request.Method} {route}";
                monitor.Slow(TimedKind.Request, ms, what);
                log.LogWarning(new EventId(SecurityEventIds.SlowRequest, "SlowRequest"), "A request to {Route} took {Ms:N0} ms (over {Threshold:N0} ms), status {Status}.",
                    what, ms, threshold, context.Response.StatusCode);
            }
        }
    }

    /// <summary>The route template the request matched, or what it was when it matched none: a static file, or none.</summary>
    public static string RouteOf(HttpContext context) =>
        context.GetEndpoint() is RouteEndpoint { RoutePattern.RawText: { } raw }
            ? "/" + raw.TrimStart('/')
            : Path.HasExtension(context.Request.Path.Value) ? "(static file)" : "(no route)";
}

/// <summary>
/// CAP-45: times every event on an open page (a click, a keystroke the page handles, a navigation) for
/// <see cref="PerformanceMonitor"/>, by the page it's on, and logs one that takes longer than
/// <see cref="PerformanceOptions.SlowPageMs"/> as a Warning under <see cref="SecurityEventIds.SlowPageEvent"/>. The page is
/// named by its path without the query string or fragment (a search's words are in it), and every segment that isn't a
/// plain word (an id, a case number) shown as <c>{id}</c>.
/// </summary>
public sealed partial class PageTimingCircuitHandler(PerformanceMonitor monitor, NavigationManager nav, IOptionsMonitor<PerformanceOptions> options,
    ILogger<PageTimingCircuitHandler> log) : CircuitHandler
{
    // The page's name for the address it was last worked out for: it changes only on a navigation.
    private string? _uri;
    private string _page = Starting;
    private const string Starting = "(starting)";

    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(Func<CircuitInboundActivityContext, Task> next) =>
        async context =>
        {
            var started = Stopwatch.GetTimestamp();
            try { await next(context); }
            finally
            {
                var ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                var page = Page();
                monitor.Record(TimedKind.PageEvent, page, ms);
                var threshold = options.CurrentValue.SlowPageMs;
                if (threshold > 0 && ms >= threshold)
                {
                    monitor.Slow(TimedKind.PageEvent, ms, page);
                    log.LogWarning(new EventId(SecurityEventIds.SlowPageEvent, "SlowPageEvent"), "An event on {Page} took {Ms:N0} ms (over {Threshold:N0} ms).",
                        page, ms, threshold);
                }
            }
        };

    // The page's path from the app's base; before the circuit knows its address, "(starting)".
    private string Page()
    {
        try
        {
            var uri = nav.Uri;
            if (!ReferenceEquals(uri, _uri)) (_uri, _page) = (uri, PageOf(nav.ToBaseRelativePath(uri)));
            return _page;
        }
        catch (InvalidOperationException) { return Starting; }
    }

    /// <summary>A path as the panel and the log name it: no query or fragment, and a segment that isn't a plain lowercase
    /// word (a GUID, a number, a case number) as <c>{id}</c>.</summary>
    public static string PageOf(string relative)
    {
        var path = relative.Split('?', '#')[0].Trim('/');
        return "/" + string.Join('/', path.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(s => Word().IsMatch(s) ? s : "{id}"));
    }

    [GeneratedRegex("^[a-z][a-z-]*$", RegexOptions.CultureInvariant)]
    private static partial Regex Word();
}
