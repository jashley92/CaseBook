using System.Collections.Concurrent;
using IncidentManager.Application.Abstractions;
using Microsoft.AspNetCore.SignalR;

namespace IncidentManager.Web.Security;

/// <summary>
/// S-25 (ADR 0020): a hub filter on Blazor's hub that knows whose each open connection is, and drops a person's when
/// they're blocked; <see cref="BlockedAccessMiddleware"/> then refuses the reconnect. Blazor offers no way to end a
/// circuit from outside, so the circuit itself lingers without a connection until its retention ends, holding no
/// permission.
/// </summary>
public sealed class OpenConnections : IHubFilter, IDisposable
{
    /// <summary>How long a blocked person's connection is left up: long enough for the page to be sent to the no-access
    /// page, which otherwise shows a connection lost. Their permissions are gone meanwhile.</summary>
    public static readonly TimeSpan Grace = TimeSpan.FromSeconds(2);

    // Who, read as it connects: a Windows sign-in's claims can't be read once its connection has gone.
    private sealed record Connection(Person Who, HubCallerContext Context);

    private readonly ConcurrentDictionary<string, Connection> _open = new(StringComparer.Ordinal);
    private readonly IAccessBlocks _blocks;
    private readonly TimeProvider _time;
    private readonly ILogger<OpenConnections> _log;

    public OpenConnections(IAccessBlocks blocks, ILogger<OpenConnections> log, TimeProvider? time = null)
    {
        (_blocks, _time, _log) = (blocks, time ?? TimeProvider.System, log);
        _blocks.Changed += CutBlocked;
    }

    public void Dispose() => _blocks.Changed -= CutBlocked;

    /// <summary>The people with a page open now.</summary>
    public IEnumerable<Person> People => _open.Values.Select(c => c.Who).Distinct();

    /// <summary>Whether this person still has a connection open.</summary>
    public bool Has(Person? who) => who is not null && _open.Values.Any(c => c.Who == who);

    public async Task OnConnectedAsync(HubLifetimeContext context, Func<HubLifetimeContext, Task> next)
    {
        if (Person.Of(context.Context.User) is not { } who)
        {
            await next(context);
            return;
        }
        var id = context.Context.ConnectionId;
        // Listed before it's checked: a block made in between finds it here or is found below.
        _open[id] = new Connection(who, context.Context);
        if (IsBlocked(who))
        {
            context.Context.Abort();
            return;
        }
        try { await next(context); }
        catch
        {
            _open.TryRemove(id, out _);   // SignalR doesn't report the end of a connection that failed to start
            throw;
        }
    }

    public Task OnDisconnectedAsync(HubLifetimeContext context, Exception? exception, Func<HubLifetimeContext, Exception?, Task> next)
    {
        _open.TryRemove(context.Context.ConnectionId, out _);
        return next(context, exception);
    }

    private bool IsBlocked(Person who) => _blocks.Find(who.UserId, who.WindowsSid) is not null;

    private void CutBlocked()
    {
        foreach (var connection in _open.Values.Where(c => IsBlocked(c.Who))) _ = CutAsync(connection);
    }

    private async Task CutAsync(Connection connection)
    {
        try
        {
            await Task.Delay(Grace, _time);
            if (!IsBlocked(connection.Who)) return;   // let back in meanwhile
            connection.Context.Abort();
            _log.LogInformation("Dropped an open connection of {User}, who is blocked", connection.Who.UserId);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Couldn't drop an open connection of {User}, who is blocked; it holds no permission", connection.Who.UserId);
        }
    }
}
