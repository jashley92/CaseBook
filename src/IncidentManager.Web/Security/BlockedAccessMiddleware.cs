using System.Collections.Concurrent;
using IncidentManager.Application.Abstractions;
using IncidentManager.Application.Admin;
using IncidentManager.Application.Security;

namespace IncidentManager.Web.Security;

/// <summary>
/// S-25 (ADR 0020): answers every request of a blocked person with a 403, the circuit's connection (<c>/_blazor</c>)
/// included, so a session that was cut can't come back. A page's 403 becomes the ordinary no-access page (the
/// status-code redirect in Program.cs), which is the one thing let through, rendered without a circuit: nothing tells
/// them they were blocked. Runs just after authentication; it also notes who's active, for the check of their AD
/// accounts (<see cref="DirectoryCheck"/>).
/// </summary>
public sealed class BlockedAccessMiddleware(RequestDelegate next, IAccessBlocks blocks, OpenConnections connections,
    IServiceScopeFactory scopes, ILogger<BlockedAccessMiddleware> log, ActivePeople? active = null)
{
    private readonly ConcurrentDictionary<Guid, bool> _learning = new();

    public Task InvokeAsync(HttpContext context)
    {
        active?.Seen(context.User);   // only with Windows sign-in, where the AD check reads it
        if (blocks.On(context.User) is not { } block) return next(context);
        if (block.WindowsSid is null && CurrentUser.SidOf(context.User) is { } sid) Learn(block.Id, sid);

        var path = context.Request.Path;
        if (path.StartsWithSegments("/access-denied"))
        {
            // As someone with no CaseBook role sees it, whatever the sign-in itself granted.
            context.User = SessionPermissionRefresher.WithoutGrants(context.User);
            return next(context);
        }
        // A connection already open has a moment left (OpenConnections.Grace) to send its page to the no-access page;
        // without WebSockets that comes over requests of its own. One that isn't open is refused here or as it connects.
        if (path == "/_blazor" && context.Request.Query.ContainsKey("id") && connections.Has(Person.Of(context.User))) return next(context);
        // Leaving for that page, the old one says its circuit can go: that ends a session, and opens none.
        if (path == "/_blazor/disconnect") return next(context);
        // A page's or an endpoint's refusal is streamed with every other 403 GET (Program.cs), which leaves the circuit's out.
        if (path.StartsWithSegments("/_blazor"))
            context.RequestServices.GetService<ISecurityEventSink>().EmitSafely(() => SecurityEvents.AuthorizationDenied(
                CurrentUser.IdOf(context.User) ?? "", null, "/_blazor (the person is blocked)"));
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }

    // A block made by name alone (AD hadn't answered) learns the SID, so renaming the account doesn't end it. On a flow
    // of its own: it's the system's change, not the blocked person's.
    private void Learn(Guid block, string sid)
    {
        if (!_learning.TryAdd(block, true)) return;
        using (ExecutionContext.SuppressFlow())
            _ = Task.Run(async () =>
            {
                try
                {
                    await using var scope = scopes.CreateAsyncScope();
                    await scope.ServiceProvider.GetRequiredService<AccessBlockUpkeep>().FillSidAsync(block, sid);
                }
                catch (Exception ex)
                {
                    log.LogWarning(ex, "Couldn't keep a blocked person's SID; it's tried again at their next request");
                    _learning.TryRemove(block, out _);
                }
            });
    }
}
