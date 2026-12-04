using Microsoft.AspNetCore.Components;
using Microsoft.JSInterop;

namespace IncidentManager.Web.Components.Shared;

/// <summary>
/// BUG-726: a popout that closes when it's done with (wwwroot/js/popout.js). While it's open, Escape anywhere on the page,
/// a press outside it, or focus moving outside it (Tab past its end) calls <paramref name="dismissed"/> to close it. After
/// Escape focus is back on its button, and the page under it didn't hear that Escape. The component calls
/// <see cref="FollowAsync"/> after each render, and disposes this with itself.
/// </summary>
public sealed class Popout(IJSRuntime js, Func<Task> dismissed) : IAsyncDisposable
{
    private DotNetObjectReference<Popout>? _self;
    private int _watch;
    private bool _disposed;

    /// <summary>Watches <paramref name="holder"/> (the element holding the popout and its <paramref name="opener"/>)
    /// while <paramref name="open"/>, and stops once it closes.</summary>
    public async Task FollowAsync(bool open, ElementReference holder, ElementReference opener)
    {
        if (_disposed) return;
        if (open) _self ??= DotNetObjectReference.Create(this);
        if (!open)
        {
            if (_watch != 0) await StopAsync();
            return;
        }
        if (_watch != 0) return;
        try
        {
            _watch = await js.InvokeAsync<int>("imPopout.watch", holder, opener, _self);
            if (_disposed && _watch != 0) await StopAsync();   // the component went while the script was asked
        }
        catch (JSDisconnectedException) { /* the tab has gone */ }
        catch (JSException) { /* the script isn't there (an old copy cached): it closes as before */ }
        catch (InvalidOperationException) { /* not rendered interactively */ }
    }

    /// <summary>Escape, or a press or focus outside: the script has stopped watching.</summary>
    [JSInvokable]
    public Task Dismiss()
    {
        _watch = 0;
        return dismissed();
    }

    private ValueTask StopAsync()
    {
        var watch = _watch;
        _watch = 0;
        return js.StopAsync("imPopout.unwatch", watch);
    }

    public async ValueTask DisposeAsync()
    {
        _disposed = true;
        if (_watch != 0) await StopAsync();
        _self?.Dispose();
    }
}
