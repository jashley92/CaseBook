using IncidentManager.Application.Abstractions;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;

namespace IncidentManager.Web.Security;

/// <summary>
/// S-10: the circuit's auth-state provider, re-checking the signed-in user's roles and permissions every
/// <see cref="Interval"/> against the current role directory (<see cref="SessionPermissionRefresher"/>). When they've
/// changed it publishes the updated principal, so page authorization, AuthorizeViews and service-level checks all
/// follow — someone whose access is removed loses it within minutes instead of whenever they next reconnect, and
/// someone granted access gets it without reloading.
/// <para>S-25: it doesn't wait for the tick when the person is blocked or let back in (<see cref="IAccessBlocks.Changed"/>).</para>
/// </summary>
public sealed class PermissionRevalidatingAuthStateProvider : ServerAuthenticationStateProvider, IDisposable
{
    /// <summary>How often an open session's access is re-derived. In-memory lookups only, so cheap.</summary>
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(2);

    private readonly SessionPermissionRefresher _refresher;
    private readonly ILogger<PermissionRevalidatingAuthStateProvider> _log;
    private readonly CancellationTokenSource _stop = new();
    private bool _looping;
    private bool _publishing;
    private readonly IAccessBlocks? _blocks;
    // S-25: one re-check at a time: one begun before a block, waiting on a slow directory, would otherwise publish the old
    // permissions over the ones just taken away.
    private readonly SemaphoreSlim _checking = new(1, 1);
    private bool _wasBlocked;

    public PermissionRevalidatingAuthStateProvider(SessionPermissionRefresher refresher,
        ILogger<PermissionRevalidatingAuthStateProvider> log, IAccessBlocks? blocks = null)
    {
        _refresher = refresher;
        _log = log;
        _blocks = blocks;
        AuthenticationStateChanged += OnChanged;
    }

    // The host sets the circuit's initial state once; start re-checking from then. Our own publishes also raise the
    // event, which the flags ignore.
    private void OnChanged(Task<AuthenticationState> state)
    {
        if (_looping || _publishing) return;
        _looping = true;
        if (_blocks is not null) _blocks.Changed += OnBlocksChanged;
        _ = LoopAsync(_stop.Token);
    }

    private void OnBlocksChanged() => _ = RecheckBlockAsync();

    // Every open session hears of each change; only the one it's about is re-checked.
    private async Task RecheckBlockAsync()
    {
        try
        {
            if (_blocks.On((await GetAuthenticationStateAsync()).User) is not null != _wasBlocked) await RevalidateAsync();
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Couldn't re-check a session after an access block changed; its next re-check will");
        }
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(Interval);
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                // BUG-226: one failed re-check is logged and the next tick tries again. The loop used to stop for good,
                // and the circuit (open for days on a SOC desk) kept permissions a later change revoked.
                try { await RevalidateAsync(); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _log.LogWarning(ex, "Session permission re-check failed; trying again in {Minutes} min", Interval.TotalMinutes);
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    /// <summary>Re-derives the current principal's access and publishes it if it changed. Returns whether it did.</summary>
    public async Task<bool> RevalidateAsync()
    {
        await _checking.WaitAsync(CancellationToken.None);   // the check it waits for is bounded, and a page closing needs nothing from it
        try
        {
            var state = await GetAuthenticationStateAsync();
            _wasBlocked = _blocks.On(state.User) is not null;
            if (await _refresher.RefreshAsync(state.User) is not { } updated) return false;

            _publishing = true;
            try { SetAuthenticationState(Task.FromResult(new AuthenticationState(updated))); }
            finally { _publishing = false; }
            _log.LogInformation("Refreshed CaseBook permissions for an open session of {User}", updated.Identity?.Name);
            return true;
        }
        finally { _checking.Release(); }
    }

    public void Dispose()
    {
        AuthenticationStateChanged -= OnChanged;
        if (_blocks is not null) _blocks.Changed -= OnBlocksChanged;
        _stop.Cancel();
        _stop.Dispose();
    }
}
