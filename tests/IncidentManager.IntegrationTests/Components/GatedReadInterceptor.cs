using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace IncidentManager.IntegrationTests.Components;

/// <summary>
/// Plays a slow query in a component test. Once armed, the first async query whose text contains <c>match</c> waits,
/// before it runs, until <see cref="Release"/>. Unlike <see cref="HeldReadInterceptor"/>, which blocks its thread,
/// this one awaits, so the renderer stays free: the test can type again while the first search is still out. Once only.
/// </summary>
public sealed class GatedReadInterceptor(string match) : DbCommandInterceptor
{
    private readonly TaskCompletionSource _held = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private volatile bool _armed;
    private int _taken;

    /// <summary>From now on, the next matching query waits.</summary>
    public void Arm() => _armed = true;

    /// <summary>Completes when a query is waiting.</summary>
    public Task Held => _held.Task;

    /// <summary>Lets the waiting query run.</summary>
    public void Release() => _release.TrySetResult();

    public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(DbCommand command,
        CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default)
    {
        if (_armed && command.CommandText.Contains(match, StringComparison.OrdinalIgnoreCase)
            && Interlocked.Exchange(ref _taken, 1) == 0)
        {
            _held.TrySetResult();
            await _release.Task.WaitAsync(Waits.Hang, cancellationToken).ConfigureAwait(false);
        }
        return result;
    }
}
