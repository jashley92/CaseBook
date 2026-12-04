namespace IncidentManager.Application.Integrity;

/// <summary>
/// PROD-57: one evidence-file sweep at a time: the evidence re-check and the conversion of plain files to encrypted ones
/// never run together, so the re-check never reads a file the conversion is swapping (a spurious missing or unreadable),
/// and the conversion's swap isn't refused by the re-check holding the file open. Singleton.
/// Also a hold on one file: a download or package holds each file from reading its row until its stream is closed, and
/// the conversion swaps a file (records it as encrypted, then moves its copy in) only while no one holds it, so a reader
/// never opens a file by a row that no longer says how it's stored (a package's file sent as its ciphertext, or held back
/// as not matching its SHA-256).
/// </summary>
public sealed class EvidenceFileGate : IDisposable
{
    public void Dispose() => _gate.Dispose();

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Lock _files = new();
    private readonly Dictionary<Guid, int> _reading = [];
    private readonly HashSet<Guid> _swapping = [];

    public async Task<IDisposable> EnterAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        return new Release(() => _gate.Release());
    }

    /// <summary>Holds one file for reading; waits while the conversion is swapping it (milliseconds).</summary>
    public async Task<IDisposable> HoldForReadingAsync(Guid id, CancellationToken ct = default)
    {
        while (true)
        {
            lock (_files)
            {
                if (!_swapping.Contains(id))
                {
                    _reading[id] = _reading.GetValueOrDefault(id) + 1;
                    return new Release(() =>
                    {
                        lock (_files)
                            if (--_reading[id] == 0) _reading.Remove(id);
                    });
                }
            }
            await Task.Delay(20, ct);
        }
    }

    /// <summary>Holds one file for the conversion's swap, or null while it's being read (the next run converts it).</summary>
    public IDisposable? TryHoldForSwap(Guid id)
    {
        lock (_files)
        {
            if (_reading.ContainsKey(id) || !_swapping.Add(id)) return null;
            return new Release(() =>
            {
                lock (_files) _swapping.Remove(id);
            });
        }
    }

    private sealed class Release(Action release) : IDisposable
    {
        private int _done;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _done, 1) == 0) release();
        }
    }
}
