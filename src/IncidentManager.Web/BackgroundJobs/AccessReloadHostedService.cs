using IncidentManager.Application.Admin;
using IncidentManager.Infrastructure.Security;

namespace IncidentManager.Web.BackgroundJobs;

/// <summary>
/// S-25 (ADR 0020): reads the roles, mappings and access blocks again every <see cref="Every"/>, so a change this process
/// wasn't told of takes effect: a row written or lifted in SQL when no administrator can get in (the break-glass), or a
/// change made by another process. It first closes the blocks whose expiry has passed. Every process does it: each keeps
/// its own copy.
/// </summary>
public sealed class AccessReloadHostedService(IServiceScopeFactory scopes, RoleDirectory directory,
    ILogger<AccessReloadHostedService> log, TimeProvider? time = null) : BackgroundService
{
    public static readonly TimeSpan Every = TimeSpan.FromSeconds(30);

    private readonly TimeProvider _time = time ?? TimeProvider.System;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(Every, _time, stoppingToken);
                await PassAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
        }
    }

    internal async Task PassAsync(CancellationToken ct)
    {
        // Nearly always nobody is blocked, and then nothing can expire. A row written in SQL meanwhile is read below,
        // and closed at the next pass if it's already past its end.
        if (directory.Any)
        {
            try
            {
                await using var scope = scopes.CreateAsyncScope();
                await scope.ServiceProvider.GetRequiredService<AccessBlockUpkeep>().CloseExpiredAsync(ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                log.LogDebug(ex, "Couldn't close the expired access blocks; they no longer apply, and it's tried again shortly");
            }
        }
        directory.Refresh();
    }
}
