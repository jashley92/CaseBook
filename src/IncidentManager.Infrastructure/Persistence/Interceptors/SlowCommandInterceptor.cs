using System.Data.Common;
using System.Text.RegularExpressions;
using IncidentManager.Application.Ops;
using IncidentManager.Application.Security;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IncidentManager.Infrastructure.Persistence.Interceptors;

/// <summary>
/// CAP-45: times every database command for Diagnostics' "How fast it's been" panel (<see cref="PerformanceMonitor"/>), and
/// logs one that takes longer than <see cref="PerformanceOptions.SlowSqlMs"/> (1,000 ms by default; 0 turns the warning
/// off) as a Warning under <see cref="SecurityEventIds.SlowDatabaseCommand"/>: its duration and its text. The text holds
/// the parameters' names, never their values (case data is sensitive), and any quoted literal in it is blanked as well,
/// in case a raw query ever carries one. The panel keeps the last few.
/// </summary>
public sealed partial class SlowCommandInterceptor(PerformanceMonitor monitor, IOptionsMonitor<PerformanceOptions> options,
    ILogger<SlowCommandInterceptor> log) : DbCommandInterceptor
{
    /// <summary>The longest command text logged; a longer one is cut.</summary>
    public const int MaxText = 4000;

    public override DbDataReader ReaderExecuted(DbCommand command, CommandExecutedEventData eventData, DbDataReader result) =>
        Timed(command, eventData, result);

    public override ValueTask<DbDataReader> ReaderExecutedAsync(DbCommand command, CommandExecutedEventData eventData, DbDataReader result,
        CancellationToken cancellationToken = default) => ValueTask.FromResult(Timed(command, eventData, result));

    public override int NonQueryExecuted(DbCommand command, CommandExecutedEventData eventData, int result) =>
        Timed(command, eventData, result);

    public override ValueTask<int> NonQueryExecutedAsync(DbCommand command, CommandExecutedEventData eventData, int result,
        CancellationToken cancellationToken = default) => ValueTask.FromResult(Timed(command, eventData, result));

    public override object? ScalarExecuted(DbCommand command, CommandExecutedEventData eventData, object? result) =>
        Timed(command, eventData, result);

    public override ValueTask<object?> ScalarExecutedAsync(DbCommand command, CommandExecutedEventData eventData, object? result,
        CancellationToken cancellationToken = default) => ValueTask.FromResult(Timed(command, eventData, result));

    private T Timed<T>(DbCommand command, CommandExecutedEventData e, T result)
    {
        var ms = e.Duration.TotalMilliseconds;
        monitor.Record(TimedKind.DbCommand, null, ms);
        var threshold = options.CurrentValue.SlowSqlMs;
        if (threshold <= 0 || ms < threshold) return result;
        var text = Text(command.CommandText);
        monitor.Slow(TimedKind.DbCommand, ms, text);
        log.LogWarning(new EventId(SecurityEventIds.SlowDatabaseCommand, "SlowDatabaseCommand"),
            "A database command took {Ms:N0} ms (over {Threshold:N0} ms): {CommandText}", ms, threshold, text);
        return result;
    }

    /// <summary>A command's text as it's logged: quoted literals blanked to <c>'…'</c>, capped at <see cref="MaxText"/>.
    /// Parameters appear by name only, as the command carries them.</summary>
    public static string Text(string? commandText) =>
        Application.Common.TextFit.Cap(Literal().Replace(commandText ?? "", "'…'"), MaxText)!;

    // A SQL string literal, N'…' or '…', with '' inside it.
    [GeneratedRegex(@"N?'(?:[^']|'')*'", RegexOptions.CultureInvariant)]
    private static partial Regex Literal();
}
