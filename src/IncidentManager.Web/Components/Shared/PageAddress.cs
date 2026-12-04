using IncidentManager.Application.Search;
using IncidentManager.Domain.Common;
using Microsoft.AspNetCore.Components;

namespace IncidentManager.Web.Components.Shared;

/// <summary>
/// BUG-723: what a list shows (its filters, its page, how it's shown) is kept in its address, so Back from a row, a reload
/// or a copied link opens the list as it was left. A page writes it in place (<see cref="Remember"/>, the history entry
/// it is on, not a new one), leaving out each value at its default. Search text and a person's name stay out of the
/// address (they would land in the server's request logs), as the Integrity page's audit trail keeps them out.
/// </summary>
public static class PageAddress
{
    /// <summary>The current address with <paramref name="values"/> set (a null value is left out), written in place of
    /// the history entry the page is on. Hands back the address written, or null when it was already the address (so
    /// no navigation follows, and a page that loads on one loads itself).</summary>
    public static string? Remember(NavigationManager nav, IReadOnlyDictionary<string, object?> values)
    {
        var uri = nav.GetUriWithQueryParameters(values);
        if (string.Equals(uri, nav.Uri, StringComparison.Ordinal)) return null;
        nav.NavigateTo(uri, replace: true);
        return uri;
    }

    /// <summary>Find's kinds hidden by its Show boxes, as <c>hide=tasks,evidence</c> in Find's order; null for none.</summary>
    public static string? HiddenKinds(IEnumerable<FindKind> hidden)
    {
        var names = Enum.GetValues<FindKind>().Where(hidden.Contains).Select(k => k.ToString().ToLowerInvariant()).ToList();
        return names.Count == 0 ? null : string.Join(',', names);
    }

    /// <summary>The kinds a <c>hide=</c> value names; a name that isn't a kind is ignored (BUG-31).</summary>
    public static HashSet<FindKind> ReadHiddenKinds(string? raw) =>
        (raw ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(n => EnumNames.OrNull<FindKind>(n, ignoreCase: true)).OfType<FindKind>().ToHashSet();

    /// <summary>A day as the address carries it (<c>2026-07-01</c>, Gregorian whatever the server's culture).</summary>
    public static string? Day(DateTime? day) =>
        day?.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>A day read back from the address; anything else is ignored.</summary>
    public static DateTime? ReadDay(string? raw) =>
        DateTime.TryParseExact(raw, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.None, out var d) ? d : null;
}
