using AwesomeAssertions;
using IncidentManager.Application.Search;
using IncidentManager.Web.Components.Shared;
using Microsoft.AspNetCore.Components;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>
/// BUG-723/724: what a list shows is kept in its address, so Back from a row, a reload or a copied link opens it as it was
/// left. The shared table's page, and the values the pages write, read back as they were written.
/// </summary>
public class PageAddressTests
{
    private static Dictionary<string, object?> Table(string? pageKey) => new()
    {
        ["Items"] = (IReadOnlyList<int>)Enumerable.Range(1, 120).ToList(),
        ["Header"] = (RenderFragment)(b => b.AddMarkupContent(0, "<th>N</th>")),
        ["Row"] = (RenderFragment<int>)(n => b => b.AddMarkupContent(0, $"<td>row {n}.</td>")),
        ["PageSize"] = 50,
        ["Label"] = "Sessions",
        ["PageKey"] = pageKey,
    };

    [Fact]
    public async Task The_tables_page_is_put_in_the_address_and_a_reload_opens_on_it()
    {
        await using var r = RecordingRenderer.Create();
        r.Nav.NavigateTo("access-log?type=View");
        await r.Mount<DataTable<int>>(Table("page"));
        r.Shows("row 1.").Should().BeTrue();

        await r.ClickLabelled("Next page");
        r.Shows("row 51.").Should().BeTrue();
        r.Nav.Uri.Should().Be("http://localhost/access-log?type=View&page=2", "the page joins the filters already there");

        await r.ClickLabelled("Next page");
        await r.ClickLabelled("Previous page");
        await r.ClickLabelled("Previous page");
        r.Nav.Uri.Should().Be("http://localhost/access-log?type=View", "the first page is left out");

        // A reload (or Back from a row) at page 3: a new table opens on it.
        await using var reloaded = RecordingRenderer.Create();
        reloaded.Nav.NavigateTo("access-log?type=View&page=3");
        await reloaded.Mount<DataTable<int>>(Table("page"));
        reloaded.Shows("row 101.").Should().BeTrue();
        reloaded.Shows("row 1.").Should().BeFalse();
    }

    [Fact]
    public async Task A_new_set_of_rows_the_same_size_opens_on_the_page_the_address_names()
    {
        // A filter change on the Access log drops page= from the address; the new result was capped at 500 rows as the
        // old one was, and the table stayed on page 3 of it while the address said page 1.
        await using var r = RecordingRenderer.Create();
        r.Nav.NavigateTo("access-log?page=3");
        await r.Mount<DataTable<int>>(Table("page"));
        r.Shows("row 101.").Should().BeTrue();

        r.Nav.NavigateTo("access-log?type=View", replace: true);
        var filtered = Table("page");
        filtered["Items"] = (IReadOnlyList<int>)Enumerable.Range(1001, 120).ToList();
        await r.SetParameters(filtered);
        r.Shows("row 1001.").Should().BeTrue("the address has no page=, so the new rows open on the first page");

        // A live refresh of the same set (the address still naming page 3) keeps the page.
        await r.Do(() => r.Nav.NavigateTo("access-log?type=View&page=3", replace: true));
        var refreshed = Table("page");
        refreshed["Items"] = (IReadOnlyList<int>)Enumerable.Range(1001, 120).ToList();
        await r.SetParameters(refreshed);
        r.Shows("row 1101.").Should().BeTrue();
    }

    [Fact]
    public async Task A_page_past_the_end_or_not_a_number_is_read_as_the_nearest_page()
    {
        await using var past = RecordingRenderer.Create();
        past.Nav.NavigateTo("desk?page=9");
        await past.Mount<DataTable<int>>(Table("page"));
        past.Shows("row 120.").Should().BeTrue("the last page, as Cases clamps an old link");

        await using var bad = RecordingRenderer.Create();
        bad.Nav.NavigateTo("desk?page=x");
        await bad.Mount<DataTable<int>>(Table("page"));
        bad.Shows("row 1.").Should().BeTrue("BUG-31: a bad value is ignored");
    }

    [Fact]
    public async Task A_table_without_a_key_leaves_the_address_alone()
    {
        await using var r = RecordingRenderer.Create();
        r.Nav.NavigateTo("admin/removed?page=3");
        await r.Mount<DataTable<int>>(Table(null));
        r.Shows("row 1.").Should().BeTrue();
        await r.ClickLabelled("Next page");
        r.Nav.Uri.Should().Be("http://localhost/admin/removed?page=3");
    }

    [Fact]
    public void Finds_hidden_kinds_read_back_as_written_in_Finds_order()
    {
        PageAddress.HiddenKinds([FindKind.Evidence, FindKind.Tasks]).Should().Be("tasks,evidence");
        PageAddress.HiddenKinds([]).Should().BeNull("nothing hidden leaves hide= out");
        PageAddress.ReadHiddenKinds("tasks,evidence").Should().BeEquivalentTo([FindKind.Tasks, FindKind.Evidence]);
        PageAddress.ReadHiddenKinds("Tasks, nonsense,,notes").Should().BeEquivalentTo([FindKind.Tasks, FindKind.Notes],
            "BUG-31: a name that isn't a kind is ignored");
        PageAddress.ReadHiddenKinds(null).Should().BeEmpty();
    }

    [Fact]
    public void A_day_reads_back_as_written_whatever_the_culture()
    {
        var day = new DateTime(2026, 7, 1);
        PageAddress.Day(day).Should().Be("2026-07-01");
        PageAddress.ReadDay("2026-07-01").Should().Be(day);
        PageAddress.ReadDay("1/7/2026").Should().BeNull();
        PageAddress.Day(null).Should().BeNull();
    }

    [Fact]
    public async Task Remembering_what_the_address_already_says_navigates_nowhere()
    {
        await using var r = RecordingRenderer.Create();
        r.Nav.NavigateTo("intel/indicators?type=all");
        PageAddress.Remember(r.Nav, new Dictionary<string, object?> { ["type"] = "all" }).Should().BeNull("the page loads itself then");
        PageAddress.Remember(r.Nav, new Dictionary<string, object?> { ["type"] = null, ["shared"] = "true" })
            .Should().Be("http://localhost/intel/indicators?shared=true");
        r.Nav.Uri.Should().Be("http://localhost/intel/indicators?shared=true");
    }
}
