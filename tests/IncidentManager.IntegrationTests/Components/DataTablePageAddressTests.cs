using AwesomeAssertions;
using Bunit;
using IncidentManager.Web.Components.Shared;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;

namespace IncidentManager.IntegrationTests.Components;

/// <summary>
/// BUG-723/724: what a list shows is kept in its address, so Back from a row, a reload or a copied link opens it as it was
/// left. The shared table's page goes into the address and is read back from it.
/// </summary>
public sealed class DataTablePageAddressTests : ComponentTest
{
    private NavigationManager Nav => Services.GetRequiredService<NavigationManager>();

    private static IReadOnlyList<int> Rows(int from) => Enumerable.Range(from, 120).ToList();

    private IRenderedComponent<DataTable<int>> RenderTable(string? pageKey, IReadOnlyList<int>? items = null) =>
        Render<DataTable<int>>(p => Table(p, pageKey, items ?? Rows(1)));

    private static void Table(ComponentParameterCollectionBuilder<DataTable<int>> p, string? pageKey, IReadOnlyList<int> items) => p
        .Add(x => x.Items, items)
        .Add(x => x.Header, "<th>N</th>")
        .Add(x => x.Row, n => $"<td>row {n}.</td>")
        .Add(x => x.PageSize, 50)
        .Add(x => x.Label, "Sessions")
        .Add(x => x.PageKey, pageKey);

    private static bool Shows(IRenderedComponent<DataTable<int>> cut, string text) => cut.Markup.Contains(text, StringComparison.Ordinal);

    private static Task Press(IRenderedComponent<DataTable<int>> cut, string ariaLabel) =>
        cut.Find($"button[aria-label='{ariaLabel}']").ClickAsync(new MouseEventArgs());

    [Fact]
    public async Task The_tables_page_is_put_in_the_address_and_a_reload_opens_on_it()
    {
        Nav.NavigateTo("access-log?type=View");
        var cut = RenderTable("page");
        Shows(cut, "row 1.").Should().BeTrue();

        await Press(cut, "Next page");
        Shows(cut, "row 51.").Should().BeTrue();
        Nav.Uri.Should().Be("http://localhost/access-log?type=View&page=2", "the page joins the filters already there");

        await Press(cut, "Next page");
        await Press(cut, "Previous page");
        await Press(cut, "Previous page");
        Nav.Uri.Should().Be("http://localhost/access-log?type=View", "the first page is left out");

        // A reload (or Back from a row) at page 3: a new table opens on it.
        Nav.NavigateTo("access-log?type=View&page=3");
        var reloaded = RenderTable("page");
        Shows(reloaded, "row 101.").Should().BeTrue();
        Shows(reloaded, "row 1.").Should().BeFalse();
    }

    [Fact]
    public void A_new_set_of_rows_the_same_size_opens_on_the_page_the_address_names()
    {
        // A filter change on the Access log drops page= from the address; the new result was capped at 500 rows as the
        // old one was, and the table stayed on page 3 of it while the address said page 1. The address here changes
        // without telling the table (on the server it does so after a round trip to the browser), so the rows alone
        // have to read it.
        var nav = new QuietNavigation();
        Services.AddSingleton<NavigationManager>(nav);
        nav.NavigateTo("access-log?page=3");
        var cut = RenderTable("page");
        Shows(cut, "row 101.").Should().BeTrue();

        nav.NavigateTo("access-log?type=View", replace: true);
        cut.Render(p => Table(p, "page", Rows(1001)));
        Shows(cut, "row 1001.").Should().BeTrue("the address has no page=, so the new rows open on the first page");

        // A live refresh of the same set (the address still naming page 3) keeps the page.
        nav.NavigateTo("access-log?type=View&page=3", replace: true);
        cut.Render(p => Table(p, "page", Rows(1001)));
        Shows(cut, "row 1101.").Should().BeTrue();
    }

    [Fact]
    public async Task The_table_follows_the_address_when_it_changes()
    {
        Nav.NavigateTo("access-log?page=3");
        var cut = RenderTable("page");
        await cut.InvokeAsync(() => Nav.NavigateTo("access-log?type=View", replace: true));
        cut.WaitForAssertion(() => Shows(cut, "row 1.").Should().BeTrue("page= left the address after the rows landed"));
    }

    // An address that changes without raising LocationChanged.
    private sealed class QuietNavigation : NavigationManager
    {
        public QuietNavigation() => Initialize("http://localhost/", "http://localhost/");
        protected override void NavigateToCore(string uri, NavigationOptions options) => Uri = ToAbsoluteUri(uri).ToString();
    }

    [Fact]
    public void A_page_past_the_end_is_read_as_the_last()
    {
        Nav.NavigateTo("desk?page=9");
        Shows(RenderTable("page"), "row 120.").Should().BeTrue("the last page, as Cases clamps an old link");
    }

    [Fact]
    public void A_page_that_is_not_a_number_is_read_as_the_first()
    {
        Nav.NavigateTo("desk?page=x");
        Shows(RenderTable("page"), "row 1.").Should().BeTrue("BUG-31: a bad value is ignored");
    }

    [Fact]
    public async Task A_table_without_a_key_leaves_the_address_alone()
    {
        Nav.NavigateTo("admin/removed?page=3");
        var cut = RenderTable(null);
        Shows(cut, "row 1.").Should().BeTrue();
        await Press(cut, "Next page");
        Nav.Uri.Should().Be("http://localhost/admin/removed?page=3");
    }

    [Fact]
    public void Remembering_what_the_address_already_says_navigates_nowhere()
    {
        Nav.NavigateTo("intel/indicators?type=all");
        PageAddress.Remember(Nav, new Dictionary<string, object?> { ["type"] = "all" }).Should().BeNull("the page loads itself then");
        PageAddress.Remember(Nav, new Dictionary<string, object?> { ["type"] = null, ["shared"] = "true" })
            .Should().Be("http://localhost/intel/indicators?shared=true");
        Nav.Uri.Should().Be("http://localhost/intel/indicators?shared=true");
    }
}
