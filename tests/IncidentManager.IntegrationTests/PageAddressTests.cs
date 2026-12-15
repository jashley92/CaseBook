using AwesomeAssertions;
using IncidentManager.Application.Search;
using IncidentManager.Web.Components.Shared;
using Xunit;

namespace IncidentManager.IntegrationTests;

/// <summary>
/// BUG-723/724: what a list shows is kept in its address, so Back from a row, a reload or a copied link opens it as it was
/// left. The values the pages write read back as they were written; the shared table's page is in
/// <see cref="Components.DataTablePageAddressTests"/>.
/// </summary>
public class PageAddressTests
{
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
}
