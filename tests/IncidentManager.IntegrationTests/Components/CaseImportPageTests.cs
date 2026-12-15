using System.Data.Common;
using AngleSharp.Dom;
using AwesomeAssertions;
using Bunit;
using IncidentManager.Web.Components.Pages;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Forms;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;

namespace IncidentManager.IntegrationTests.Components;

/// <summary>
/// The import page's pieces from importing into a case: the "Importing into" banner for <c>?into=</c>, the existing-case
/// target picker, and Check all / Uncheck all on a preview section, which leave rows an interrupted apply wrote alone.
/// </summary>
public sealed class CaseImportPageTests : ComponentTest
{
    private readonly RefusedInsert _entitiesRefused = new("INSERT INTO \"CaseEntities\"");

    public CaseImportPageTests() => Interceptors.Add(_entitiesRefused);

    private const string Document = """
        {
          "format": "casebook-case-import",
          "schemaVersion": 1,
          "timeline": [
            { "occurredAt": "2026-09-18T13:05:00Z", "description": "User reported a suspicious email." },
            { "occurredAt": "2026-09-18T14:10:00Z", "description": "Mailbox rule found forwarding mail out." }
          ],
          "entities": [
            { "type": "EmailAddress", "value": "attacker@evil.example.com" },
            { "type": "Domain", "value": "evil.example.com" }
          ],
          "actionItems": [ { "title": "Reset credentials for affected users" } ]
        }
        """;

    private IRenderedComponent<CaseImport> RenderImport(Guid? into = null)
    {
        Services.GetRequiredService<NavigationManager>().NavigateTo(into is { } id ? $"cases/import?into={id}" : "cases/import");
        return Render<CaseImport>();
    }

    private static void Upload(IRenderedComponent<CaseImport> cut, string text = Document) =>
        cut.FindComponent<InputFile>().UploadFiles(InputFileContent.CreateFromText(text, "case.json"));

    private static IElement IntoBanner(IRenderedComponent<CaseImport> cut) =>
        cut.FindAll(".alert-info").Single(a => a.TextContent.Contains("You can pick another case"));

    // The "(n of m)" a preview section's heading shows.
    private static string Counted(IRenderedComponent<CaseImport> cut, string section) =>
        cut.FindAll(".fw-semibold.mb-2").Single(h => h.TextContent.StartsWith(section, StringComparison.Ordinal))
            .QuerySelector(".text-muted")!.TextContent;

    // The async event forms finish once the render the event caused has: the sync ones don't wait for a busy renderer.
    private static Task Press(IRenderedComponent<CaseImport> cut, string ariaLabel) =>
        cut.Find($"button[aria-label='{ariaLabel}']").ClickAsync(new MouseEventArgs());

    [Fact]
    public async Task The_into_banner_names_the_case_until_a_preview_loads()
    {
        var target = await CreateCaseAsync("Phishing at the front desk");
        var cut = RenderImport(target.Id);

        cut.WaitForAssertion(() => IntoBanner(cut).TextContent.Should()
            .Contain($"Importing into {target.CaseNumber} — {target.Title}"));

        Upload(cut);

        cut.WaitForAssertion(() => cut.Markup.Should().Contain("Timeline"), Waits.Hang);
        cut.FindAll(".alert-info").Should().NotContain(a => a.TextContent.Contains("You can pick another case"),
            "the preview shows (and can change) its own target");
        cut.Markup.Should().Contain($"Importing into <span class=\"im-casenum\">{target.CaseNumber}</span>",
            "the preview takes the case from the address as its target");
    }

    [Fact]
    public async Task The_target_picker_searches_cases_and_a_pick_sets_the_target()
    {
        await CreateCaseAsync("Phishing at the front desk");
        var wanted = await CreateCaseAsync("Ransomware on the file server");
        var cut = RenderImport();
        Upload(cut);
        cut.WaitForAssertion(() => cut.Find("#tgtExisting"), Waits.Hang);

        await cut.Find("#tgtExisting").ChangeAsync(new ChangeEventArgs { Value = true });
        cut.Find("#imp-existing-query").Input("ransom");

        // Debounced: the results come once the typing pauses.
        cut.WaitForAssertion(() => cut.FindAll("[aria-label='Matching cases'] button").Should().ContainSingle()
            .Which.TextContent.Should().Contain(wanted.CaseNumber).And.Contain("Ransomware on the file server"), Waits.Hang);

        await cut.Find("[aria-label='Matching cases'] button").ClickAsync(new MouseEventArgs());

        cut.Markup.Should().Contain($"Importing into <span class=\"im-casenum\">{wanted.CaseNumber}</span>");
        cut.FindAll("#imp-existing-query").Should().BeEmpty();

        await cut.Find("button:contains('change')").ClickAsync(new MouseEventArgs());
        cut.Find("#imp-existing-query").GetAttribute("value").Should().BeEmpty("change starts a new search");
        cut.FindAll("[aria-label='Matching cases']").Should().BeEmpty();
    }

    [Fact]
    public async Task A_search_with_no_match_says_so_once_it_has_run()
    {
        await CreateCaseAsync("Phishing at the front desk");
        var cut = RenderImport();
        Upload(cut);
        cut.WaitForAssertion(() => cut.Find("#tgtExisting"), Waits.Hang);
        await cut.Find("#tgtExisting").ChangeAsync(new ChangeEventArgs { Value = true });

        cut.Find("#imp-existing-query").Input("nothing like this");

        cut.WaitForAssertion(() => cut.Markup.Should().Contain("No matching cases that you have access to."), Waits.Hang);
    }

    [Fact]
    public async Task Check_all_and_uncheck_all_toggle_a_sections_rows()
    {
        var target = await CreateCaseAsync("Phishing at the front desk");
        var cut = RenderImport(target.Id);
        Upload(cut);
        cut.WaitForAssertion(() => Counted(cut, "Timeline").Should().Be("(2 of 2)"), Waits.Hang);

        await Press(cut, "Uncheck all timeline entries");
        Counted(cut, "Timeline").Should().Be("(0 of 2)");
        Counted(cut, "Entities").Should().Be("(2 of 2)", "each section has its own buttons");

        await Press(cut, "Check all timeline entries");
        Counted(cut, "Timeline").Should().Be("(2 of 2)");

        await Press(cut, "Uncheck all entities");
        Counted(cut, "Entities").Should().Be("(0 of 2)");
        await Press(cut, "Uncheck all tasks");
        Counted(cut, "Tasks").Should().Be("(0 of 1)");
        await Press(cut, "Check all tasks");
        Counted(cut, "Tasks").Should().Be("(1 of 1)");
    }

    [Fact]
    public async Task Rows_an_interrupted_apply_already_wrote_stay_checked()
    {
        var target = await CreateCaseAsync("Phishing at the front desk");
        var cut = RenderImport(target.Id);
        Upload(cut);
        cut.WaitForAssertion(() => Counted(cut, "Timeline").Should().Be("(2 of 2)"), Waits.Hang);

        // Only the first entry goes in; then the apply stops at the entities (the database refuses them).
        await cut.Find("input[aria-label='Include timeline entry 2']").ChangeAsync(new ChangeEventArgs { Value = false });
        _entitiesRefused.Armed = true;
        await cut.Find("button:contains('Apply import')").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => cut.Markup.Should().Contain("Couldn't complete the import"), Waits.Hang);
        cut.Markup.Should().Contain("Part of this import is already in a case", "the first entry was written");

        await Press(cut, "Uncheck all timeline entries");
        Counted(cut, "Timeline").Should().Be("(1 of 2)", "the entry already in the case isn't unchecked");
        await Press(cut, "Check all timeline entries");
        Counted(cut, "Timeline").Should().Be("(2 of 2)");
        await Press(cut, "Uncheck all timeline entries");
        Counted(cut, "Timeline").Should().Be("(1 of 2)");
    }

    /// <summary>Once armed, the database refuses the commands whose text contains <c>match</c>, as a failure partway
    /// through an apply would.</summary>
    private sealed class RefusedInsert(string match) : DbCommandInterceptor
    {
        public volatile bool Armed;

        private void Refuse(DbCommand command)
        {
            if (Armed && command.CommandText.Contains(match, StringComparison.Ordinal))
                throw new InvalidDataException("The test refused this write.");
        }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(DbCommand command,
            CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default)
        {
            Refuse(command);
            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(DbCommand command,
            CommandEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            Refuse(command);
            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }
    }
}
