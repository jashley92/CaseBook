using System.Text;
using AwesomeAssertions;
using IncidentManager.Application.Import;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// CAP-41: a pasted import that isn't valid JSON says where (line and character, counted in the text as pasted) and why,
/// and offers a repair when it's certain: through <see cref="IocImportConverter.Convert"/>, as the import page reads it.
/// </summary>
public class PastedJsonTests
{
    private static PastedJsonFault FaultOf(string text)
    {
        var r = IocImportConverter.Convert(text);
        r.Ok.Should().BeFalse();
        r.Fault.Should().NotBeNull();
        r.Error.Should().Be(r.Fault!.Message);
        return r.Fault;
    }

    private static string Doc(string summaryLine) =>
        "{\n  \"format\": \"casebook-case-import\",\n  \"schemaVersion\": 2,\n" + summaryLine + "\n}";

    // ── positions ─────────────────────────────────────────────────────────────────────────────────────────

    [Fact]
    public void The_column_counts_characters_not_utf8_bytes()
    {
        // é, ☕ and 😀 are 2, 3 and 4 bytes; the fault is after them on the same line.
        const string line = "  \"summary\": \"Café ☕ 😀 ok\" \"extra\"";
        var text = Doc(line);
        var f = FaultOf(text);

        var expected = line.IndexOf("\"extra\"", StringComparison.Ordinal);
        f.Line.Should().Be(4);
        f.Column.Should().Be(expected + 1);
        Encoding.UTF8.GetByteCount(line[..expected]).Should().BeGreaterThan(expected, "the reader's byte position would be wrong");
        text[f.Index].Should().Be('"');
        f.Index.Should().Be(text.IndexOf("\"extra\"", StringComparison.Ordinal));
        f.Message.Should().Contain($"Line 4, character {expected + 1}:");
    }

    [Fact]
    public void A_fenced_answer_after_a_line_of_chat_is_read_and_placed_in_the_text_as_pasted()
    {
        var text = "Here is the case-import document:\n\n```json\n" + Doc("  \"summary\": \"Phish \"urgent\" sent\"") + "\n```\n";
        var f = FaultOf(text);

        f.Line.Should().Be(7, "the chat line, the blank line and the fence are counted");
        f.Index.Should().Be(text.IndexOf("\"urgent", StringComparison.Ordinal));
        f.Column.Should().Be("  \"summary\": \"Phish ".Length + 1);
        f.Marked.Should().Be("\"");
        f.Before.Should().EndWith("Phish ");
        f.After.Should().StartWith("urgent");
    }

    [Fact]
    public void A_fenced_answer_that_is_valid_imports()
    {
        var r = IocImportConverter.Convert("```json\n" + Doc("  \"summary\": \"ok\"") + "\n```");

        r.Ok.Should().BeTrue(r.Error);
        r.Document!.Summary.Should().Be("ok");
    }

    // ── messages ──────────────────────────────────────────────────────────────────────────────────────────

    [Fact]
    public void An_unescaped_quote_inside_a_text_is_named_and_fixed()
    {
        var text = Doc("  \"summary\": \"The user said \"reset my password\" twice\"");
        var f = FaultOf(text);

        f.Message.Should().StartWith("This isn't valid JSON. Line 4,")
            .And.Contain("a quote mark inside a text ends the text early")
            .And.Contain("CaseBook can escape all 2 quote marks for you.");
        f.Repair.Should().NotBeNull();
        f.Repair!.Label.Should().Be("Fix the quotes");
        f.Repair.Note.Should().Be("Escaped 2 quote marks, on line 4. Check the preview before you apply it.");

        var fixedUp = IocImportConverter.Convert(f.Repair.Text);
        fixedUp.Ok.Should().BeTrue(fixedUp.Error);
        fixedUp.Document!.Summary.Should().Be("The user said \"reset my password\" twice");
    }

    [Fact]
    public void An_answer_cut_off_says_so_and_marks_its_last_character()
    {
        var text = "{\n  \"format\": \"casebook-case-import\",\n  \"summary\": \"Phishing campaign\",\n  ";
        var f = FaultOf(text);

        f.Message.Should().Contain("stops before its JSON is finished");
        f.Line.Should().Be(3);
        f.Marked.Should().Be(",");
        f.Repair.Should().BeNull();
    }

    [Fact]
    public void An_answer_cut_off_after_a_nested_object_is_still_cut_off()
    {
        var f = FaultOf("{\n  \"format\": \"casebook-case-import\",\n  \"target\": { \"newCase\": { \"title\": \"x\" } },\n  \"summ");

        f.Message.Should().Contain("stops before its JSON is finished");
    }

    [Fact]
    public void A_missing_comma_is_named()
    {
        var text = "{\n  \"format\": \"casebook-case-import\"\n  \"schemaVersion\": 2\n}";
        var f = FaultOf(text);

        f.Message.Should().Contain("Line 3, character 3:").And.Contain("Is a comma missing");
        f.Repair.Should().BeNull();
    }

    [Fact]
    public void A_raw_line_break_inside_a_text_is_named_and_fixed()
    {
        var text = Doc("  \"summary\": \"First line\nsecond line\"");
        var f = FaultOf(text);

        f.Message.Should().Contain("a line break inside a text; inside a JSON text it must be written \\n");
        f.Line.Should().Be(4);
        f.Marked.Should().Be("\n");
        f.Repair!.Label.Should().Be("Fix the escaping");
        f.Repair.Note.Should().StartWith("Escaped 1 line break, on line 4.");
        IocImportConverter.Convert(f.Repair.Text).Document!.Summary.Should().Be("First line\nsecond line");
    }

    [Fact]
    public void A_raw_tab_inside_a_text_is_named_and_fixed()
    {
        var f = FaultOf(Doc("  \"summary\": \"host\tsrv-01\""));

        f.Message.Should().Contain("a tab inside a text");
        f.Repair!.Note.Should().StartWith("Escaped 1 tab,");
        IocImportConverter.Convert(f.Repair.Text).Document!.Summary.Should().Be("host\tsrv-01");
    }

    [Fact]
    public void Curly_quotes_round_names_and_texts_are_named_and_straightened()
    {
        var text = "{\n  “format”: “casebook-case-import”,\n  “summary”: “It’s phishing”\n}";
        var f = FaultOf(text);

        f.Message.Should().Contain("a curly quote mark can't stand in for JSON's straight \"");
        f.Line.Should().Be(2);
        f.Marked.Should().Be("“");
        f.Repair!.Label.Should().Be("Straighten the quotes");
        f.Repair.Note.Should().Be("Straightened 8 curly quote marks, on lines 2, 3. Check the preview before you apply it.");
        var fixedUp = IocImportConverter.Convert(f.Repair.Text);
        fixedUp.Ok.Should().BeTrue(fixedUp.Error);
        fixedUp.Document!.Summary.Should().Be("It’s phishing", "an apostrophe inside a text is left as it is");
    }

    [Fact]
    public void A_windows_path_keeps_its_backslashes()
    {
        var f = FaultOf(Doc("  \"summary\": \"Dropped in C:\\Windows\\temp\\x.exe\""));

        f.Message.Should().Contain("a backslash inside a text starts an escape");
        IocImportConverter.Convert(f.Repair!.Text).Document!.Summary.Should().Be("Dropped in C:\\Windows\\temp\\x.exe");
    }

    [Fact]
    public void Several_kinds_of_fault_are_counted_together()
    {
        var f = FaultOf(Doc("  \"summary\": \"He said \"now\"\nthen left\""));

        f.Repair!.Label.Should().Be("Fix the escaping");
        f.Repair.Note.Should().StartWith("Escaped 2 quote marks and 1 line break, on line 4.");
    }

    [Fact]
    public void No_fix_is_offered_when_the_fixed_text_still_does_not_parse()
    {
        // A stray quote, and a comma missing elsewhere: escaping the quotes alone doesn't make it parse.
        var f = FaultOf("{\n  \"format\": \"casebook-case-import\"\n  \"summary\": \"He said \"now\" twice\"\n}");

        f.Repair.Should().BeNull();
    }

    [Fact]
    public void A_second_object_after_the_first_is_extra()
    {
        var f = FaultOf("{ \"format\": \"casebook-case-import\" }\n{ \"format\": \"casebook-case-import\" }");

        f.Message.Should().Contain("already ended here");
        f.Line.Should().Be(2);
    }

    [Fact]
    public void Valid_json_of_the_wrong_shape_says_so_rather_than_invalid_json()
    {
        var f = FaultOf("{\n  \"format\": \"casebook-case-import\",\n  \"schemaVersion\": \"two\"\n}");

        f.Message.Should().StartWith("This doesn't fit the case-import format. Line 3,").And.Contain("$.schemaVersion");
        f.Repair.Should().BeNull();
    }

    [Fact]
    public void The_api_parse_places_a_fault_in_its_own_text()
    {
        var p = CaseImportService.Parse("{\n  \"format\": \"casebook-case-import\",\n  \"summary\": \"a \"b\" c\"\n}");

        p.Ok.Should().BeFalse();
        p.Fault!.Line.Should().Be(3);
        p.Error.Should().Be(p.Fault.Message);
    }

    [Fact]
    public void An_indicator_csv_is_not_taken_for_json()
    {
        IocImportConverter.Convert("value,type\n1.2.3.4,ip").Format.Should().Be(ImportSourceFormat.IocCsv);
        IocImportConverter.Convert("[2001:db8::1]\n10.0.0.1").Fault.Should().BeNull();
    }

    [Fact]
    public void The_prompt_asks_for_escaped_quotes_and_line_breaks()
    {
        CaseImportPrompt.Build().Should().Contain("write a double quote as \\\" and a line break as \\n");
    }

    // ── less common faults ────────────────────────────────────────────────────────────────────────────────

    [Fact]
    public void A_value_without_quotes_is_named_and_not_repaired()
    {
        var f = FaultOf(Doc("  \"summary\": urgent"));

        f.Message.Should().Contain("this isn't a JSON value");
        f.Repair.Should().BeNull();
    }

    [Fact]
    public void A_raw_windows_line_break_inside_a_text_is_escaped_as_one_break()
    {
        var f = FaultOf(Doc("  \"summary\": \"First line\r\nsecond line\""));

        f.Repair!.Label.Should().Be("Fix the escaping");
        f.Repair.Note.Should().StartWith("Escaped 1 line break,");
        IocImportConverter.Convert(f.Repair.Text).Document!.Summary.Should().Be("First line\r\nsecond line");
    }

    [Fact]
    public void A_raw_control_character_inside_a_text_is_escaped()
    {
        var f = FaultOf(Doc("  \"summary\": \"bell\u0001here\""));

        f.Repair.Should().NotBeNull();
        IocImportConverter.Convert(f.Repair!.Text).Document!.Summary.Should().Be("bell\u0001here");
    }

    [Fact]
    public void An_escape_already_written_is_kept_when_a_raw_break_beside_it_is_fixed()
    {
        var f = FaultOf(Doc("  \"summary\": \"said \\\"stop\\\"\nthen left\""));

        f.Repair!.Note.Should().StartWith("Escaped 1 line break,");
        IocImportConverter.Convert(f.Repair.Text).Document!.Summary.Should().Be("said \"stop\"\nthen left");
    }

    // ── cost ──────────────────────────────────────────────────────────────────────────────────────────────

    [Fact]
    public void A_long_text_of_escapes_with_a_fault_after_it_is_diagnosed_in_linear_time()
    {
        // Bug: the repair rescanned the rest of the text for a backslash starting no escape at every escape, so a text of
        // k escapes cost k times its length, and a large broken import tied up the server for minutes.
        // A comma missing after it, as in "summary": "\n\n…\n" "extra": 1.
        var text = Doc("  \"summary\": \"" + string.Concat(Enumerable.Repeat("\\n", 200_000)) + "\" \"extra\": 1");

        var clock = System.Diagnostics.Stopwatch.StartNew();
        var f = FaultOf(text);
        clock.Stop();

        f.Message.Should().StartWith("This isn't valid JSON.");
        clock.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(2));
    }

    [Fact]
    public void A_long_text_of_raw_line_breaks_is_repaired_in_linear_time()
    {
        // Bug: each change's line was counted from the start of the text, so a text of k raw breaks cost k times its length.
        var text = Doc("  \"summary\": \"" + string.Concat(Enumerable.Repeat("log line\n", 300_000)) + "\"");

        var clock = System.Diagnostics.Stopwatch.StartNew();
        var f = FaultOf(text);
        clock.Stop();

        f.Repair!.Note.Should().StartWith("Escaped 300000 line breaks, on lines 4, 5, 6,");
        clock.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(2));
    }
}
