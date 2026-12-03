using System.Text.RegularExpressions;
using AwesomeAssertions;
using IncidentManager.Application.Admin;
using Xunit;
using static IncidentManager.UnitTests.ComponentSourceScanner;

namespace IncidentManager.UnitTests;

/// <summary>
/// CAP-42: the token check an email template's editor runs as it's typed and Save runs before storing: tokens the email
/// doesn't fill and braces that aren't half of a token are named, with where they are, so "Show where" can select them.
/// </summary>
public sealed class EmailTemplateCheckTests
{
    private static readonly EmailTemplateDefinition Assignment = EmailTemplateCatalog.ById("assignment")!;

    private static IReadOnlyList<EmailTemplateProblem> Check(string subject, string body) =>
        EmailTemplateCheck.Check(Assignment, subject, body);

    [Fact]
    public void Every_built_in_template_passes_its_own_check()
    {
        foreach (var t in EmailTemplateCatalog.Templates)
            EmailTemplateCheck.Check(t, t.DefaultSubject, t.DefaultBodyHtml).Should().BeEmpty($"the built-in \"{t.Id}\" is saved as it is");
    }

    [Fact]
    public void Known_tokens_pass_in_any_case_and_with_spaces_inside_the_braces()
    {
        // The composer fills them so (its pattern allows spaces, and its token maps ignore case).
        Check("{{casenumber}} for {{ Assignee }}", "<p>{{CaseTitle}}</p>").Should().BeEmpty();
        EmailTemplateCheck.CountTokens("{{casenumber}} for {{ Assignee }}", "<p>{{CaseTitle}}</p>").Should().Be(3);
    }

    [Fact]
    public void A_token_the_email_doesnt_fill_is_named_where_it_is_with_the_nearest_known_one()
    {
        const string body = "<p>Hi {{Asignee}},</p>";
        var p = Check("Subject", body).Should().ContainSingle().Subject;

        p.Field.Should().Be(EmailTemplateField.Body);
        p.Index.Should().Be(body.IndexOf("{{", StringComparison.Ordinal));
        p.Text.Should().Be("{{Asignee}}");
        p.Message.Should().Contain("{{Asignee}}").And.Contain("doesn't fill").And.Contain("Did you mean {{Assignee}}?");
    }

    [Fact]
    public void A_token_nothing_is_near_gets_no_guess()
    {
        Check("{{Weather}}", "").Should().ContainSingle().Which.Message.Should().NotContain("Did you mean");
    }

    [Fact]
    public void A_token_from_another_email_is_unknown_here()
    {
        // ItemsList is the overdue reminder's; the assignment email has nothing to fill it with.
        Check("Subject", "{{ItemsList}}").Should().ContainSingle().Which.Text.Should().Be("{{ItemsList}}");
    }

    [Fact]
    public void A_brace_left_open_is_named_up_to_the_end_of_its_line()
    {
        const string body = "<p>Hi {{Assignee</p>\n<p>More</p>";
        var p = Check("Subject", body).Should().ContainSingle().Subject;

        p.Field.Should().Be(EmailTemplateField.Body);
        p.Index.Should().Be(6);
        p.Text.Should().Be("{{Assignee</p>");
        p.Message.Should().Contain("isn't closed");
    }

    [Fact]
    public void An_open_brace_before_another_token_is_named_and_the_token_after_it_still_read()
    {
        var problems = Check("{{CaseNumber and {{Rol}}", "");

        problems.Should().HaveCount(2);
        problems[0].Should().Match<EmailTemplateProblem>(p => p.Index == 0 && p.Text == "{{CaseNumber and" && p.Message.Contains("isn't closed"));
        problems[1].Should().Match<EmailTemplateProblem>(p => p.Index == 17 && p.Text == "{{Rol}}" && p.Message.Contains("Did you mean {{Role}}?"));
    }

    [Fact]
    public void A_closing_pair_with_nothing_open_is_named()
    {
        var p = Check("Case CaseNumber}} assigned", "").Should().ContainSingle().Subject;

        p.Field.Should().Be(EmailTemplateField.Subject);
        p.Index.Should().Be(15);
        p.Text.Should().Be("}}");
    }

    [Theory]
    [InlineData("{{}}", "empty")]
    [InlineData("{{Case Number}}", "isn't a token")]
    [InlineData("{{Case-Number}}", "isn't a token")]
    public void Braces_round_something_that_cant_be_a_name_are_named(string subject, string says)
    {
        var p = Check(subject, "").Should().ContainSingle().Subject;
        p.Text.Should().Be(subject);
        p.Message.Should().Contain(says);
    }

    [Fact]
    public void Single_braces_are_text_and_a_run_of_braces_is_read_as_the_composer_reads_it()
    {
        // HTML and CSS in a body use single braces; "{{{x}}}" is filled from its inner pair, leaving one brace each side.
        Check("Subject", "<style>p { margin: 0 }</style>{{{CaseTitle}}}").Should().BeEmpty();
        Check("Subject", "{{{Titel}}}").Should().ContainSingle().Which.Should()
            .Match<EmailTemplateProblem>(p => p.Index == 1 && p.Text == "{{Titel}}");
    }

    [Fact]
    public void The_subject_is_reported_before_the_body_each_in_the_order_written()
    {
        var problems = Check("{{A}} {{B}}", "{{C}}");

        problems.Select(p => (p.Field, p.Text)).Should().Equal(
            (EmailTemplateField.Subject, "{{A}}"), (EmailTemplateField.Subject, "{{B}}"), (EmailTemplateField.Body, "{{C}}"));
    }

    [Fact]
    public void A_blank_subject_or_body_has_nothing_to_check()
    {
        Check("", "").Should().BeEmpty();
        Check(null!, null!).Should().BeEmpty();
        EmailTemplateCheck.CountTokens(null, null).Should().Be(0);
    }

    [Fact]
    public void The_check_reads_tokens_with_the_composers_pattern()
    {
        // A token the check passes must be one the composer fills; the two patterns are kept the same.
        static string Pattern(string file) => Regex.Match(File.ReadAllText(file), @"GeneratedRegex\(@""(\\\{\\\{[^""]+)""\)\]\s*private static partial Regex TokenRegex").Groups[1].Value;
        var composer = Pattern(Path.Combine(RepoRoot(), "src", "IncidentManager.Infrastructure", "Notifications", "EmailComposer.cs"));
        var check = Pattern(Path.Combine(RepoRoot(), "src", "IncidentManager.Application", "Admin", "EmailTemplateCheck.cs"));

        composer.Should().NotBeEmpty();
        check.Should().Be(composer);
    }
}
