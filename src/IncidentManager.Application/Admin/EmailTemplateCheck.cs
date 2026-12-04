using System.Text.RegularExpressions;

namespace IncidentManager.Application.Admin;

/// <summary>Which box of a template a problem is in.</summary>
public enum EmailTemplateField { Subject, Body }

/// <summary>
/// CAP-42: one thing wrong with a template's tokens: the box it's in, where (a character offset into that box's text),
/// the text there (so the page can select it), and what's wrong, in words.
/// </summary>
public sealed record EmailTemplateProblem(EmailTemplateField Field, int Index, string Text, string Message);

/// <summary>
/// CAP-42: the token check an email template's editor runs as it's typed, and that <see cref="EmailTemplateAdminService.SaveAsync"/>
/// runs before it stores a template. The composer fills <c>{{Name}}</c> (spaces inside the braces allowed, the name in
/// any case) from what the sender passes, and anything it doesn't know becomes nothing, so a typo went out as a gap and
/// a brace left open went out as written. This names both: a token the template doesn't offer, and a <c>{{</c> or
/// <c>}}</c> that isn't half of a token.
/// </summary>
public static partial class EmailTemplateCheck
{
    /// <summary>The problems in a template's subject and body, subject first, each in the order it's written.</summary>
    public static IReadOnlyList<EmailTemplateProblem> Check(EmailTemplateDefinition def, string? subject, string? body)
    {
        ArgumentNullException.ThrowIfNull(def);
        var known = new HashSet<string>(def.Tokens.Select(t => t.Name), StringComparer.OrdinalIgnoreCase);
        var problems = new List<EmailTemplateProblem>();
        Scan(EmailTemplateField.Subject, subject ?? "", known, def.Tokens, problems);
        Scan(EmailTemplateField.Body, body ?? "", known, def.Tokens, problems);
        return problems;
    }

    /// <summary>How many tokens the subject and body use (each place one is written), known or not.</summary>
    public static int CountTokens(string? subject, string? body) =>
        TokenRegex().Count(subject ?? "") + TokenRegex().Count(body ?? "");

    private static void Scan(EmailTemplateField field, string text, HashSet<string> known, IReadOnlyList<EmailToken> offered,
        List<EmailTemplateProblem> problems)
    {
        var box = field == EmailTemplateField.Subject ? "subject" : "body";
        var i = 0;
        while (i < text.Length)
        {
            var open = text.IndexOf("{{", i, StringComparison.Ordinal);
            var close = text.IndexOf("}}", i, StringComparison.Ordinal);
            if (open < 0 && close < 0) break;

            // A "}}" before any "{{": nothing opened it.
            if (close >= 0 && (open < 0 || close < open))
            {
                problems.Add(new(field, close, "}}", "The " + box + " has a }} with no {{ before it."));
                i = close + 2;
                continue;
            }

            // A run of braces ("{{{") is read from its last pair, as the composer reads it.
            while (open + 2 < text.Length && text[open + 2] == '{') open++;
            var end = text.IndexOf("}}", open + 2, StringComparison.Ordinal);
            var nextOpen = text.IndexOf("{{", open + 2, StringComparison.Ordinal);
            if (end < 0 || (nextOpen >= 0 && nextOpen < end))
            {
                var lineEnd = text.IndexOf('\n', open);
                var stop = Math.Min(Math.Min(nextOpen < 0 ? text.Length : nextOpen, lineEnd < 0 ? text.Length : lineEnd), open + 30);
                var shown = text[open..stop].TrimEnd();
                problems.Add(new(field, open, shown, "The " + box + " has a {{ that isn't closed: \"" + shown + "\" needs }} after the token's name."));
                i = open + 2;
                continue;
            }

            var token = text[open..(end + 2)];
            var name = token[2..^2].Trim();
            if (name.Length == 0)
                problems.Add(new(field, open, token, "The " + box + " has an empty " + token + ": put a token's name between the braces."));
            else if (!NameRegex().IsMatch(name))
                problems.Add(new(field, open, token, "The " + box + " has " + token + ", which isn't a token: a name is letters, digits and _ only."));
            else if (!known.Contains(name))
                problems.Add(new(field, open, token, "The " + box + " uses {{" + name + "}}, which this email doesn't fill." + Suggest(name, offered)));
            i = end + 2;
        }
    }

    // " Did you mean {{X}}?" for the offered token nearest a misspelt one, when one is near enough.
    private static string Suggest(string name, IReadOnlyList<EmailToken> offered)
    {
        var best = offered
            .Select(t => (t.Name, Distance: Distance(name.ToLowerInvariant(), t.Name.ToLowerInvariant())))
            .OrderBy(t => t.Distance).FirstOrDefault();
        return best.Name is not null && best.Distance <= Math.Clamp(name.Length / 3, 1, 3) ? " Did you mean {{" + best.Name + "}}?" : "";
    }

    private static int Distance(string a, string b)
    {
        var prev = new int[b.Length + 1];
        var cur = new int[b.Length + 1];
        for (var j = 0; j <= b.Length; j++) prev[j] = j;
        for (var i = 1; i <= a.Length; i++)
        {
            cur[0] = i;
            for (var j = 1; j <= b.Length; j++)
                cur[j] = Math.Min(Math.Min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
            (prev, cur) = (cur, prev);
        }
        return prev[b.Length];
    }

    // The composer's pattern (EmailComposer.TokenRegex).
    [GeneratedRegex(@"\{\{\s*([A-Za-z0-9_]+)\s*\}\}")]
    private static partial Regex TokenRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_]+$")]
    private static partial Regex NameRegex();
}
