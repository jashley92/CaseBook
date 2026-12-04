using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using IncidentManager.Application.Common;

namespace IncidentManager.Application.Import;

/// <summary>
/// CAP-41: why a pasted document isn't valid JSON, and where. <see cref="Index"/> and <see cref="Length"/> are in the text
/// as pasted (a code fence or a line of chat before the object included), and <see cref="Line"/> and
/// <see cref="Column"/> count characters from 1, not the parser's UTF-8 bytes. <see cref="Before"/>, <see cref="Marked"/>
/// and <see cref="After"/> are the line around the trouble, split at it for showing it marked. When the trouble is
/// something CaseBook can put right with certainty, <see cref="Repair"/> says how.
/// </summary>
public sealed record PastedJsonFault(
    string Message,
    int Index,
    int Length,
    int Line,
    int Column,
    string Before,
    string Marked,
    string After,
    PastedJsonRepair? Repair = null);

/// <summary>
/// CAP-41: a pasted document put right: the whole <see cref="Text"/> (it parses), the <see cref="Note"/> that says what
/// changed, and the <see cref="Label"/> of the button that applies it.
/// </summary>
public sealed record PastedJsonRepair(string Text, string Note, string Label);

/// <summary>
/// CAP-41: finds the JSON object in a pasted document and, when it doesn't parse, says where and why in words an analyst
/// can act on. An AI tool's answer may come in a Markdown code fence or after a line of chat, so the object is read from
/// the first line that starts with <c>{</c> to its last <c>}</c>. For the faults CaseBook can be sure of (a quote mark
/// inside a text that wasn't written <c>\"</c>, which ends the text early; a line break, tab or stray backslash written
/// raw inside a text; curly quote marks round a name or text) it offers a repair, but only when the repaired document
/// parses.
/// </summary>
public static class PastedJson
{
    internal static readonly JsonDocumentOptions Options = new() { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip };

    // How much of the line either side of the trouble is shown.
    private const int Around = 50;

    /// <summary>What the repair changed at a place.</summary>
    internal enum Change { Quote, Break, Tab, Control, Backslash, Curly }

    // Each change: how it's counted in words, and why it was trouble. In the enum's order.
    private static readonly (Change Kind, string One, string Many, string Why)[] Changes =
    [
        (Change.Quote, "quote mark", "quote marks", "a quote mark inside a text ends the text early; inside a JSON text it must be written \\\""),
        (Change.Break, "line break", "line breaks", "a line break inside a text; inside a JSON text it must be written \\n"),
        (Change.Tab, "tab", "tabs", "a tab inside a text; inside a JSON text it must be written \\t"),
        (Change.Control, "control character", "control characters", "a control character inside a text; inside a JSON text it must be escaped"),
        (Change.Backslash, "backslash", "backslashes", "a backslash inside a text starts an escape; a backslash itself must be written \\\\ (as in C:\\\\Windows)"),
        (Change.Curly, "curly quote mark", "curly quote marks", "a curly quote mark can't stand in for JSON's straight \" round a name or text"),
    ];

    /// <summary>
    /// Where the JSON object is in a pasted document: from the first <c>{</c> that starts a line (after any spaces) to
    /// just past the last <c>}</c> (or the end, when it's cut off). (-1, -1) when no line starts with <c>{</c>, so the text
    /// is something else (an indicator CSV).
    /// </summary>
    public static (int Start, int End) Find(string text)
    {
        var start = -1;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '{') { start = i; break; }
            if (c is ' ' or '\t' or '\r' or '\uFEFF') continue;
            var nl = text.IndexOf('\n', i);
            if (nl < 0) break;
            i = nl;
        }
        if (start < 0) return (-1, -1);
        var end = text.LastIndexOf('}');
        return (start, end > start ? end + 1 : text.Length);
    }

    /// <summary>
    /// The fault for a document whose object (<paramref name="pasted"/> from <paramref name="start"/> to
    /// <paramref name="end"/>) the reader refused with <paramref name="ex"/>, placed in the text as pasted.
    /// </summary>
    public static PastedJsonFault Diagnose(string pasted, int start, int end, JsonException ex)
    {
        var body = pasted[start..end];
        var at = start + CharIndex(body, (int)(ex.LineNumber ?? 0), (int)(ex.BytePositionInLine ?? 0));

        // Valid JSON the case-import format can't read (a number where text goes, a time that isn't one): its shape, not
        // its syntax, so nothing to repair.
        if (Parses(body))
            return Fault(pasted, at, at < pasted.Length ? 1 : 0, "This doesn't fit the case-import format.", Shape(ex));

        // Things written raw inside a text, or curly quote marks for straight ones: if putting them right makes it parse,
        // that was the trouble.
        var (fixedBody, changes) = Repair(body);
        if (changes.Count > 0 && Parses(fixedBody))
            return Repaired(pasted, start, end, at, fixedBody, changes);

        var here = at < pasted.Length ? pasted[at] : '\0';
        if (here is '\u201C' or '\u201D' or '\u2018' or '\u2019')
            return Invalid(pasted, at, 1, Why(Change.Curly) + ".");
        var slash = here == '\\' ? at : at > start && pasted[at - 1] == '\\' ? at - 1 : -1;
        if (slash >= 0)
            return Invalid(pasted, slash, 1, Why(Change.Backslash) + ".");
        if (at > start && at < end && Parses(pasted[start..at]))
            return Invalid(pasted, at, 1,
                "the JSON object has already ended here, so this is extra: a closing bracket too many, or a second document pasted after the first. Paste just one object.");
        if (at >= end)
        {
            // Marked on its last character, not on the space or line break after it.
            var last = end - 1;
            while (last > start && char.IsWhiteSpace(pasted[last])) last--;
            return Invalid(pasted, last, 1,
                "the document stops before its JSON is finished. Check it was pasted whole, or run the prompt again.");
        }
        return Invalid(pasted, at, at < pasted.Length ? 1 : 0, Reason(ex.Message));
    }

    // The fault for a document the repair puts right: the change nearest before where the reader stopped, said in words,
    // with what the repair does to the rest.
    private static PastedJsonFault Repaired(string pasted, int start, int end, int at, string fixedBody, List<(int At, Change Kind)> changes)
    {
        var first = changes.LastOrDefault(c => start + c.At <= at, changes[0]);
        var counts = changes.CountBy(c => c.Kind).ToDictionary();
        var curly = counts.ContainsKey(Change.Curly);
        var (verb, done, label) =
            curly ? (counts.Count == 1 ? ("straighten", "Straightened", "Straighten the quotes") : ("fix", "Fixed", "Fix the document"))
            : counts.Count == 1 && counts.ContainsKey(Change.Quote) ? ("escape", "Escaped", "Fix the quotes")
            : ("escape", "Escaped", "Fix the escaping");
        var counted = List(Changes.Where(k => counts.ContainsKey(k.Kind)).Select(k => Plural.Of(counts[k.Kind], k.One, k.Many)).ToList());
        var offer = $"CaseBook can {verb} {(changes.Count == 1 ? "it" : $"all {counted}")} for you.";
        // The changes are in order, so their lines are counted in one pass, not each from the start (which was quadratic).
        List<int> lines = [];
        var (line, from) = (LineOf(pasted, start), start);
        foreach (var c in changes)
        {
            line += pasted.AsSpan(from, start + c.At - from).Count('\n');
            from = start + c.At;
            if (lines.Count == 0 || lines[^1] != line) lines.Add(line);
        }
        var note = $"{done} {counted}, on {(lines.Count == 1 ? "line" : "lines")} {string.Join(", ", lines)}. Check the preview before you apply it.";
        return Invalid(pasted, start + first.At, 1, $"{Why(first.Kind)}. {offer}") with
        {
            Repair = new(pasted[..start] + fixedBody + pasted[end..], note, label),
        };
    }

    // "a", "a and b", "a, b and c".
    private static string List(IReadOnlyList<string> items) => items.Count switch
    {
        0 => "",
        1 => items[0],
        _ => string.Join(", ", items.Take(items.Count - 1)) + " and " + items[^1],
    };

    // The line, from 1, that a place in the text is on.
    private static int LineOf(string text, int index) => 1 + text.AsSpan(0, index).Count('\n');

    // Why a change was trouble, from its row in Changes (listed in the enum's order).
    private static string Why(Change kind) => Changes[(int)kind].Why;

    private static PastedJsonFault Invalid(string pasted, int index, int length, string why) =>
        Fault(pasted, index, length, "This isn't valid JSON.", why);

    private static PastedJsonFault Fault(string pasted, int index, int length, string what, string why)
    {
        index = Math.Clamp(index, 0, Math.Max(0, pasted.Length - 1));
        length = Math.Max(0, Math.Min(length, pasted.Length - index));
        var lineStart = index == 0 ? 0 : pasted.LastIndexOf('\n', index - 1) + 1;
        var lineEnd = pasted.IndexOf('\n', index + length);
        if (lineEnd < 0) lineEnd = pasted.Length;
        var line = LineOf(pasted, lineStart);
        var column = index - lineStart + 1;
        var from = Math.Max(lineStart, index - Around);
        var to = Math.Min(lineEnd, index + length + Around);
        var before = (from > lineStart ? "…" : "") + pasted[from..index].TrimStart();
        var after = pasted[(index + length)..Math.Max(index + length, to)].TrimEnd('\r') + (to < lineEnd ? "…" : "");
        return new($"{what} Line {line}, character {column}: {why}", index, length, line, column,
            before, pasted.Substring(index, length), after);
    }

    // Why the case-import format couldn't read a value in valid JSON.
    private static string Shape(JsonException ex)
    {
        if (ex.Message.StartsWith("The JSON value could not be converted", StringComparison.Ordinal) || ex.Message.Contains(" Path:", StringComparison.Ordinal))
            return $"the value at {ex.Path ?? "this place"} isn't the kind this field takes (text, a number, true or false, or a list). See the sample or the schema.";
        return ex.Message;   // the format's own words (a time that isn't ISO 8601)
    }

    // The .NET reader's reason, in an analyst's words where it's a common one; otherwise its own, without the path.
    private static string Reason(string message)
    {
        if (message.Contains("is invalid after a value", StringComparison.Ordinal) || message.Contains("Expected either ','", StringComparison.Ordinal))
            return "something follows a value where a comma or a closing bracket should be. Is a comma missing, or a quote mark unescaped?";
        if (message.Contains("invalid start of a property name", StringComparison.Ordinal))
            return "a name here should be in double quotes, as in \"summary\".";
        if (message.Contains("invalid start of a value", StringComparison.Ordinal))
            return "this isn't a JSON value: text needs double quotes round it, and true, false and null are written in lower case.";
        if (message.Contains("is invalid within a JSON string", StringComparison.Ordinal))
            return "a character that must be escaped is written raw inside a text.";
        var cut = message.IndexOf(" Path:", StringComparison.Ordinal);
        if (cut < 0) cut = message.IndexOf(" LineNumber:", StringComparison.Ordinal);
        return (cut < 0 ? message : message[..cut]).Trim();
    }

    // The character index of a reader position: its line (from 0, counting \n) and its UTF-8 byte in that line.
    private static int CharIndex(string body, int line, int bytePosition)
    {
        var i = 0;
        for (var l = 0; l < line && i < body.Length; l++)
        {
            var nl = body.IndexOf('\n', i);
            if (nl < 0) return body.Length;
            i = nl + 1;
        }
        var bytes = 0;
        while (i < body.Length && bytes < bytePosition)
        {
            var width = char.IsHighSurrogate(body[i]) && i + 1 < body.Length ? 2 : 1;
            bytes += Encoding.UTF8.GetByteCount(body.AsSpan(i, width));
            i += width;
        }
        return i;
    }

    private static bool Parses(string json)
    {
        try { using var _ = JsonDocument.Parse(json, Options); return true; }
        catch (JsonException) { return false; }
    }

    /// <summary>
    /// The JSON with what's written raw inside its texts escaped (quote marks, line breaks, tabs and other control
    /// characters, and backslashes that don't start an escape) and curly quote marks used round a name or text
    /// straightened, and where each change was, in order. A quote mark inside a text ends it only when what follows can
    /// follow a string: a comma or colon then something that starts a JSON value or name, a closing bracket, another
    /// string, or the end. Any other quote mark is part of the text. In a text with a backslash that starts no escape (a
    /// Windows path), every backslash but those before a quote mark or another backslash is taken as itself, so
    /// <c>C:\path\to</c> keeps its <c>\t</c>.
    /// </summary>
    internal static (string Json, List<(int At, Change Kind)> Changes) Repair(string json)
    {
        var sb = new StringBuilder(json.Length + 16);
        List<(int, Change)> changes = [];
        var inString = false;
        var curlyOpened = false;
        var literalBackslashes = false;
        // Where the last look ahead that found no backslash starting no escape stopped: an escape before it needs no new
        // look, so a text of many escapes is scanned once rather than once per escape (which was quadratic).
        var clearTo = -1;
        for (var i = 0; i < json.Length; i++)
        {
            var c = json[i];
            if (!inString)
            {
                if (c is '"' or '\u201C' or '\u201D')
                {
                    inString = true;
                    curlyOpened = c != '"';
                    literalBackslashes = false;
                    clearTo = -1;
                    sb.Append('"');
                    if (curlyOpened) changes.Add((i, Change.Curly));
                    continue;
                }
                sb.Append(c);
                continue;
            }
            switch (c)
            {
                case '\\':
                    var n = i + 1 < json.Length ? json[i + 1] : '\0';
                    // A quote mark or backslash escaped is kept whatever the text; another escape only in a text that has no
                    // backslash starting no escape.
                    if (n is '"' or '\\' || (IsEscape(json, i) && !literalBackslashes && (i + 2 <= clearTo || !StartsNoEscapeAhead(json, i + 2, out clearTo))))
                    {
                        sb.Append(c).Append(n); i++;
                    }
                    else
                    {
                        literalBackslashes = true;
                        sb.Append("\\\\"); changes.Add((i, Change.Backslash));
                    }
                    break;
                case '\n':
                    sb.Append("\\n"); changes.Add((i, Change.Break));
                    break;
                case '\r':
                    sb.Append("\\r");
                    if (i + 1 >= json.Length || json[i + 1] != '\n') changes.Add((i, Change.Break));
                    break;
                case '\t':
                    sb.Append("\\t"); changes.Add((i, Change.Tab));
                    break;
                case < ' ':
                    sb.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:x4}"); changes.Add((i, Change.Control));
                    break;
                case '"' when Closes(json, i + 1):
                    inString = false; sb.Append(c);
                    break;
                case '\u201C' or '\u201D' when curlyOpened && Closes(json, i + 1):
                    inString = false; sb.Append('"'); changes.Add((i, Change.Curly));
                    break;
                case '"':
                    sb.Append("\\\""); changes.Add((i, Change.Quote));
                    break;
                default:
                    sb.Append(c);
                    break;
            }
        }
        return (sb.ToString(), changes);
    }

    // Whether the backslash at i starts a JSON escape.
    private static bool IsEscape(string json, int i)
    {
        var n = i + 1 < json.Length ? json[i + 1] : '\0';
        return n is '"' or '\\' or '/' or 'b' or 'f' or 'n' or 'r' or 't'
            || (n == 'u' && i + 6 <= json.Length && !json.AsSpan(i + 2, 4).ContainsAnyExcept(HexDigits));
    }

    private static readonly SearchValues<char> HexDigits = SearchValues.Create("0123456789abcdefABCDEF");

    // Whether, later in the same text (up to a quote mark that isn't escaped, or a line's end), a backslash starts no escape;
    // when none does, stop is where the look ended.
    private static bool StartsNoEscapeAhead(string json, int i, out int stop)
    {
        stop = -1;
        for (; i < json.Length && json[i] is not ('"' or '\n'); i++)
        {
            if (json[i] != '\\') continue;
            if (!IsEscape(json, i)) return true;
            i++;
        }
        stop = i;
        return false;
    }

    // Whether what follows a quote mark (from i) is what can follow the end of a string.
    private static bool Closes(string json, int i)
    {
        var k = Skip(json, i);
        if (k >= json.Length) return true;
        switch (json[k])
        {
            case '}' or ']' or '"':
                return true;
            case ',' or ':':
                var v = Skip(json, k + 1);
                if (v >= json.Length) return true;
                var rest = json.AsSpan(v);
                return rest[0] is '"' or '{' or '[' or '-' or '}' or ']' or '\u201C' or '\u201D' || char.IsAsciiDigit(rest[0])
                    || rest.StartsWith("true") || rest.StartsWith("false") || rest.StartsWith("null");
            default:
                return false;
        }
    }

    private static int Skip(string json, int i)
    {
        while (i < json.Length && json[i] is ' ' or '\t' or '\r' or '\n') i++;
        return i;
    }
}
