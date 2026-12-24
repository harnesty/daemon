using System.Globalization;
using System.Text;

namespace Harnesty.Daemon;

// A PATH IN A LINE OF THE LOCAL LOG. The supervisor takes a log line of words
// alone (PayloadProcess.Hear), so a path crosses the pipe as ONE word, and the
// log writes it so that a person recognises the name. Removal of this results
// in a file access that the log of this computer never shows.
//
// A SUPERVISOR THAT IS OLDER THAN ITS PAYLOAD writes the word as it is, so the
// letters, the digits, the dot and the hyphen stand for themselves.

/// <summary>The form of a path on the pipe and in the log.</summary>
internal static class LogPath
{
    /// <summary>The start of the word of a whole path.</summary>
    private const string Whole = "_.";

    /// <summary>The start of the word of a path whose start is cut.</summary>
    private const string Cut = "_-";

    private static readonly UTF8Encoding Strict = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>The one word of <paramref name="path"/>. A path that is too
    /// long loses its start, because its end holds the name of the
    /// file.</summary>
    internal static string Word(string path)
    {
        var room = Enrolment.WordLimit - Whole.Length;
        var parts = new Stack<string>();
        var rest = path.AsSpan();
        while (!rest.IsEmpty)
        {
            Rune.DecodeLastFromUtf16(rest, out var rune, out var length);
            var part = Part(rune);
            if (part.Length > room)
            {
                break;
            }
            room -= part.Length;
            parts.Push(part);
            rest = rest[..^length];
        }
        return (rest.IsEmpty ? Whole : Cut) + string.Concat(parts);
    }

    /// <summary>The value of the log line <paramref name="name"/> with each path
    /// in it as a person reads it, between quotes. Every other word stays as it
    /// is, and so does each line that holds no path.</summary>
    internal static string Show(string name, string value) => name is "file-order" or "shared" or "share-not-taken-back"
        ? string.Join(' ', value.Split(' ').Select(word => Path(word) ?? word))
        : value;

    private static string Part(Rune rune)
    {
        if (rune.IsAscii && ((char)rune.Value is '.' or '-' || char.IsAsciiLetterOrDigit((char)rune.Value)))
        {
            return rune.ToString();
        }
        Span<byte> bytes = stackalloc byte[4];
        var text = new StringBuilder();
        foreach (var one in bytes[..rune.EncodeToUtf8(bytes)])
        {
            text.Append('_').Append(one.ToString("x2", CultureInfo.InvariantCulture));
        }
        return text.ToString();
    }

    private static string? Path(string word)
    {
        var cut = word.StartsWith(Cut, StringComparison.Ordinal);
        if (!cut && !word.StartsWith(Whole, StringComparison.Ordinal))
        {
            return null;
        }
        var bytes = new List<byte>();
        for (var at = Whole.Length; at < word.Length; at++)
        {
            if (word[at] != '_')
            {
                bytes.Add((byte)word[at]);
                continue;
            }
            if (at + 2 >= word.Length
                || !byte.TryParse(word.AsSpan(at + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var one))
            {
                return null;
            }
            bytes.Add(one);
            at += 2;
        }
        string path;
        try
        {
            path = Strict.GetString([.. bytes]);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
        // A NAME IS NEVER THE LOG'S OWN TEXT. A line break, a quote or a sign
        // that turns the direction of the text stands as its number, so no
        // file name forges a line or hides its end.
        var shown = new StringBuilder("\"").Append(cut ? "…" : "");
        foreach (var rune in path.EnumerateRunes())
        {
            var plain = rune.Value is ' '
                || !(rune.Value is '"' or '\\' || Rune.IsControl(rune) || Rune.IsWhiteSpace(rune)
                    || Rune.GetUnicodeCategory(rune) == UnicodeCategory.Format
                    // These print as nothing (Hangul fillers, the empty Braille cell).
                    || rune.Value is 0x115f or 0x1160 or 0x2800 or 0x3164 or 0xffa0);
            shown.Append(plain ? rune.ToString() : $"\\u{{{rune.Value.ToString("x", CultureInfo.InvariantCulture)}}}");
        }
        return shown.Append('"').ToString();
    }
}
