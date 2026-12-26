using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Harnesty.Daemon;

// ONE FILE ORDER AND ITS ANSWER, in the exact form both ends hold. An order
// with an unknown, a repeated or a missing member is no order, and nobody
// repairs it.
//
// NO PATH OF AN ORDER NAMES THIS COMPUTER'S FOLDER. It starts with the root,
// a word that `share` made, and this side alone puts the folder in its place.
// Removal of this results in a Workspace whose every member reads the folder's
// real path in a Mandate.

/// <summary>What an order asks.</summary>
internal enum FileOp
{
    /// <summary>One page of the names in a folder.</summary>
    List,

    /// <summary>One part of a file.</summary>
    Read,

    /// <summary>A new file, or the replacement of one state of a
    /// file.</summary>
    Write,
}

/// <summary>One file order.</summary>
/// <param name="Order">Its identity.</param>
/// <param name="Op">What it asks.</param>
/// <param name="Path">The path, which starts with the root.</param>
/// <param name="Seconds">How long it is valid from its arrival.</param>
/// <param name="After">The last name of the page before.</param>
/// <param name="Position">The first byte of the part.</param>
/// <param name="Content">The bytes to write.</param>
/// <param name="Replaces">The version the write replaces, or null for a new
/// file.</param>
internal sealed record FileOrder(
    string Order, FileOp Op, string Path, int Seconds, string? After, long Position, byte[]? Content, string? Replaces)
{
    /// <summary>The most bytes one write holds.</summary>
    internal const int WriteLimit = 256 * 1024;

    /// <summary>The longest time an order is valid, in seconds.</summary>
    internal const int MostSeconds = 60;

    /// <summary>The characters of a version.</summary>
    internal const int VersionLength = 43;

    private const string RootPrefix = "/shared-";

    private const int RootLength = 16;

    /// <summary>The order in <paramref name="body"/>, or null where it is
    /// none.</summary>
    internal static FileOrder? Read(JsonElement body)
    {
        if (body.ValueKind != JsonValueKind.Object)
        {
            return null;
        }
        var members = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var member in body.EnumerateObject())
        {
            if (!members.TryAdd(member.Name, member.Value))
            {
                return null;
            }
        }
        string? Text(string name) =>
            members.Remove(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        long? Number(string name) =>
            members.Remove(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number)
                ? number
                : null;

        try
        {
            var (order, word, path, seconds) = (Text("order"), Text("op"), Text("path"), Number("seconds"));
            if (!IsIdentity(order) || path is null || seconds is not (> 0 and <= MostSeconds))
            {
                return null;
            }
            var (op, after, position, content, replaces) = (FileOp.List, (string?)null, 0L, (byte[]?)null, (string?)null);
            switch (word)
            {
                case "list":
                    if (members.ContainsKey("after") && !IsName(after = Text("after")))
                    {
                        return null;
                    }
                    break;
                case "read":
                    if (Number("position") is not { } first || first < 0)
                    {
                        return null;
                    }
                    (op, position) = (FileOp.Read, first);
                    break;
                case "write":
                    if (!members.Remove("content", out var bytes) || bytes.ValueKind != JsonValueKind.String
                        || !bytes.TryGetBytesFromBase64(out content)
                        || (members.ContainsKey("replaces") && !IsVersion(replaces = Text("replaces"))))
                    {
                        return null;
                    }
                    op = FileOp.Write;
                    break;
                default:
                    return null;
            }
            return members.Count == 0
                ? new FileOrder(order!, op, path, (int)seconds.Value, after, position, content, replaces)
                : null;
        }
        catch (InvalidOperationException)
        {
            // A string that is no text, such as half of a surrogate pair.
            return null;
        }
    }

    /// <summary>
    /// The names below <paramref name="root"/> that <see cref="Path"/> states,
    /// none for the folder itself, or null where it lies outside the root or is
    /// not in the normal form. <b>The whole first name is compared</b>, and a
    /// form is checked and never repaired.
    /// </summary>
    internal IReadOnlyList<string>? Below(string root)
    {
        if (!IsRoot(root) || !Path.StartsWith(root, StringComparison.Ordinal))
        {
            return null;
        }
        if (Path.Length == root.Length)
        {
            return [];
        }
        var names = Path[root.Length] == '/' ? Path[(root.Length + 1)..].Split('/') : [];
        return names.Length > 0 && names.All(IsName) ? names : null;
    }

    private static readonly SearchValues<char> LowerHex = SearchValues.Create("0123456789abcdef");

    /// <summary>Whether <paramref name="root"/> has the form of a
    /// root.</summary>
    internal static bool IsRoot(string? root) =>
        root is { Length: RootLength } && root.StartsWith(RootPrefix, StringComparison.Ordinal)
        && root.AsSpan(RootPrefix.Length).IndexOfAnyExcept(LowerHex) < 0;

    /// <summary>A new root, from the system's random source.</summary>
    internal static string NewRoot() =>
        RootPrefix + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(4));

    /// <summary>Whether <paramref name="name"/> is one name of a path that an
    /// order can state. A list leaves out every other name, because no order
    /// could ask for it.</summary>
    internal static bool IsName(string? name)
    {
        if (name is not { Length: > 0 and <= 255 } || name is "." or "..")
        {
            return false;
        }
        for (var at = 0; at < name.Length; at++)
        {
            if (name[at] is '/' or '\\' || char.IsControl(name[at]))
            {
                return false;
            }
            if (char.IsSurrogate(name[at]) && (at + 1 >= name.Length || !char.IsSurrogatePair(name[at], name[++at])))
            {
                return false;
            }
        }
        return Encoding.UTF8.GetByteCount(name) <= 255;
    }

    /// <summary>
    /// Whether <paramref name="name"/> holds a character that no screen shows.
    /// The <c>[Text]</c> rule of the server refuses such a name, so no order
    /// names it. What that rule admits passes here.
    /// </summary>
    internal static bool HoldsHidden(string name)
    {
        foreach (var letter in name.EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(letter) is UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
                || (Rune.GetUnicodeCategory(letter) == UnicodeCategory.Format && !Shown(letter.Value)))
            {
                return true;
            }
        }
        return false;
    }

    // The format characters that TextAttribute.cs admits: the two joiners, and
    // those for which a screen shows a glyph.
    private static bool Shown(int value) =>
        value is 0x200C or 0x200D or (>= 0x0600 and <= 0x0605) or 0x06DD or 0x070F or 0x0890 or 0x0891 or 0x08E2
            or (>= 0xFFF9 and <= 0xFFFB) or 0x110BD or 0x110CD or (>= 0x13430 and <= 0x1343F);

    /// <summary>Whether <paramref name="order"/> has the form of an order's
    /// identity.</summary>
    internal static bool IsIdentity(string? order) =>
        order is { Length: 32 } && order.AsSpan().IndexOfAnyExcept(LowerHex) < 0;

    private static bool IsVersion(string? version) =>
        version is { Length: VersionLength }
        && version.All(letter => char.IsAsciiLetterOrDigit(letter) || letter is '-' or '_');
}
