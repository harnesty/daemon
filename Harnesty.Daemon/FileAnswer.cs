using System.Buffers;
using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Harnesty.Daemon;

// EVERY CODE BUT `failed` MEANS THAT THE FILE IS AS IT WAS. `failed` on a write
// means that nobody knows, and the Workspace tells the caller to read the file.
// Removal of this results in a person who reads "refused" beside a file that
// changed.

/// <summary>One name of a page.</summary>
/// <param name="Name">The name.</param>
/// <param name="Size">The bytes of a file, or null for a folder.</param>
/// <param name="Changed">When it changed last.</param>
internal sealed record FileEntry(string Name, long? Size, DateTimeOffset Changed);

/// <summary>Writes the answer to one order.</summary>
internal static class FileAnswer
{
    /// <summary>Outside the shared folder, or nothing is shared.</summary>
    internal const string NotShared = "not-shared";

    /// <summary>The person gave no right to write.</summary>
    internal const string ReadOnly = "read-only";

    /// <summary>No such file or folder.</summary>
    internal const string NotFound = "not-found";

    /// <summary>Something else than a regular file.</summary>
    internal const string NotAFile = "not-a-file";

    /// <summary>Something else than a folder.</summary>
    internal const string NotAFolder = "not-a-folder";

    /// <summary>Not UTF-8 text.</summary>
    internal const string NotText = "not-text";

    /// <summary>A write of a new file finds one there.</summary>
    internal const string Exists = "exists";

    /// <summary>The file is not in the state the write replaces.</summary>
    internal const string Changed = "changed";

    /// <summary>The file or the content is over its limit.</summary>
    internal const string TooLarge = "too-large";

    /// <summary>The account may not, or the path meets a link, a dot name,
    /// a second hard link or another file system.</summary>
    internal const string Denied = "denied";

    /// <summary>The write would replace a program.</summary>
    internal const string Runnable = "runnable";

    /// <summary>The disk or the quota is full.</summary>
    internal const string NoSpace = "no-space";

    /// <summary>The order is past its seconds.</summary>
    internal const string Expired = "expired";

    /// <summary>The system lacks a call the file work needs.</summary>
    internal const string Unsupported = "unsupported";

    /// <summary>The write would change the line ends of a file.</summary>
    internal const string LineEnds = "line-ends";

    /// <summary>Every other end. On a write it does not say whether the file
    /// changed.</summary>
    internal const string Failed = "failed";

    /// <summary>The most bytes of one answer, below the 64 KiB of a frame. A
    /// longer frame ends the tunnel.</summary>
    internal const int Limit = 60 * 1024;

    // NAMES GO AS UTF-8 AND NOT AS \u ESCAPES, so a page of names in another
    // script holds as many as one in Latin letters.
    private static readonly JsonWriterOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>The refusal of <paramref name="order"/>.</summary>
    internal static byte[] Refused(string order, string code) => Write(order, false, writer => writer.WriteString("code", code));

    /// <summary>One part of a file.</summary>
    internal static byte[] Part(string order, ReadOnlyMemory<byte> content, string version, long size, long? next) =>
        Write(order, true, writer =>
        {
            writer.WriteBase64String("content", content.Span);
            writer.WriteString("version", version);
            writer.WriteNumber("size", size);
            if (next is { } position)
            {
                writer.WriteNumber("next", position);
            }
        });

    /// <summary>A file that was written.</summary>
    internal static byte[] Written(string order, string version, long size) => Write(order, true, writer =>
    {
        writer.WriteString("version", version);
        writer.WriteNumber("size", size);
    });

    /// <summary>The page of <paramref name="entries"/>, as many as
    /// <see cref="Limit"/> takes, with its last name where
    /// <paramref name="more"/> or an entry left over follows.</summary>
    internal static byte[] Page(string order, IReadOnlyList<FileEntry> entries, bool more)
    {
        // The rest of the message: its other members and one name as `next`,
        // each byte of which JSON can write as two.
        const int Rest = 1024;
        var (fitting, bytes) = (0, Rest);
        while (fitting < entries.Count)
        {
            bytes += Measure(entries[fitting]) + 1;
            if (bytes > Limit)
            {
                break;
            }
            fitting++;
        }
        return Write(order, true, writer =>
        {
            writer.WriteStartArray("entries");
            for (var at = 0; at < fitting; at++)
            {
                Entry(writer, entries[at]);
            }
            writer.WriteEndArray();
            if (fitting > 0 && (more || fitting < entries.Count))
            {
                writer.WriteString("next", entries[fitting - 1].Name);
            }
        });
    }

    private static int Measure(FileEntry entry)
    {
        using var writer = new Utf8JsonWriter(new ArrayBufferWriter<byte>(), Plain);
        Entry(writer, entry);
        return (int)(writer.BytesCommitted + writer.BytesPending);
    }

    private static void Entry(Utf8JsonWriter writer, FileEntry entry)
    {
        writer.WriteStartObject();
        writer.WriteString("name", entry.Name);
        writer.WriteString("kind", entry.Size is null ? "folder" : "file");
        if (entry.Size is { } size)
        {
            writer.WriteNumber("size", size);
        }
        writer.WriteString("changed", entry.Changed.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture));
        writer.WriteEndObject();
    }

    private static byte[] Write(string order, bool ok, Action<Utf8JsonWriter> members)
    {
        var text = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(text, Plain))
        {
            writer.WriteStartObject();
            writer.WriteString("kind", "file.answer");
            writer.WriteString("order", order);
            if (ok)
            {
                writer.WriteBoolean("ok", true);
            }
            members(writer);
            writer.WriteEndObject();
        }
        return text.WrittenSpan.ToArray();
    }
}
