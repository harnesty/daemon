using System.Runtime.CompilerServices;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE PIPE BETWEEN THE SUPERVISOR AND ITS PAYLOAD (ADR-0172, the daemon is a
// governed platform, decision 5; spec 0622, the health-promoted update,
// §2.6). The payload's standard input and standard output are its two halves,
// and each line is one JSON object. The payload ends when its input
// does, which is when the supervisor closes it or dies.
//
// EACH SIDE IGNORES A KIND IT DOES NOT KNOW. The supervisor updates last, so
// an old supervisor runs a newer payload, and after a revert a newer
// supervisor runs an older one. Removal of this results in an update nobody
// can promote.
//
// THE PIPE IS NO SECURITY BOUNDARY: both processes run as the one service
// account. Its bounds hold a payload that fails, never one that attacks.

/// <summary>One line of the pipe.</summary>
/// <param name="Kind">What the line says, a constant of
/// <see cref="PayloadPipe"/>.</param>
/// <param name="Name">The name of a log line or of an event.</param>
/// <param name="Value">The code or the identity of a log line, or a
/// state.</param>
/// <param name="Id">The number of a probe or of an errand and of its answer,
/// or a count.</param>
/// <param name="Size">The size in bytes of a file to fetch.</param>
internal sealed record PipeMessage(
    string Kind, string? Name = null, string? Value = null, long? Id = null, long? Size = null);

/// <summary>The kinds, the bound and the two halves of the pipe.</summary>
internal static class PayloadPipe
{
    /// <summary>Down: this computer enrolled.</summary>
    internal const string Enrolled = "enrolled";

    /// <summary>Down: the payload answers <see cref="Alive"/> with the same
    /// number.</summary>
    internal const string Probe = "probe";

    /// <summary>Down: an event of the supervisor that the payload's telemetry
    /// carries.</summary>
    internal const string Event = "event";

    /// <summary>Up: a line for the local log, which the supervisor alone
    /// writes.</summary>
    internal const string Log = "log";

    /// <summary>Up: the tunnel is <see cref="Open"/> or
    /// <see cref="Closed"/>.</summary>
    internal const string Tunnel = "tunnel";

    /// <summary>Up: the answer of a probe.</summary>
    internal const string Alive = "alive";

    /// <summary>Down, an errand: the payload sends <c>Value</c> as one frame
    /// of the tunnel, and answers with the host's message.</summary>
    internal const string Send = "send";

    /// <summary>Down, an errand: the payload downloads the release payload
    /// whose digest is <c>Name</c>, of <c>Size</c> bytes, to the file
    /// <c>Value</c>.</summary>
    internal const string Fetch = "fetch";

    /// <summary>Down, an errand: the payload runs the local command
    /// <c>Value</c>, a <see cref="PayloadCommand"/>, and answers with its
    /// reply.</summary>
    internal const string Command = "command";

    /// <summary>Up: the answer of an errand under its number. <c>Name</c> is
    /// the word of a failure, or absent.</summary>
    internal const string Answer = "answer";

    /// <summary>Up: <c>Id</c> orders run or data streams are open. An update
    /// waits for their end.</summary>
    internal const string Streams = "streams";

    /// <summary>The state of a tunnel that stands.</summary>
    internal const string Open = "open";

    /// <summary>The state of a tunnel that ended.</summary>
    internal const string Closed = "closed";

    /// <summary>The longest line, in bytes.</summary>
    internal const int LineLimit = 64 * 1024;

    /// <summary>Writes one message as one line.</summary>
    internal static async Task WriteAsync(Stream half, PipeMessage message, CancellationToken cancellationToken)
    {
        // JSON TEXT HOLDS NO RAW LINE BREAK, so the one written here ends the
        // line.
        var text = JsonSerializer.SerializeToUtf8Bytes(message, DaemonJson.Default.PipeMessage);
        var line = new byte[text.Length + 1];
        text.CopyTo(line, 0);
        line[^1] = (byte)'\n';
        await half.WriteAsync(line, cancellationToken);
        await half.FlushAsync(cancellationToken);
    }

    /// <summary>Each message of one half, until the half ends. A half that
    /// ends inside a line loses that line.</summary>
    /// <exception cref="InvalidDataException">A line is longer than
    /// <see cref="LineLimit"/>, or it is no message.</exception>
    internal static async IAsyncEnumerable<PipeMessage> ReadAsync(
        Stream half, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var held = new byte[LineLimit];
        var length = 0;
        while (true)
        {
            var read = await half.ReadAsync(held.AsMemory(length), cancellationToken);
            if (read == 0)
            {
                yield break;
            }
            length += read;
            var from = 0;
            while (held.AsSpan(from, length - from).IndexOf((byte)'\n') is var end and >= 0)
            {
                yield return Parse(held.AsSpan(from, end));
                from += end + 1;
            }
            held.AsSpan(from, length - from).CopyTo(held);
            length -= from;
            if (length == held.Length)
            {
                throw new InvalidDataException($"A line of the payload's pipe is at most {LineLimit} bytes.");
            }
        }
    }

    private static PipeMessage Parse(ReadOnlySpan<byte> line)
    {
        try
        {
            return JsonSerializer.Deserialize(line, DaemonJson.Default.PipeMessage) is { Kind.Length: > 0 } message
                ? message
                : throw new InvalidDataException("A line of the payload's pipe names no kind.");
        }
        catch (JsonException malformed)
        {
            throw new InvalidDataException("A line of the payload's pipe is no message.", malformed);
        }
    }
}
