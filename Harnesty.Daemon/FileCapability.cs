using System.Buffers;
using System.Collections.Concurrent;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE CAPABILITY `files`: an Agent lists, reads and writes text files in the one
// folder a person shared here. Each order runs in a child of its own, under the
// person's account (FileChild).
//
// THE COMPUTER DECIDES LAST. The folder, the account and the right to write come
// from this computer's record alone, and each order reads it again.
//
// NO LOG LINE HOLDS CONTENT OR THE REAL FOLDER. A line names the act, its
// outcome and the path below the root.

/// <summary>Runs one order in a child, see
/// <see cref="FileChild.RunAsync"/>.</summary>
internal delegate Task<FileChildEnd> RunFileChild(
    string account, FileChildInput input, TimeSpan deadline, CancellationToken ended);

/// <summary>Serves the file orders of the Workspace.</summary>
/// <param name="shares">The folder a person shared here.</param>
/// <param name="log">The local log.</param>
/// <param name="clock">The clock.</param>
/// <param name="run">Runs a child.</param>
internal sealed class FileCapability(LocalShares shares, LocalLog log, TimeProvider clock, RunFileChild run)
{
    /// <summary>The capability key.</summary>
    internal const string Key = "files";

    /// <summary>The order, whose body <see cref="FileOrder"/> reads.</summary>
    internal const string OrderName = "file.order";

    /// <summary>The message that tells the Workspace what is shared.</summary>
    internal const string ShareName = "file.share";

    // AN ORDER RUNS ONCE. Its identity is kept longer than any order is valid,
    // so the record stays small.
    private static readonly TimeSpan Remembered = TimeSpan.FromSeconds(4 * FileOrder.MostSeconds);

    private readonly ConcurrentDictionary<string, long> _served = new(StringComparer.Ordinal);

    private readonly ConcurrentDictionary<TaskCompletionSource, bool> _running = new();

    /// <summary>Runs a child of this very program.</summary>
    internal static Task<FileChildEnd> Child(
        string account, FileChildInput input, TimeSpan deadline, CancellationToken ended) =>
        FileChild.RunAsync(account, input, deadline, ended);

    /// <summary>The capability as the registry of this computer holds
    /// it.</summary>
    internal LocalCapability Capability => new(
        Key,
        _ => Task.FromResult(
            OperatingSystem.IsLinux() && shares.Read() is not null ? LocalCapabilities.Satisfied : LocalCapabilities.Declared),
        // THE CALLER CANCELS EACH USE FIRST, and a child ends with its use. So
        // this waits, and it ends nothing another payload started.
        token => Task.WhenAll(_running.Keys.Select(each => each.Task)).WaitAsync(token))
    {
        Orders = new Dictionary<string, LocalOrder>(StringComparer.Ordinal) { [OrderName] = ServeAsync },
        Announce = async (tunnel, token) =>
        {
            if (await TellAsync(tunnel, shares.Read(), token) is { } refused)
            {
                log.Write("share-report-refused", refused);
            }
        },
    };

    /// <summary>Tells the Workspace that <paramref name="share"/> stands, or
    /// that none does, and answers the code of a refusal or null.</summary>
    /// <exception cref="IOException">No tunnel stands.</exception>
    /// <exception cref="TimeoutException">No answer came in time.</exception>
    internal static async Task<string?> TellAsync(ITunnelAsk tunnel, StoredShare? share, CancellationToken cancellationToken)
    {
        var text = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(text, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            writer.WriteString("kind", ShareName);
            writer.WriteString("root", share?.Root ?? "");
            writer.WriteString("folder", share?.Folder ?? "");
            writer.WriteBoolean("write", share?.Write ?? false);
            writer.WriteEndObject();
        }
        return CredentialRenewal.Refusal(await tunnel.AskAsync(text.WrittenSpan.ToArray(), cancellationToken));
    }

    private async Task ServeAsync(JsonElement body, ITunnelAsk tunnel, CancellationToken ended)
    {
        var arrived = clock.GetTimestamp();
        if (FileOrder.Read(body) is not { } order)
        {
            log.Write("file-order-unread");
            return;
        }
        foreach (var (old, at) in _served)
        {
            if (clock.GetElapsedTime(at) > Remembered)
            {
                _served.TryRemove(old, out _);
            }
        }
        if (!_served.TryAdd(order.Order, arrived))
        {
            log.Write("file-order-repeated", order.Order);
            return;
        }
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _running[running] = true;
        byte[] answer;
        try
        {
            answer = await AnswerAsync(order, body, ended);
        }
        finally
        {
            _running.TryRemove(running, out _);
            running.SetResult();
        }
        // A TEARDOWN AND THE END OF THE TUNNEL leave nobody to answer.
        ended.ThrowIfCancellationRequested();
        await tunnel.AskAsync(answer, ended);
    }

    private async Task<byte[]> AnswerAsync(FileOrder order, JsonElement body, CancellationToken ended)
    {
        var share = shares.Read();
        if (share is null || order.Below(share.Root) is null)
        {
            return Refused(FileAnswer.NotShared, "");
        }
        var end = await run(
            share.Account,
            new FileChildInput(
                share.Folder, share.Mark, share.Root, share.Write, share.Key, Encoding.UTF8.GetBytes(body.GetRawText())),
            TimeSpan.FromSeconds(order.Seconds), ended);
        if (end.Outcome != FileChildOutcome.Answered || !IsAnswer(end.Answer, order.Order, out var code))
        {
            // THE ANSWER STATES NO CAUSE, so this line does, for the person at
            // this computer.
            log.Write("file-child-failed", end.Step ?? (end.Outcome == FileChildOutcome.Answered ? "answer-malformed" : end.Outcome.ToString()));
            // NOBODY KNOWS WHAT A WRITE DID that was cut off, and `failed` says
            // so. A read that was cut off changed nothing.
            return Refused(
                end.Outcome == FileChildOutcome.Late && order.Op != FileOp.Write ? FileAnswer.Expired : FileAnswer.Failed,
                " " + LogPath.Word(order.Path));
        }
        // AN `unshare` CAN END THE SHARE WHILE THE CHILD READS, also through
        // the other payload. Nothing read leaves after it.
        if (order.Op != FileOp.Write && shares.Read()?.Root != share.Root)
        {
            return Refused(FileAnswer.NotShared, "");
        }
        log.Write("file-order", $"{Word(order.Op)} {code ?? "done"} {LogPath.Word(order.Path)}");
        return end.Answer;

        byte[] Refused(string why, string path)
        {
            log.Write("file-order", $"{Word(order.Op)} {why}{path}");
            return FileAnswer.Refused(order.Order, why);
        }
    }

    /// <summary>Whether <paramref name="answer"/> is one whole answer to
    /// <paramref name="order"/>. The child runs as the person, so its bytes are
    /// read before they go on the tunnel: a frame in another form ends
    /// it.</summary>
    private static bool IsAnswer(byte[] answer, string order, out string? code)
    {
        code = null;
        if (answer.Length > FileAnswer.Limit)
        {
            return false;
        }
        try
        {
            using var document = JsonDocument.Parse(answer);
            var root = document.RootElement;
            code = Enrolment.Word(root, "code");
            return Enrolment.Word(root, "kind") == "file.answer" && Enrolment.Word(root, "order") == order
                && (code is null || code.All(letter => char.IsAsciiLetterLower(letter) || letter == '-'));
        }
        catch (Exception malformed) when (malformed is JsonException or InvalidOperationException)
        {
            return false;
        }
    }

    private static string Word(FileOp op) => op switch
    {
        FileOp.List => "list",
        FileOp.Read => "read",
        _ => "write",
    };
}
