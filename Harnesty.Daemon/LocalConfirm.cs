using System.Text.Json;

namespace Harnesty.Daemon;

// THE COMPUTER'S SIDE OF A TWO-SIDED ENABLE (spec 0621, the daemon capability
// registry and the two-sided enable, §2.3). The payload judges the account
// that runs the confirm command, which the supervisor read from the kernel, reads the precondition here, and only then
// sends the confirmation on the tunnel. Removal of this results in a kernel
// component that any local account can approve.
//
// ONLY AN `ok` THAT NAMES THIS CAPABILITY IS A SUCCESS, beside the number that
// the tunnel gives each ask. Removal of this results in a person who reads that
// a capability is on from a host that enabled another one. Every other end is a
// code. Nothing is queued: a confirmation that finds no tunnel is gone, and the
// person runs the command again.

/// <summary>Sends one frame on the daemon's tunnel.</summary>
internal interface ITunnelAsk
{
    /// <summary>Sends <paramref name="frame"/> and answers the host's message
    /// of the same kind.</summary>
    /// <exception cref="IOException">No tunnel stands, or it ended before the
    /// answer.</exception>
    /// <exception cref="TimeoutException">No answer came in time.</exception>
    Task<byte[]> AskAsync(byte[] frame, CancellationToken cancellationToken);
}

/// <summary>Judges and sends the confirmations of one daemon.</summary>
/// <param name="capabilities">The capabilities of this computer.</param>
/// <param name="confirmations">What a person confirmed here.</param>
/// <param name="tunnel">The tunnel.</param>
/// <param name="log">The local log.</param>
/// <param name="clock">The clock.</param>
/// <param name="passwd">Reads the system's account file.</param>
internal sealed class LocalConfirm(
    LocalCapabilities capabilities, LocalConfirmations confirmations, ITunnelAsk tunnel, LocalLog log, TimeProvider clock,
    Func<string>? passwd = null)
{
    /// <summary>The verb of the confirm command on the local channel.</summary>
    internal const string Verb = "confirm";

    /// <summary>The account is no local administrator.</summary>
    internal const string NotAdministrator = "daemon-capability-confirm-not-administrator";

    /// <summary>The precondition is not satisfied on this computer.</summary>
    internal const string PreconditionUnsatisfied = "daemon-capability-precondition-unsatisfied";

    /// <summary>This daemon holds no capability under the key.</summary>
    internal const string Unknown = "daemon-capability-unknown";

    /// <summary>The confirmation was not sent, because the daemon reached no
    /// Workspace.</summary>
    internal const string TunnelClosed = "daemon-tunnel-closed";

    /// <summary>The confirmation was sent, and no answer says what it did. It
    /// is no refusal: the capability may be on, and the daemon list of the
    /// Workspace shows it.</summary>
    internal const string OutcomeUnknown = "daemon-capability-confirm-outcome-unknown";

    /// <summary>The most refusal records of one minute. The local log holds
    /// each one past it.</summary>
    internal const int MostRecords = 10;

    /// <summary>The longest read of a precondition.</summary>
    internal static readonly TimeSpan ReadWait = TimeSpan.FromSeconds(30);

    /// <summary>The longest wait for a teardown that runs when the
    /// Workspace's <c>ok</c> arrives.</summary>
    private static readonly TimeSpan TeardownWait = TimeSpan.FromSeconds(30);

    private long? _minute;

    private int _records;

    /// <summary>Confirms the capability of <paramref name="request"/> for
    /// <paramref name="peer"/>. The local channel serves one request at a
    /// time, so no two confirmations run together.</summary>
    internal async Task<ChannelReply> ConfirmAsync(
        ChannelRequest request, LocalPeer peer, CancellationToken cancellationToken)
    {
        if (!LocalCapabilities.IsKey(request.Capability))
        {
            return Refused(Unknown);
        }
        var key = request.Capability!;
        var account = peer.Account(request.SudoAccount, (passwd ?? Passwd)());
        // THE ACCOUNT IS JUDGED FIRST, so another account learns nothing about
        // this computer.
        if (!peer.Administrator)
        {
            await RecordAsync(key, account, cancellationToken);
            return Refused(NotAdministrator);
        }
        if (capabilities.Find(key) is not { } capability)
        {
            return Refused(Unknown);
        }
        var state = await capability.Precondition(cancellationToken).WaitAsync(ReadWait, clock, cancellationToken);
        // THE WORKSPACE HEARS THE STATE FIRST, because it refuses a
        // confirmation on an older report of its own.
        if ((await AskAsync(ReportFrame(key, state), null, TunnelClosed, cancellationToken)).Code is { } unreported)
        {
            return Refused(state == LocalCapabilities.Satisfied ? unreported : PreconditionUnsatisfied);
        }
        if (state != LocalCapabilities.Satisfied)
        {
            return Refused(PreconditionUnsatisfied);
        }
        var answer =
            await AskAsync(Frame("capability.confirm", key, "account", account), key, OutcomeUnknown, cancellationToken);
        if (answer.Code is not (null or OutcomeUnknown))
        {
            return Refused(answer.Code);
        }
        // THE RECORD IS WRITTEN AFTER THE WORKSPACE'S `ok`, never before it,
        // so a refused or an unanswered confirmation leaves none for a later
        // enable to use. A record that does not write, that names another
        // Machine than this computer, or whose enable is over already, is no
        // success: the computer serves nothing, and the label tells the person
        // how to begin again.
        if (answer is not { Machine: { } machine, Enable: { } enable }
            || !await capabilities.RecordAsync(key, machine, enable, confirmations, TeardownWait, cancellationToken))
        {
            return Unanswered(key);
        }
        log.Write("capability-confirmed", key);
        try
        {
            await (capability.Announce?.Invoke(tunnel, cancellationToken) ?? Task.CompletedTask);
        }
        catch (Exception failure)
        {
            // THE CONFIRMATION STANDS, and the next open tells it again.
            log.Write("capability-announce-failed", key + " " + failure.GetType().Name);
        }
        return new ChannelReply(null, null, Capability: key);
    }

    private ChannelReply Unanswered(string key)
    {
        log.Write("capability-confirm-outcome-unknown", key);
        return new ChannelReply(null, OutcomeUnknown);
    }

    private ChannelReply Refused(string code)
    {
        log.Write("capability-confirm-refused", code);
        return new ChannelReply(null, code);
    }

    /// <summary>Sends the record of a refused account. The refusal stands
    /// whatever the tunnel answers.</summary>
    private async Task RecordAsync(string key, string account, CancellationToken cancellationToken)
    {
        if (_minute is not { } minute || clock.GetElapsedTime(minute) >= TimeSpan.FromMinutes(1))
        {
            _minute = clock.GetTimestamp();
            _records = 0;
        }
        if (++_records > MostRecords)
        {
            return;
        }
        if ((await AskAsync(Frame("capability.confirm.refuse", key, "account", account), null, TunnelClosed, cancellationToken)).Code is { } unsent)
        {
            log.Write("capability-refusal-unrecorded", unsent);
        }
    }

    /// <summary>No code where the Workspace answered <c>ok</c>, and named
    /// <paramref name="capability"/>, its enable and the Machine where one is
    /// stated. Its code where it refused, and <paramref name="unanswered"/> for
    /// every other end.</summary>
    private async Task<Answer> AskAsync(
        byte[] frame, string? capability, string unanswered, CancellationToken cancellationToken)
    {
        byte[] answer;
        try
        {
            answer = await tunnel.AskAsync(frame, cancellationToken);
        }
        // A CLOSE CAN COME AFTER THE FRAME WENT, so it states no refusal.
        catch (Exception failure) when (failure is IOException or TimeoutException or TunnelEndedException)
        {
            return new Answer(unanswered);
        }
        try
        {
            using var document = JsonDocument.Parse(answer);
            var root = document.RootElement;
            if (Enrolment.Word(root, "code") is { } refused)
            {
                return new Answer(refused);
            }
            var (machine, enable) = (Enrolment.Word(root, "machine"), LocalCapabilities.Instant(root, "enable"));
            return root.ValueKind == JsonValueKind.Object && root.TryGetProperty("ok", out var ok)
                && ok.ValueKind == JsonValueKind.True
                && (capability is null || (machine is not null && enable is not null && Enrolment.Word(root, "capability") == capability))
                ? new Answer(null, machine, enable)
                : new Answer(unanswered);
        }
        catch (Exception malformed) when (malformed is JsonException or InvalidOperationException)
        {
            return new Answer(unanswered);
        }
    }

    /// <summary>What the Workspace answered.</summary>
    /// <param name="Code">Why it is no success, or null.</param>
    /// <param name="Machine">The Machine of a confirmation.</param>
    /// <param name="Enable">The enable a confirmation completed.</param>
    private sealed record Answer(string? Code, string? Machine = null, DateTimeOffset? Enable = null);

    /// <summary>The message that reports <paramref name="state"/>, the
    /// precondition of <paramref name="key"/>.</summary>
    internal static byte[] ReportFrame(string key, string state) => Frame("capability.report", key, "precondition", state);

    private static byte[] Frame(string kind, string key, string member, string value)
    {
        using var text = new MemoryStream();
        using (var writer = new Utf8JsonWriter(text))
        {
            writer.WriteStartObject();
            writer.WriteString("kind", kind);
            writer.WriteString("capability", key);
            writer.WriteString(member, value);
            writer.WriteEndObject();
        }
        return text.ToArray();
    }

    private static string Passwd()
    {
        try
        {
            return OperatingSystem.IsWindows() ? "" : File.ReadAllText("/etc/passwd");
        }
        catch (Exception unread) when (unread is IOException or UnauthorizedAccessException)
        {
            return "";
        }
    }
}
