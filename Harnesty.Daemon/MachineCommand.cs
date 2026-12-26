using System.Net.Sockets;

namespace Harnesty.Daemon;

// THE THREE LOCAL COMMANDS ABOUT THE MACHINE (spec 0628, the supervisor renews
// its credential, §2.3; ADR-0172, the daemon is a governed platform, decision
// 2). `status` reads the state of the credential, `resume` clears a stop, and
// `forget` removes the Machine from this computer.
//
// A PROGRAM READS STANDARD OUTPUT, AND A PERSON THE TERMINAL. Standard output
// holds one JSON object with codes and no prose (ADR-0060, codes, not prose).
// Where standard error is a terminal, it takes the same answer in words, from
// `content/backend/daemon/`.
//
// THE RIGHT IS THE CHANNEL'S. The system lets the service account and an
// administrator open it, and no other account, as for `enrol`.

/// <summary>The streams of one command.</summary>
/// <param name="Output">Standard output.</param>
/// <param name="Words">The terminal of the person, or null where standard error
/// is none.</param>
/// <param name="Answer">Reads one line of the person, or null where standard
/// input is no terminal.</param>
internal sealed record CommandStreams(TextWriter Output, TextWriter? Words, Func<string?>? Answer)
{
    /// <summary>The streams of this process.</summary>
    internal static CommandStreams Process() => new(
        Console.Out, Console.IsErrorRedirected ? null : Console.Error, Console.IsInputRedirected ? null : Console.ReadLine);
}

/// <summary>Runs <c>status</c>, <c>resume</c> and <c>forget</c>.</summary>
internal static class MachineCommand
{
    /// <summary>The verb that reads the state.</summary>
    internal const string Status = "status";

    /// <summary>The verb that clears a stop.</summary>
    internal const string Resume = "resume";

    /// <summary>The verb that removes the Machine from this computer.</summary>
    internal const string Forget = "forget";

    /// <summary>The option of <see cref="Forget"/> that takes the place of the
    /// question.</summary>
    internal const string Yes = "--yes";

    /// <summary>The key of the sentence that names the version.</summary>
    internal const string VersionWords = "status.version";

    /// <summary>What stands before each state of the tunnel in the
    /// words.</summary>
    internal const string TunnelWords = "tunnel.";

    /// <summary>The code of a tunnel open that the host refuses while it takes
    /// no Machine.</summary>
    internal const string ConnectionsPaused = "errors.daemon.connections-paused";

    /// <summary>The words of <see cref="ConnectionsPaused"/>. Removal of this
    /// results in a person who looks for the cause in their own
    /// firewall.</summary>
    internal const string PausedWords = TunnelWords + "paused";

    /// <summary>The state of a reply whose stop is cleared.</summary>
    internal const string Resumed = "resumed";

    /// <summary>The command line holds a word the command does not
    /// take.</summary>
    internal const string InputInvalid = "daemon-command-input-invalid";

    /// <summary>This account cannot open the local channel.</summary>
    internal const string NotAllowed = "daemon-command-not-allowed";

    /// <summary>Nobody answered the question of <see cref="Forget"/>, because
    /// standard input is no terminal, and the command line holds no
    /// <see cref="Yes"/>.</summary>
    internal const string ConfirmationRequired = "daemon-forget-confirmation-required";

    /// <summary>The words of a removed Machine whose file did not read, so
    /// this computer knows neither its identity nor its Workspace.</summary>
    internal const string ForgottenUnread = "state.forgotten-unread";

    /// <summary>The words of a Machine that the Workspace revoked before this
    /// computer forgot it.</summary>
    internal const string ForgottenRevoked = "state.forgotten-revoked";

    /// <summary>The words of a Machine whose own fresh assertion the Workspace
    /// refused for its age. A wrong clock causes it, and so does a sleep between the
    /// signature and the request, so the words claim no certainty.</summary>
    internal const string ClockDoubt = "state.retrying-clock";

    /// <summary>The person did not confirm.</summary>
    internal const string Declined = "daemon-forget-declined";

    /// <summary>Runs <paramref name="verb"/> and answers its exit code, one of
    /// <see cref="EnrolCommand"/>.</summary>
    /// <param name="paths">The daemon's paths.</param>
    /// <param name="verb">The command.</param>
    /// <param name="arguments">The words after the command.</param>
    /// <param name="streams">The streams.</param>
    /// <param name="words">The words of the person's language.</param>
    /// <param name="send">Sends the request over the local channel, or null for
    /// the channel itself.</param>
    internal static async Task<int> RunAsync(
        DaemonPaths paths, string verb, IReadOnlyList<string> arguments, CommandStreams streams, LocalWords words,
        Func<string, ChannelRequest, CancellationToken, Task<ChannelReply?>>? send = null)
    {
        var confirmed = verb == Forget && arguments is [Yes];
        if (arguments.Count > 0 && !confirmed)
        {
            return Refuse(InputInvalid, EnrolCommand.Usage);
        }
        if (verb == Forget && !confirmed)
        {
            if (streams.Answer is null)
            {
                return Refuse(ConfirmationRequired, EnrolCommand.Usage);
            }
            (streams.Words ?? streams.Output).WriteLine(words.Of("forget.question"));
            // THE WORD IS THE COMMAND'S OWN, the same in each language, so no
            // stray Enter confirms.
            if (streams.Answer()?.Trim() != Forget)
            {
                return Refuse(Declined, EnrolCommand.Refused);
            }
        }

        ChannelReply? reply;
        using (var bound = new CancellationTokenSource(LocalChannel.ExchangeLimit))
        {
            try
            {
                reply = await (send ?? LocalChannel.SendAsync)(
                    paths.Channel, new ChannelRequest(verb, null, null, null, null, null), bound.Token);
            }
            catch (SocketException refused) when (refused.SocketErrorCode == SocketError.AccessDenied)
            {
                return Refuse(NotAllowed, EnrolCommand.Refused);
            }
            catch (Exception failure) when (failure is SocketException or OperationCanceledException)
            {
                return Refuse(EnrolCommand.SupervisorUnreachable, EnrolCommand.Unavailable);
            }
        }
        // THE SUPERVISOR TOOK THE REQUEST AND GAVE NO REPLY. Each of the three
        // can run again with no harm.
        reply ??= new ChannelReply(null, LocalChannel.RequestFailed);
        return reply.Code is { } code
            ? Refuse(code, EnrolCommand.Refused)
            : Print(
                reply, reply switch
                {
                    { State: ForgetMachine.Forgotten, Host: null } => ForgottenUnread,
                    { State: ForgetMachine.Forgotten, Reason: not null } => ForgottenRevoked,
                    { State: CredentialState.Retrying, Reason: WorkspaceGrant.AssertionExpired } => ClockDoubt,
                    _ => "state." + reply.State,
                },
                EnrolCommand.Enrolled);

        int Refuse(string code, int exit) => Print(new ChannelReply(null, code), code, exit);

        int Print(ChannelReply answer, string key, int exit)
        {
            streams.Words?.WriteLine(words.Of(
                key, ("machine", answer.Machine), ("reason", answer.Reason), ("expires", answer.Expires?.ToString("u")),
                ("host", answer.Host)));
            if (answer.Tunnel is { } tunnel)
            {
                streams.Words?.WriteLine(words.Of(
                    answer.TunnelReason == ConnectionsPaused ? PausedWords : TunnelWords + tunnel, ("reason", answer.TunnelReason), ("host", answer.Host)));
            }
            // A KEY OF A REVOKED MACHINE signs for nothing, so nobody has to
            // stop it.
            if (answer is { KeptKey: { } kept, Reason: null })
            {
                streams.Words?.WriteLine(words.Of(kept));
            }
            if (answer.Version is { } version)
            {
                streams.Words?.WriteLine(words.Of(VersionWords, ("version", version)));
            }
            return EnrolCommand.Print(streams.Output, answer, exit);
        }
    }
}
