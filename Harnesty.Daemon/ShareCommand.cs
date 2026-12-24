using System.Net.Sockets;

namespace Harnesty.Daemon;

// THE COMMANDS A PERSON TYPES to share one folder and to take it back. They
// decide nothing: the payload judges the account, the folder and the caller,
// because a command is a program that its own caller can replace.

/// <summary>Runs <c>share</c> and <c>unshare</c>.</summary>
internal static class ShareCommand
{
    /// <summary>The command line does not name one folder and one
    /// account.</summary>
    internal const string InputInvalid = "daemon-share-input-invalid";

    /// <summary>The option that names the account.</summary>
    internal const string Account = "--account";

    /// <summary>The option that lets Agents write.</summary>
    internal const string Write = "--write";

    /// <summary>The words of a refusal whose code has none of its
    /// own.</summary>
    internal const string RefusedWords = "share.refused";

    private const string SudoUser = "SUDO_USER";

    /// <summary>Runs <paramref name="verb"/> and answers its exit code, one of
    /// <see cref="EnrolCommand"/> or
    /// <see cref="ConfirmCommand.OutcomeUnknown"/>.</summary>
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
        if (Read(verb, arguments) is not { } request)
        {
            return Refuse(verb == LocalShare.ShareVerb ? InputInvalid : MachineCommand.InputInvalid, EnrolCommand.Usage);
        }
        ChannelReply? reply;
        using (var bound = new CancellationTokenSource(LocalChannel.ExchangeLimit))
        {
            try
            {
                reply = await (send ?? LocalChannel.SendAsync)(paths.Channel, request, bound.Token);
            }
            catch (SocketException refused) when (refused.SocketErrorCode == SocketError.AccessDenied)
            {
                return Refuse(MachineCommand.NotAllowed, EnrolCommand.Refused);
            }
            catch (Exception failure) when (failure is SocketException or OperationCanceledException)
            {
                return Refuse(EnrolCommand.SupervisorUnreachable, EnrolCommand.Unavailable);
            }
        }
        // Each of the two can run again with no harm.
        return reply switch
        {
            null => Refuse(LocalChannel.RequestFailed, EnrolCommand.Refused),
            { Code: LocalConfirm.OutcomeUnknown } => Print(reply, LocalConfirm.OutcomeUnknown, ConfirmCommand.OutcomeUnknown),
            { Code: { } code } => Print(reply, code, EnrolCommand.Refused),
            { State: LocalShare.Shared } => Print(reply, reply.Write == true ? "share.write" : "share.read", EnrolCommand.Enrolled),
            _ => Print(reply, "share.ended", EnrolCommand.Enrolled),
        };

        int Refuse(string code, int exit) => Print(new ChannelReply(null, code), code, exit);

        int Print(ChannelReply answer, string key, int exit)
        {
            var told = words.Holds(key);
            streams.Words?.WriteLine(words.Of(
                told ? key : RefusedWords, ("folder", answer.Folder), ("root", answer.Root), ("machine", answer.Machine),
                ("reason", told ? answer.Reason : key),
                ("account", answer.Account)));
            return EnrolCommand.Print(streams.Output, answer, exit);
        }
    }

    /// <summary>The request that <paramref name="arguments"/> state, or
    /// null.</summary>
    internal static ChannelRequest? Read(string verb, IReadOnlyList<string> arguments)
    {
        var sudo = Environment.GetEnvironmentVariable(SudoUser);
        if (verb == LocalShare.UnshareVerb)
        {
            return arguments.Count == 0 ? new ChannelRequest(verb, null, null, null, null, null, SudoAccount: sudo) : null;
        }
        string? folder = null;
        string? account = null;
        var write = false;
        for (var at = 0; at < arguments.Count; at++)
        {
            switch (arguments[at])
            {
                case Account when account is null && at + 1 < arguments.Count:
                    account = arguments[++at];
                    break;
                case Write when !write:
                    write = true;
                    break;
                case var word when folder is null && word.Length > 0 && word[0] != '-':
                    // A SHELL THAT COMPLETES A FOLDER'S NAME puts a separator
                    // behind it.
                    folder = word.Length > 1 ? word.TrimEnd('/') : word;
                    break;
                default:
                    return null;
            }
        }
        return folder is not null && account is not null
            ? new ChannelRequest(verb, null, null, null, null, null, SudoAccount: sudo, Folder: folder, Account: account, Write: write)
            : null;
    }
}
