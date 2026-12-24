using System.Net.Sockets;

namespace Harnesty.Daemon;

// THE HEADLESS CONFIRM COMMAND (spec 0621, the daemon capability registry and
// the two-sided enable, §2.3). It names one capability, reaches the supervisor
// over the local channel, and prints the reply as one JSON object:
// `{"capability":"…"}` where the Workspace enabled it, or `{"code":"…"}`. The
// setup wizard of spec 0623 calls it and renders the label of each code.
//
// IT DECIDES NOTHING. The supervisor judges the account, because a command is
// a program that its own caller can replace.

/// <summary>The command a local administrator, or the setup wizard,
/// runs.</summary>
internal static class ConfirmCommand
{
    /// <summary>The command line names no capability key.</summary>
    internal const string InputInvalid = "daemon-capability-confirm-input-invalid";

    /// <summary>The exit code of a confirmation whose outcome is unknown. It
    /// differs from a refusal, because the capability may be on.</summary>
    internal const int OutcomeUnknown = 75;

    /// <summary>The variable in which sudo names the account that ran it
    /// (sudo(8), "ENVIRONMENT").</summary>
    private const string SudoUser = "SUDO_USER";

    /// <summary>Runs the command over <paramref name="arguments"/>, the words
    /// after <c>confirm</c>, and answers its exit code:
    /// <see cref="OutcomeUnknown"/> or one of
    /// <see cref="EnrolCommand"/>.</summary>
    internal static async Task<int> RunAsync(DaemonPaths paths, IReadOnlyList<string> arguments, TextWriter output)
    {
        if (arguments.Count != 1 || !LocalCapabilities.IsKey(arguments[0]))
        {
            return Refuse(output, InputInvalid, EnrolCommand.Usage);
        }
        var request = new ChannelRequest(
            LocalConfirm.Verb, null, null, null, null, null, arguments[0], Environment.GetEnvironmentVariable(SudoUser));
        ChannelReply? reply;
        using (var bound = new CancellationTokenSource(LocalChannel.ExchangeLimit))
        {
            try
            {
                reply = await LocalChannel.SendAsync(paths.Channel, request, bound.Token);
            }
            // THE CHANNEL'S DIRECTORY LETS NO OTHER ACCOUNT IN. An account the
            // system stops there is no administrator, and no supervisor heard
            // of it, so the Workspace holds no record of this refusal.
            catch (SocketException refused) when (refused.SocketErrorCode == SocketError.AccessDenied)
            {
                return Refuse(output, LocalConfirm.NotAdministrator, EnrolCommand.Refused);
            }
            catch (Exception failure) when (failure is SocketException or OperationCanceledException)
            {
                return Refuse(output, EnrolCommand.SupervisorUnreachable, EnrolCommand.Unavailable);
            }
        }
        return reply switch
        {
            { Capability: not null, Code: null } => EnrolCommand.Print(output, reply, EnrolCommand.Enrolled),
            { Code: { } code } when code != LocalConfirm.OutcomeUnknown => Refuse(output, code, EnrolCommand.Refused),
            // THE SUPERVISOR TOOK THE REQUEST AND SAID NOTHING, so the
            // Workspace may hold the confirmation.
            _ => Refuse(output, LocalConfirm.OutcomeUnknown, OutcomeUnknown),
        };
    }

    private static int Refuse(TextWriter output, string code, int exit) =>
        EnrolCommand.Print(output, new ChannelReply(null, code), exit);
}
