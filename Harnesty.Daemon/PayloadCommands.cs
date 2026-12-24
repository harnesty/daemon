using System.Text.Json;

namespace Harnesty.Daemon;

// THE LOCAL COMMANDS THAT THE PAYLOAD SERVES (spec 0628, the supervisor renews
// its credential, §2.3; spec 0621, the daemon capability registry and the
// two-sided enable, §2.3). The supervisor owns the local channel and reads the
// account of the caller from the kernel. The payload holds the tunnel, the
// credential and the capabilities, so `status`, `resume`, `forget` and
// `confirm` run here.
//
// THE SUPERVISOR HANDS ONE COMMAND OVER AT A TIME, and this bound ends before
// the supervisor's own. Removal of this results in a command that still runs
// beside the next one.

/// <summary>One local command on its way to the payload.</summary>
/// <param name="Request">The request. It holds no enrolment code, because the
/// supervisor serves the enrolment.</param>
/// <param name="Peer">Who runs the command, as the kernel states it.</param>
internal sealed record PayloadCommand(ChannelRequest Request, LocalPeer Peer);

/// <summary>Runs the local commands of one payload.</summary>
/// <param name="paths">The daemon's paths.</param>
/// <param name="log">The local log.</param>
/// <param name="renewal">The Machine's credential.</param>
/// <param name="tunnel">The tunnel.</param>
/// <param name="orders">The capabilities on the tunnel.</param>
/// <param name="confirm">The computer's side of an enable.</param>
/// <param name="forget">Removes the Machine.</param>
/// <param name="shares">The folder a person shared here.</param>
/// <param name="share">Shares a folder, and takes it back.</param>
internal sealed class PayloadCommands(
    DaemonPaths paths, LocalLog log, CredentialRenewal renewal, DaemonTunnel tunnel, CapabilityOrders orders,
    LocalConfirm confirm, ForgetMachine forget, LocalShares shares, LocalShare share)
{
    /// <summary>The longest command. <see cref="LocalChannel.ExchangeLimit"/>
    /// is longer.</summary>
    internal static readonly TimeSpan Limit = TimeSpan.FromSeconds(160);

    /// <summary>Whether the payload serves <paramref name="verb"/>.</summary>
    internal static bool Serves(string verb) =>
        verb is MachineCommand.Status or MachineCommand.Resume or MachineCommand.Forget or LocalConfirm.Verb
            or LocalShare.ShareVerb or LocalShare.UnshareVerb;

    /// <summary>Runs <paramref name="command"/> and answers its reply. A
    /// failure is a reply too.</summary>
    /// <exception cref="OperationCanceledException">The payload stops, or the
    /// command passed <see cref="Limit"/>. What it did is
    /// unknown.</exception>
    internal async Task<ChannelReply> RunAsync(PayloadCommand command, CancellationToken stop)
    {
        using var bound = CancellationTokenSource.CreateLinkedTokenSource(stop);
        bound.CancelAfter(Limit);
        try
        {
            return command.Request.Verb switch
            {
                MachineCommand.Status => Status(),
                MachineCommand.Resume => Resume(),
                MachineCommand.Forget => await tunnel.EndedAsync(
                    async () =>
                    {
                        // EACH CAPABILITY ENDS WHILE THE MACHINE STANDS, so a
                        // crash here leaves a Machine that `forget` still ends.
                        await orders.ForgetAsync(bound.Token);
                        if (!shares.Forget())
                        {
                            // The record names the Machine that goes now, so it
                            // shares nothing.
                            log.Write("share-kept");
                        }
                        return forget.Run();
                    }, bound.Token),
                LocalConfirm.Verb => await confirm.ConfirmAsync(command.Request, command.Peer, bound.Token),
                LocalShare.ShareVerb => await share.ShareAsync(command.Request, command.Peer, bound.Token),
                LocalShare.UnshareVerb => await share.UnshareAsync(command.Peer, bound.Token),
                _ => new ChannelReply(null, Supervisor.VerbUnknown),
            };
        }
        catch (Exception failure) when (failure is not OperationCanceledException)
        {
            log.Write("channel-request-failed", failure.GetType().Name);
            return new ChannelReply(null, LocalChannel.RequestFailed);
        }
    }

    /// <summary>The state of the credential of the stored Machine, and the
    /// version of this payload.</summary>
    private ChannelReply Status()
    {
        if (!File.Exists(paths.Machine))
        {
            return new ChannelReply(null, null, State: CredentialState.Absent, Version: UpdateSettings.Version);
        }
        var stored = StoredMachine.Read(paths);
        var machine = stored.Machine;
        var state = renewal.State(machine);
        // A CREDENTIAL IN ORDER SAYS NOTHING ABOUT THE TUNNEL. In each other
        // state none can open, and the state's own reason says why.
        var (tunnelState, tunnelReason) = state.State == CredentialState.Renewed ? tunnel.Standings : (null, null);
        return new ChannelReply(
            machine, null, State: state.State, Reason: state.Code, Expires: state.Expires, Version: UpdateSettings.Version,
            Tunnel: tunnelState, TunnelReason: tunnelReason, Host: stored.WorkspaceHost);
    }

    /// <summary>Clears the stop of the stored Machine. With no stop it changes
    /// nothing and answers the state.</summary>
    private ChannelReply Resume()
    {
        var status = Status();
        if (status.State != CredentialState.Stopped)
        {
            return status;
        }
        log.Write("credential-resumed", status.Reason);
        renewal.Resume();
        return new ChannelReply(status.Machine, null, State: MachineCommand.Resumed);
    }
}
