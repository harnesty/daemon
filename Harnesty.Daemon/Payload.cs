using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace Harnesty.Daemon;

// THE PAYLOAD (ADR-0172, the daemon is a governed platform, decision 5): the
// half of the daemon that an update replaces. It holds the tunnel, its
// credential, the orders of the Workspace, the capabilities and the
// confirmations. The supervisor starts it as a child of the same
// account, with the two halves of PayloadPipe and nothing else: no key, code
// or credential stands on its command line or in its environment.
//
// THE END OF ITS INPUT IS ITS ONE STOP. The service manager signals each
// process of the service, and the payload leaves that signal to the
// supervisor, which closes the input. Removal of this results in a payload
// that ends first, which the supervisor reads as a failure. At that end the
// payload ends the tunnel first, then each order that runs, and then each
// capability it started, inside the bound of PayloadWaits.Stop. A supervisor that
// is killed closes the input too, so no payload outlives it.

/// <summary>The replaceable process of the daemon.</summary>
internal static class Payload
{
    /// <summary>The verb that runs it.</summary>
    internal const string Verb = "payload";

    /// <summary>The word behind <see cref="Verb"/> of a payload on
    /// trial.</summary>
    internal const string Trial = "trial";

    /// <summary>The most lines that wait for the supervisor. A supervisor that
    /// reads none ends this process soon, and the lines past the bound are
    /// lost.</summary>
    private const int MostWaiting = 1024;

    /// <summary>The pause between two counts of the work that runs. A line for
    /// each order would pass <see cref="PayloadProcess.MostLines"/> on a busy
    /// computer.</summary>
    internal static readonly TimeSpan CountPause = TimeSpan.FromSeconds(1);

    /// <summary>The payload did not start the errand, because no tunnel
    /// stands.</summary>
    internal const string Refused = "errand-refused";

    /// <summary>The longest load of a release payload. It ends before the
    /// supervisor stops waiting for it. Removal of this results in a second load
    /// beside the first one.</summary>
    internal static readonly TimeSpan LoadWait = TimeSpan.FromMinutes(55);

    /// <summary>The longest answer of the host that the pipe carries. JSON
    /// writes a character in six bytes at most, so the line stays below
    /// <see cref="PayloadPipe.LineLimit"/>.</summary>
    private const int LongestAnswer = 10 * 1024;

    /// <summary>Holds the tunnel until <paramref name="input"/> ends, and
    /// answers the exit code.</summary>
    /// <param name="paths">The daemon's paths.</param>
    /// <param name="input">The supervisor's half of the pipe.</param>
    /// <param name="output">This process's half.</param>
    /// <param name="trial">Whether this is a new payload on trial, which
    /// records nothing before its tunnel opens.</param>
    internal static async Task<int> RunAsync(DaemonPaths paths, Stream input, Stream output, bool trial = false)
    {
        static void Leave(PosixSignalContext signal) => signal.Cancel = true;
        using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Leave);
        using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, Leave);

        var waiting = Channel.CreateBounded<PipeMessage>(
            new BoundedChannelOptions(MostWaiting) { FullMode = BoundedChannelFullMode.DropWrite, SingleReader = true });
        void Say(PipeMessage message) => waiting.Writer.TryWrite(message);
        var saying = SayAsync(waiting.Reader, output);

        var log = new LocalLog((name, value) => Say(new PipeMessage(PayloadPipe.Log, name, value)));
        UpdateSlots.OpenToChild(paths, log);
        using var http = TunnelTransport.CreateClient();
        var report = new DaemonReport(TimeProvider.System);
        // THE STORE IS OPENED AT EACH GRANT, because the stored Machine names
        // it, and this process can start before the enrolment.
        // A PAYLOAD ON TRIAL STATES NO VERSION, because this computer does not
        // run it yet: it can still revert, and the owner can have held another
        // version while it waited. Its promotion states it. Removal of this
        // results in a host that takes the trial for the version that runs.
        // The word stays with the process, so a promoted payload states none
        // until its next start, and no version is no sign of an old daemon.
        var transport = new TunnelTransport(http, trial ? null : UpdateSettings.Version);
        IMachineKeyStore Open() => MachineKeyStore.ForThisHost(paths, log);
        var renewal = new CredentialRenewal(
            paths, log, new WorkspaceGrant(http, Open, TimeProvider.System), report, RenewalSettings.Embedded(),
            TimeProvider.System, trial);
        var capabilities = LocalCapabilities.Product(paths, log);
        var confirmations = new LocalConfirmations(paths, log);
        var orders = new CapabilityOrders(capabilities, confirmations, log, TimeProvider.System);
        using var tunnel = new DaemonTunnel(
            paths, log, renewal, transport, report, TunnelWaits.Default, TimeProvider.System, orders,
            stands => Say(new PipeMessage(PayloadPipe.Tunnel, Value: stands ? PayloadPipe.Open : PayloadPipe.Closed)));
        var shares = new LocalShares(paths, log);
        var confirm = new LocalConfirm(capabilities, confirmations, tunnel, log, TimeProvider.System);
        var commands = new PayloadCommands(
            paths, log, renewal, tunnel, orders, confirm, new ForgetMachine(paths, log, Open), shares,
            new LocalShare(paths, shares, capabilities, confirmations, confirm, tunnel, FileCapability.Child, log, LocalAccount.Find));

        using var stop = new CancellationTokenSource();
        var held = tunnel.RunAsync(stop.Token);
        var counted = CountAsync(() => orders.Running, Say, TimeProvider.System, stop.Token);
        var heard = HearAsync(
            input, tunnel, report, Say, message => _ = message.Kind == PayloadPipe.Command
                ? RunCommandAsync(message, commands, Say, stop.Token)
                : RunErrandAsync(message, tunnel, transport, Say, stop.Token));
        var first = await Task.WhenAny(held, heard);
        // THE TUNNEL ENDS BEFORE THE PROCESS, so the Workspace reads the
        // daemon's own end and not a lost connection.
        await stop.CancelAsync();
        var exit = 0;
        try
        {
            await held;
            await first;
        }
        catch (Exception failure)
        {
            log.Write("payload-failed", failure.GetType().Name);
            exit = 1;
        }
        await orders.StopAsync();
        await counted;
        waiting.Writer.Complete();
        await saying;
        return exit;
    }

    /// <summary>States the work that runs, each time its number changed, until
    /// <paramref name="stop"/>. The supervisor waits for it before an
    /// update.</summary>
    internal static async Task CountAsync(
        Func<int> running, Action<PipeMessage> say, TimeProvider clock, CancellationToken stop)
    {
        var said = 0;
        while (!stop.IsCancellationRequested)
        {
            if (running() is var now && now != said)
            {
                said = now;
                say(new PipeMessage(PayloadPipe.Streams, Id: now));
            }
            await Task.Delay(CountPause, clock, stop).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private static async Task HearAsync(
        Stream input, DaemonTunnel tunnel, DaemonReport report, Action<PipeMessage> say, Action<PipeMessage> errand)
    {
        await foreach (var message in PayloadPipe.ReadAsync(input, CancellationToken.None))
        {
            switch (message.Kind)
            {
                case PayloadPipe.Enrolled:
                    tunnel.Enrolled();
                    break;
                case PayloadPipe.Probe:
                    say(new PipeMessage(PayloadPipe.Alive, Id: message.Id));
                    break;
                // AN ERRAND RUNS BESIDE THIS LOOP, so a long download delays no
                // answer of a probe.
                case PayloadPipe.Send or PayloadPipe.Fetch or PayloadPipe.Command:
                    errand(message);
                    break;
                // THE HOST REFUSES A FRAME WITH A NAME IT DOES NOT HOLD, so
                // only a name this build knows reaches the telemetry.
                case PayloadPipe.Event when message.Name == DaemonReport.SupervisorStarted:
                    report.Event(DaemonReport.SupervisorStarted);
                    break;
                default:
                    break;
            }
        }
    }

    /// <summary>Runs one local command and answers its reply. It never faults.
    /// <b>A command that the stop of this process ends gets no answer</b>, so
    /// the supervisor states that its outcome is unknown.</summary>
    private static async Task RunCommandAsync(
        PipeMessage errand, PayloadCommands commands, Action<PipeMessage> say, CancellationToken stop)
    {
        ChannelReply reply;
        try
        {
            reply = JsonSerializer.Deserialize(errand.Value ?? "", DaemonJson.Default.PayloadCommand) is { } command
                ? await commands.RunAsync(command, stop)
                : new ChannelReply(null, LocalChannel.RequestFailed);
        }
        catch (JsonException)
        {
            reply = new ChannelReply(null, LocalChannel.RequestFailed);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        say(new PipeMessage(
            PayloadPipe.Answer, Value: JsonSerializer.Serialize(reply, DaemonJson.Default.ChannelReply), Id: errand.Id));
    }

    /// <summary>Does one errand of the supervisor and answers it. It never
    /// faults: a failure is the answer's word.</summary>
    private static async Task RunErrandAsync(
        PipeMessage errand, DaemonTunnel tunnel, TunnelTransport transport, Action<PipeMessage> say, CancellationToken stop)
    {
        string? answer = null;
        string? failed = null;
        try
        {
            if (errand.Kind == PayloadPipe.Send)
            {
                var message = await tunnel.AskAsync(Encoding.UTF8.GetBytes(errand.Value ?? ""), stop);
                (answer, failed) = message.Length <= LongestAnswer
                    ? (Encoding.UTF8.GetString(message), null)
                    : ((string?)null, "answer-too-long");
            }
            else if (errand is { Name: { } digest, Value: { } path, Size: { } size } && tunnel.WorkspaceHost is { } host)
            {
                using var bound = CancellationTokenSource.CreateLinkedTokenSource(stop);
                bound.CancelAfter(LoadWait);
                var whole = false;
                try
                {
                    await using var file = OwnerOnlyFile.Create(path);
                    await transport.FetchAsync(host, digest, size, file, bound.Token);
                    file.Flush(flushToDisk: true);
                    whole = true;
                }
                finally
                {
                    if (!whole)
                    {
                        // A HALF FILE KEEPS ITS ROOM on a disk that is full.
                        OwnerOnlyFile.Discard(path);
                    }
                }
            }
            else
            {
                failed = Refused;
            }
        }
        catch (TunnelEndedException refusal)
        {
            failed = refusal.Code;
        }
        catch (Exception failure)
        {
            failed = failure.GetType().Name;
        }
        say(new PipeMessage(PayloadPipe.Answer, failed, answer, errand.Id));
    }

    private static async Task SayAsync(ChannelReader<PipeMessage> waiting, Stream output)
    {
        try
        {
            await foreach (var message in waiting.ReadAllAsync())
            {
                await PayloadPipe.WriteAsync(output, message, CancellationToken.None);
            }
        }
        catch (IOException)
        {
            // The supervisor is gone, and the end of the input stops this
            // process.
        }
    }
}
