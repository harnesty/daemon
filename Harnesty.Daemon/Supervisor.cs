using System.Runtime.InteropServices;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE SUPERVISOR (ADR-0172, the daemon is a governed platform, decision 5).
// It runs in the foreground, as the service account, and the service manager
// restarts it. It opens the local channel
// and answers each local command until SIGTERM. It listens on no network
// socket, and its one network use is the outbound HTTPS call of the redemption
// (spec 0090, the daemon runtime, criterion 23).
//
// THE PAYLOAD HOLDS THE TUNNEL (spec 1698, the daemon tunnel, §1), and the
// supervisor keeps that process running and replaces it. It reads the account
// of a local command from the kernel and hands the command to the payload, the
// enrolment excepted. Removal of this results in an update that no tunnel of
// the new payload proves.
//
// ONE SUPERVISOR SERVES ONE CHANNEL. A second supervisor that finds one
// answering on the channel writes `supervisor-running` to the local log and
// exits 1. Removal of this results in a second supervisor that removes the
// socket of the first, which then serves no command. Two that start in the
// same moment can both pass the probe, so a person who runs `supervise` by hand
// beside the unit can still race it.

/// <summary>The supervisor of one daemon.</summary>
internal static class Supervisor
{
    /// <summary>The verb of the enrol command on the local channel.</summary>
    internal const string EnrolVerb = "enrol";

    /// <summary>The verb of <see cref="Check"/> on the command line.</summary>
    internal const string CheckVerb = "check";

    /// <summary>The code of a request whose verb the supervisor does not
    /// serve.</summary>
    internal const string VerbUnknown = "daemon-command-unknown";

    /// <summary>The exit code of a supervisor that found another one
    /// running.</summary>
    internal const int Running = 1;

    /// <summary>The exit code of a supervisor that put a promoted payload in
    /// its own place. It is not zero, because the Windows service control
    /// manager starts a service again after a failure alone.</summary>
    internal const int Updated = 20;

    /// <summary>Runs the supervisor until a stop signal, and answers the
    /// exit code.</summary>
    /// <param name="paths">The daemon's paths.</param>
    /// <param name="serving">Runs once, after the local channel
    /// accepts.</param>
    /// <param name="stopRequested">A stop from a service manager that sends no
    /// signal, the Windows one.</param>
    internal static async Task<int> RunAsync(
        DaemonPaths paths, Action? serving = null, CancellationToken stopRequested = default)
    {
        // NOTHING IS WRITTEN BEFORE THE DIRECTORIES ARE JUDGED, the local log
        // included, and a directory's rights change only after no other
        // supervisor answers.
        try
        {
            paths.CheckDirectories();
        }
        catch (DirectoryUntrustedException refused)
        {
            return Refuse(refused);
        }
        var log = new LocalLog(paths.Log);
        // AN ANSWER FROM AN OPEN DIRECTORY IS NOBODY'S. Removal of this results
        // in a service that a standard user's socket stops at each start.
        if (paths.ChannelFault() is null && await LocalChannel.AnswersAsync(paths.Channel, CancellationToken.None))
        {
            log.Write("supervisor-running");
            return Running;
        }
        try
        {
            paths.CreateDirectories();
        }
        catch (DirectoryUntrustedException refused)
        {
            return Refuse(refused);
        }
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(stopRequested);
        void Stop(PosixSignalContext signal)
        {
            signal.Cancel = true;
            stop.Cancel();
        }
        using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
        using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);
        // NO REDIRECT IS FOLLOWED: a 307 or 308 sends the body again, so the
        // enrolment code would reach a host the person did not name.
        using var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromMinutes(2),
            MaxResponseContentBufferSize = 64 * 1024,
        };
        var enrolment = new Enrolment(paths, log, http, () => MachineKeyStore.ForThisHost(paths, log));
        var slots = UpdateSlots.Open(
            paths, log,
            Environment.ProcessPath ?? throw new InvalidOperationException("The system names no path of this process."));
        var payload = new PayloadKeeper(slots.Executable, log, PayloadWaits.Default, TimeProvider.System);
        using var key = UpdateSettings.PinnedKey();
        var updater = new Updater(paths, slots, payload, key, UpdateSettings.Embedded(), log, TimeProvider.System);

        using var channel = LocalChannel.Listen(paths.Channel);
        log.Write("supervisor-started");
        // THE SERVICE REPORTS THAT IT RUNS BEFORE THE PAYLOAD STARTS, because a
        // grant opens the key store, and on Windows that can take time.
        serving?.Invoke();
        var kept = payload.RunAsync(stop.Token);
        var updated = UpdateAsync(updater, stop);
        await LocalChannel.ServeAsync(channel, (request, peer, token) => request.Verb switch
        {
            EnrolVerb => EnrolAsync(enrolment, payload, request, token),
            // THE CHANNEL SERVES ONE REQUEST AT A TIME, so no two commands run
            // together.
            { } verb when PayloadCommands.Serves(verb) => payload.CommandAsync(new PayloadCommand(request, peer), token),
            _ => Task.FromResult(new ChannelReply(null, VerbUnknown)),
        }, log, stop.Token);
        // THE PAYLOAD ENDS BEFORE THE SUPERVISOR, so the Workspace reads the
        // daemon's own end and not a lost connection.
        await kept;
        var replaced = await updated;
        log.Write("supervisor-stopped");
        return replaced ? Updated : 0;
    }

    /// <summary>Reads what this build embeds and what this computer stores
    /// for the update, as <see cref="RunAsync"/> does at its start, and
    /// changes nothing. A build that throws here ends with a code that is not
    /// 0, and so does one that pins no key, because no later update would
    /// repair it.</summary>
    internal static int Check(DaemonPaths paths)
    {
        _ = UpdateSettings.Embedded();
        using var key = UpdateSettings.PinnedKey();
        if (File.Exists(paths.SlotState))
        {
            _ = JsonSerializer.Deserialize(File.ReadAllBytes(paths.SlotState), DaemonJson.Default.SlotState);
        }
        return key is null ? 1 : 0;
    }

    /// <summary>Runs the updates, and stops the supervisor once its own
    /// executable was replaced.</summary>
    private static async Task<bool> UpdateAsync(Updater updater, CancellationTokenSource stop)
    {
        var replaced = await updater.RunAsync(stop.Token);
        if (replaced)
        {
            await stop.CancelAsync();
        }
        return replaced;
    }

    /// <summary>Enrols this computer, and tells the payload where a Machine
    /// answered.</summary>
    private static async Task<ChannelReply> EnrolAsync(
        Enrolment enrolment, PayloadKeeper payload, ChannelRequest request, CancellationToken cancellationToken)
    {
        var reply = await enrolment.EnrolAsync(request, cancellationToken);
        if (reply.Machine is not null)
        {
            await payload.EnrolledAsync();
        }
        return reply;
    }

    // THE REFUSAL GOES TO STANDARD ERROR, never to the local log, because the
    // log's own directory can be the refused one. The Windows service control
    // manager keeps the exit code alone, so each fault has its own.
    private static int Refuse(DirectoryUntrustedException refused)
    {
        Console.Error.WriteLine(refused.Message);
        return (int)refused.Fault;
    }
}
