using System.Text.Json;

namespace Harnesty.Daemon;

// THE ONE PLACE THAT STARTS AND STOPS A PAYLOAD. One loop holds the payload
// that runs, and a trial of a new one happens inside that loop, so the
// supervisor never starts a second payload beside a trial.
//
// TWO PAYLOADS RUN SIDE BY SIDE IN A TRIAL. A local command goes to the one
// that `Current` names, once: the old payload until the new one opened its
// tunnel, and the new one after that. `forget` and a trial exclude each other.
// Removal of that results in a second payload that opens a tunnel for a Machine
// this computer no longer holds.

/// <summary>A new payload on trial.</summary>
/// <param name="Executable">Reads the slot again directly before the start,
/// and answers its path, or null where its bytes changed.</param>
/// <param name="Window">The probation window.</param>
/// <param name="Promoted">Records the promotion before the new payload
/// becomes the one that runs. It takes whether live work ended.</param>
/// <param name="Reverted">Records the failing health fact. It takes whether
/// live work ended too.</param>
internal sealed record PayloadTrial(
    Func<string?> Executable, TimeSpan Window, Action<bool> Promoted, Action<string, bool> Reverted)
{
    /// <summary>The new payload opened no tunnel within the window.</summary>
    internal const string TunnelNotEstablished = "tunnel-not-established";

    /// <summary>The new payload ended.</summary>
    internal const string ProcessExited = "process-exited";

    /// <summary>The new payload stopped answering, or kept no tunnel for a
    /// whole window.</summary>
    internal const string HealthLost = "health-lost";

    /// <summary>Completes after the trial. A supervisor that stops cancels
    /// it.</summary>
    internal TaskCompletionSource Over { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
}

/// <summary>Keeps one payload running until the supervisor stops.</summary>
/// <param name="executable">Answers the file to run at each start.</param>
/// <param name="log">The local log.</param>
/// <param name="waits">The bounds.</param>
/// <param name="clock">The clock.</param>
internal sealed class PayloadKeeper(Func<string> executable, LocalLog log, PayloadWaits waits, TimeProvider clock)
{
    private static readonly TimeSpan Look = TimeSpan.FromMilliseconds(250);

    /// <summary>The shortest wait before the old payload stops. It is longer
    /// than the pause between two counts of a payload, so an order that began
    /// directly before the change is counted.</summary>
    private static readonly TimeSpan Counted = 2 * Payload.CountPause;

    /// <summary>An update is on trial, so no <c>forget</c> runs now.</summary>
    internal const string UpdateRunning = "daemon-update-running";

    /// <summary>No payload runs at this moment. The command was not
    /// sent.</summary>
    internal const string NotReady = "daemon-not-ready";

    /// <summary>The command was sent, and its payload ended or passed its
    /// bound before the answer.</summary>
    internal const string OutcomeUnknown = "daemon-command-outcome-unknown";

    // 1 while a `forget` or a trial runs.
    private int _alone;

    private volatile PayloadProcess? _current;
    private volatile TaskCompletionSource<PayloadTrial> _offered = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _told;

    /// <summary>The wait for the orders of an old payload, or null.</summary>
    private volatile Finishing? _finishing;

    /// <summary>The payload that runs, or null between two runs.</summary>
    internal PayloadProcess? Current => _current;

    /// <summary>Tells the payload that this computer enrolled. One that is not
    /// running reads the stored Machine at its start.</summary>
    internal Task EnrolledAsync() =>
        _current?.SendAsync(new PipeMessage(PayloadPipe.Enrolled)) ?? Task.CompletedTask;

    /// <summary>Hands one local command to the payload that runs, and answers
    /// its reply. <b>A command is never sent twice.</b></summary>
    internal async Task<ChannelReply> CommandAsync(PayloadCommand command, CancellationToken cancellationToken)
    {
        var alone = command.Request.Verb == MachineCommand.Forget;
        var confirms = command.Request.Verb == LocalConfirm.Verb;
        if (alone && Interlocked.CompareExchange(ref _alone, 1, 0) != 0)
        {
            log.Write("command-refused", UpdateRunning);
            return new ChannelReply(null, UpdateRunning);
        }
        try
        {
            var began = clock.GetTimestamp();
            PayloadProcess? payload;
            while ((payload = _current) is null || payload.Ended.IsCompleted)
            {
                if (clock.GetElapsedTime(began) >= waits.Ready)
                {
                    log.Write("command-refused", NotReady);
                    // A CONFIRMATION FINDS NO TUNNEL HERE, and the wizard holds
                    // the text of that code.
                    return new ChannelReply(null, confirms ? LocalConfirm.TunnelClosed : NotReady);
                }
                await Task.Delay(Look, clock, cancellationToken);
            }
            if (command.Request.Verb == LocalShare.UnshareVerb && _finishing is { } finishing)
            {
                // A FOLDER TAKEN BACK TAKES NO LATER WRITE, so the old payload
                // finishes nothing more.
                finishing.Cut.TrySetResult();
                await finishing.Over.Task.WaitAsync(cancellationToken);
                payload = _current ?? payload;
            }
            var errand = new PipeMessage(
                PayloadPipe.Command, Value: JsonSerializer.Serialize(command, DaemonJson.Default.PayloadCommand));
            var answer = await payload.AskAsync(errand, LocalChannel.ExchangeLimit, cancellationToken);
            if (answer?.Value is { } reply)
            {
                return JsonSerializer.Deserialize(reply, DaemonJson.Default.ChannelReply)
                    ?? throw new InvalidDataException("The payload answered no reply.");
            }
            log.Write("command-unanswered", command.Request.Verb);
            return new ChannelReply(null, confirms ? LocalConfirm.OutcomeUnknown : OutcomeUnknown);
        }
        finally
        {
            if (alone)
            {
                Volatile.Write(ref _alone, 0);
            }
        }
    }

    /// <summary>Puts a new payload on trial, and returns after its verdict. It
    /// waits for a <c>forget</c> that runs.</summary>
    internal async Task TryAsync(PayloadTrial trial, CancellationToken stop)
    {
        while (Interlocked.CompareExchange(ref _alone, 1, 0) != 0)
        {
            await Task.Delay(Look, clock, stop);
        }
        try
        {
            _offered.TrySetResult(trial);
            await trial.Over.Task.WaitAsync(stop);
        }
        finally
        {
            Volatile.Write(ref _alone, 0);
        }
    }

    /// <summary>Runs the payload, and starts it again after each end, until
    /// <paramref name="stop"/>. No failure of a payload ends the
    /// supervisor.</summary>
    internal async Task RunAsync(CancellationToken stop)
    {
        var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var signal = stop.Register(() => stopped.TrySetResult());
        PayloadProcess? payload = null;
        var failures = 0;
        while (!stop.IsCancellationRequested)
        {
            var started = clock.GetTimestamp();
            payload ??= await StartAsync();
            var offered = _offered.Task;
            if (payload is not null)
            {
                await Task.WhenAny(payload.Ended, offered, stopped.Task);
            }
            if (stop.IsCancellationRequested)
            {
                break;
            }
            if (offered.IsCompletedSuccessfully)
            {
                _offered = new(TaskCreationOptions.RunContinuationsAsynchronously);
                payload = await TryAsync(payload, await offered, stopped.Task);
                failures = 0;
                continue;
            }
            if (payload is not null)
            {
                _current = null;
                log.Write("payload-ended", await payload.Ended);
                await payload.DisposeAsync();
                payload = null;
            }
            failures = clock.GetElapsedTime(started) >= waits.Again.Report ? 1 : failures + 1;
            using var pause = new CancellationTokenSource();
            await Task.WhenAny(
                Task.Delay(waits.Again.After(failures, Random.Shared.NextDouble()), clock, pause.Token), _offered.Task, stopped.Task);
            await pause.CancelAsync();
        }
        if (payload is not null)
        {
            // THE PAYLOAD CLOSES ITS TUNNEL before the supervisor ends, so the
            // Workspace reads the daemon's own end.
            await StopAsync(payload);
        }
    }

    private async Task<PayloadProcess?> StartAsync()
    {
        try
        {
            var payload = PayloadProcess.Start(executable(), log, waits, clock);
            log.Write("payload-started");
            _current = payload;
            if (!_told)
            {
                _told = true;
                await payload.SendAsync(new PipeMessage(PayloadPipe.Event, DaemonReport.SupervisorStarted));
            }
            return payload;
        }
        catch (Exception failure) when (Unstarted(failure))
        {
            log.Write("payload-start-failed", failure.GetType().Name);
            return null;
        }
    }

    /// <summary>
    /// Runs <paramref name="trial"/> beside <paramref name="running"/>, and
    /// answers the payload that runs on, or null where the loop starts one.
    /// <b>The running payload stops only after the new one opened its
    /// tunnel</b>, so a new payload that never reaches the Workspace costs no
    /// connection. From then on the new one is alone, so no capability is
    /// served twice.
    /// </summary>
    private async Task<PayloadProcess?> TryAsync(PayloadProcess? running, PayloadTrial trial, Task stopped)
    {
        PayloadProcess? next = null;
        var endedLiveWork = false;
        try
        {
            if (trial.Executable() is not { } path)
            {
                trial.Over.TrySetResult();
                return running;
            }
            next = PayloadProcess.Start(path, log, waits, clock, trial: true);
        }
        catch (Exception failure) when (Unstarted(failure))
        {
            log.Write("payload-start-failed", failure.GetType().Name);
        }
        var fact = next is null ? PayloadTrial.ProcessExited : null;
        if (next is not null)
        {
            log.Write("payload-trial-started");
            var began = clock.GetTimestamp();
            var opened = false;
            while (fact is null)
            {
                using (var look = new CancellationTokenSource())
                {
                    await Task.WhenAny(next.Ended, stopped, Task.Delay(Look, clock, look.Token));
                    await look.CancelAsync();
                }
                if (stopped.IsCompleted)
                {
                    // NO VERDICT: the slot that ran stays the one that runs, and
                    // a later check tries this payload again.
                    await StopAsync(next);
                    trial.Over.TrySetCanceled();
                    return running;
                }
                if (next.Ended.IsCompleted)
                {
                    fact = (await next.Ended).StartsWith(PayloadProcess.Exit, StringComparison.Ordinal)
                        ? PayloadTrial.ProcessExited
                        : PayloadTrial.HealthLost;
                    break;
                }
                if (next.TunnelSince is { } since)
                {
                    if (!opened)
                    {
                        opened = true;
                        if (running is not null)
                        {
                            var finishing = new Finishing();
                            _finishing = finishing;
                            _current = next;
                            try
                            {
                                if (!await FinishedAsync(running, next, stopped, finishing.Cut.Task))
                                {
                                    // THE OLD PAYLOAD RUNS ON where the new one
                                    // ended or the supervisor stops.
                                    continue;
                                }
                                endedLiveWork = running.Streams > 0;
                                await StopAsync(running);
                                running = null;
                            }
                            finally
                            {
                                _finishing = null;
                                finishing.Over.TrySetResult();
                            }
                        }
                        _current = next;
                    }
                    if (clock.GetElapsedTime(since) >= trial.Window)
                    {
                        break;
                    }
                }
                // A TUNNEL THAT CLOSED STARTS THE WINDOW AGAIN, because a
                // deployment of the host closes one too. Two windows bound the
                // whole trial.
                var elapsed = clock.GetElapsedTime(began);
                fact = !opened && elapsed >= trial.Window ? PayloadTrial.TunnelNotEstablished
                    : elapsed >= 2 * trial.Window ? PayloadTrial.HealthLost
                    : null;
            }
        }
        if (fact is null)
        {
            trial.Promoted(endedLiveWork);
            log.Write("payload-promoted");
            trial.Over.TrySetResult();
            return next;
        }
        // THE RECORD GOES BEFORE THE STOP, so a supervisor that is killed here
        // still reports the revert.
        trial.Reverted(fact, endedLiveWork);
        log.Write("payload-reverted", fact);
        _current = running;
        if (next is not null)
        {
            await StopAsync(next);
        }
        trial.Over.TrySetResult();
        return running;
    }

    /// <summary>Waits for the orders <paramref name="running"/> still runs, up
    /// to <see cref="PayloadWaits.Finish"/> or <paramref name="cut"/>. It
    /// answers false where the new payload ended or the supervisor stops.
    /// Removal of this results in a write that is cut off, and an Agent that
    /// never hears what became of it. <b>The wait ends with the old tunnel</b>,
    /// whose orders end too. Removal of that results in an old payload that
    /// opens another tunnel after the new one, and a Workspace that reads the
    /// Machine as not connected once it stops.</summary>
    private async Task<bool> FinishedAsync(PayloadProcess running, PayloadProcess next, Task stopped, Task cut)
    {
        var began = clock.GetTimestamp();
        TimeSpan elapsed;
        while ((elapsed = clock.GetElapsedTime(began)) < waits.Finish && !running.Ended.IsCompleted
            && !cut.IsCompleted && running.TunnelOpen && (elapsed < Counted || running.Streams > 0))
        {
            await Task.WhenAny(next.Ended, stopped, running.Ended, cut, Task.Delay(Look, clock, CancellationToken.None));
            if (next.Ended.IsCompleted || stopped.IsCompleted)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>One wait for the orders of an old payload.</summary>
    private sealed class Finishing
    {
        /// <summary>Ends the wait before its bound.</summary>
        internal TaskCompletionSource Cut { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Completes after the old payload stopped.</summary>
        internal TaskCompletionSource Over { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private async Task StopAsync(PayloadProcess payload)
    {
        await payload.StopAsync();
        log.Write("payload-stopped", await payload.Ended);
        await payload.DisposeAsync();
    }

    private static bool Unstarted(Exception failure) =>
        failure is System.ComponentModel.Win32Exception or InvalidOperationException or IOException or UnauthorizedAccessException;
}
