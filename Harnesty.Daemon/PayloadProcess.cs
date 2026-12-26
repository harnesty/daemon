using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;

namespace Harnesty.Daemon;

// ONE RUN OF THE PAYLOAD, as the supervisor holds it (ADR-0172, the daemon is
// a governed platform, decision 5). The supervisor answers its local channel
// whatever the payload does, so each read, write and wait here has a bound,
// and a payload that passes one is killed.

/// <summary>The bounds of a payload.</summary>
/// <param name="Probe">The pause between two probes.</param>
/// <param name="Answer">The longest wait for the answer of a probe, and for a
/// line the payload does not take.</param>
/// <param name="Stop">The longest wait for the end of a payload whose input
/// closed. It is longer than the tunnel's own end, and shorter than the
/// service manager waits for the supervisor.</param>
/// <param name="Again">The waits between two starts after a failure.</param>
internal sealed record PayloadWaits(TimeSpan Probe, TimeSpan Answer, TimeSpan Stop, TunnelWaits Again)
{
    /// <summary>The longest wait of a local command for a payload that
    /// runs.</summary>
    internal TimeSpan Ready { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>The longest wait of a replacement for the orders that the old
    /// payload still runs. It is the longest order.</summary>
    internal TimeSpan Finish { get; init; } = TimeSpan.FromSeconds(FileOrder.MostSeconds);

    /// <summary>The bounds of the supervisor.</summary>
    internal static PayloadWaits Default { get; } = new(
        TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(8),
        new TunnelWaits(TimeSpan.FromSeconds(1), TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1)));
}

/// <summary>A running payload.</summary>
internal sealed class PayloadProcess : IAsyncDisposable
{
    /// <summary>The payload sent a line that is no message, or too many
    /// lines.</summary>
    internal const string LineRefused = "payload-line-refused";

    /// <summary>The payload answered no probe, or took no line.</summary>
    internal const string Unanswered = "payload-unanswered";

    /// <summary>The payload outlived its stop.</summary>
    internal const string StopOverdue = "payload-stop-overdue";

    /// <summary>Starts the word of a payload that ended by itself, before its
    /// exit code.</summary>
    internal const string Exit = "exit-";

    /// <summary>The most lines of one minute. A payload past it ends, so it
    /// fills neither the disk nor the supervisor.</summary>
    internal const int MostLines = 1200;

    private readonly Process _process;
    private readonly LocalLog _log;
    private readonly PayloadWaits _waits;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _writing = new(1, 1);
    private readonly CancellationTokenSource _stopping = new();
    private long _probed;
    private TaskCompletionSource _answered = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly ConcurrentDictionary<long, TaskCompletionSource<PipeMessage>> _errands = new();
    private long _errand;
    private long _tunnelSince;
    private long _streams;

    private PayloadProcess(Process process, LocalLog log, PayloadWaits waits, TimeProvider clock)
    {
        _process = process;
        _log = log;
        _waits = waits;
        _clock = clock;
        Ended = RunAsync();
    }

    /// <summary>The end of the payload: the word of the bound it passed, or
    /// <c>exit-</c> and its exit code. It never faults.</summary>
    internal Task<string> Ended { get; }

    /// <summary>Whether the payload holds an open tunnel.</summary>
    internal bool TunnelOpen => TunnelSince is not null;

    /// <summary>The timestamp at which the open tunnel opened, or null where
    /// none stands.</summary>
    internal long? TunnelSince => Interlocked.Read(ref _tunnelSince) is not 0 and var since ? since : null;

    /// <summary>The orders and data streams the payload last stated.</summary>
    internal long Streams => Interlocked.Read(ref _streams);

    /// <summary>Starts <paramref name="executable"/> as the payload, on trial
    /// where <paramref name="trial"/> is true.</summary>
    /// <exception cref="System.ComponentModel.Win32Exception">The system
    /// started nothing.</exception>
    internal static PayloadProcess Start(string executable, LocalLog log, PayloadWaits waits, TimeProvider clock, bool trial = false)
    {
        // STANDARD ERROR IS THE SUPERVISOR'S OWN, which the service manager
        // keeps, so the last words of a crash are not lost.
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        };
        start.ArgumentList.Add(Payload.Verb);
        if (trial)
        {
            start.ArgumentList.Add(Payload.Trial);
        }
        return new PayloadProcess(
            Process.Start(start) ?? throw new InvalidOperationException("The system started no payload."), log, waits, clock);
    }

    /// <summary>Sends one line. A payload that is gone takes none, and
    /// <see cref="Ended"/> says so.</summary>
    internal async Task SendAsync(PipeMessage message)
    {
        await _writing.WaitAsync();
        try
        {
            // THE WAIT IS BOUNDED AND THE WRITE IS NOT, because a pipe write
            // takes no cancellation on every system. The kill below frees it.
            await PayloadPipe.WriteAsync(_process.StandardInput.BaseStream, message, CancellationToken.None)
                .WaitAsync(_waits.Answer, _clock);
        }
        catch (TimeoutException)
        {
            Kill(Unanswered);
        }
        catch (Exception gone) when (gone is IOException or ObjectDisposedException or InvalidOperationException)
        {
            // The payload ended, or its stop closed the input.
        }
        finally
        {
            _writing.Release();
        }
    }

    /// <summary>Sends one errand and answers the payload's answer, or null
    /// where none came within <paramref name="bound"/>.</summary>
    internal async Task<PipeMessage?> AskAsync(PipeMessage errand, TimeSpan bound, CancellationToken cancellationToken)
    {
        var id = Interlocked.Increment(ref _errand);
        var answer = new TaskCompletionSource<PipeMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        _errands[id] = answer;
        try
        {
            await SendAsync(errand with { Id = id });
            await Task.WhenAny(answer.Task, Ended).WaitAsync(bound, _clock, cancellationToken);
            return answer.Task.IsCompletedSuccessfully ? await answer.Task : null;
        }
        catch (TimeoutException)
        {
            return null;
        }
        finally
        {
            _errands.TryRemove(id, out _);
        }
    }

    /// <summary>Closes the payload's input, waits for its end, and kills it
    /// past the bound.</summary>
    internal async Task StopAsync()
    {
        await _stopping.CancelAsync();
        try
        {
            _process.StandardInput.Close();
        }
        catch (Exception gone) when (gone is IOException or ObjectDisposedException or InvalidOperationException)
        {
            // The payload is gone already.
        }
        try
        {
            await Ended.WaitAsync(_waits.Stop, _clock);
        }
        catch (TimeoutException)
        {
            Kill(StopOverdue);
            await Ended;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        _process.Dispose();
        _stopping.Dispose();
    }

    private async Task<string> RunAsync()
    {
        var hearing = HearAsync();
        var probing = ProbeAsync();
        // THE END OF THE OUTPUT IS THE END OF THE PAYLOAD. A process that
        // closed its output and still runs can report nothing, so it goes.
        await hearing;
        Interlocked.Exchange(ref _tunnelSince, 0);
        await _stopping.CancelAsync();
        await probing;
        using (var bound = new CancellationTokenSource(_waits.Answer, _clock))
        {
            try
            {
                await _process.WaitForExitAsync(bound.Token);
            }
            catch (OperationCanceledException)
            {
                Kill(Unanswered);
                await _process.WaitForExitAsync();
            }
        }
        return Volatile.Read(ref _fault)
            ?? Exit + _process.ExitCode.ToString(CultureInfo.InvariantCulture);
    }

    private async Task HearAsync()
    {
        var lines = 0;
        var minute = _clock.GetTimestamp();
        try
        {
            await foreach (var message in PayloadPipe.ReadAsync(_process.StandardOutput.BaseStream, CancellationToken.None))
            {
                if (_clock.GetElapsedTime(minute) >= TimeSpan.FromMinutes(1))
                {
                    minute = _clock.GetTimestamp();
                    lines = 0;
                }
                if (++lines > MostLines)
                {
                    throw new InvalidDataException("The payload sent too many lines.");
                }
                Hear(message);
            }
        }
        catch (InvalidDataException)
        {
            Kill(LineRefused);
        }
        catch (IOException)
        {
            // The payload ended inside a line.
        }
    }

    private void Hear(PipeMessage message)
    {
        switch (message.Kind)
        {
            // A NAME IS ONE WORD, AND A VALUE IS WORDS WITH ONE SPACE BETWEEN
            // TWO, such as a failure and its status, so no line of the payload
            // forges a second line of the log.
            case PayloadPipe.Log when Enrolment.IsWord(message.Name)
                && (message.Value is null || message.Value.Split(' ').All(Enrolment.IsWord)):
                _log.Write(message.Name!, message.Value);
                break;
            case PayloadPipe.Tunnel:
                // A SECOND OPEN KEEPS THE FIRST INSTANT, and a close clears it,
                // so the instant is the start of the time held without a gap.
                if (message.Value == PayloadPipe.Open)
                {
                    Interlocked.CompareExchange(ref _tunnelSince, _clock.GetTimestamp(), 0);
                }
                else
                {
                    Interlocked.Exchange(ref _tunnelSince, 0);
                }
                break;
            case PayloadPipe.Streams:
                Interlocked.Exchange(ref _streams, Math.Max(0, message.Id ?? 0));
                break;
            case PayloadPipe.Answer when message.Id is { } errand && _errands.TryRemove(errand, out var waiting):
                waiting.TrySetResult(message);
                break;
            case PayloadPipe.Alive when message.Id == Interlocked.Read(ref _probed):
                Volatile.Read(ref _answered).TrySetResult();
                break;
            default:
                break;
        }
    }

    private async Task ProbeAsync()
    {
        try
        {
            while (true)
            {
                await Task.Delay(_waits.Probe, _clock, _stopping.Token);
                var answered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                Volatile.Write(ref _answered, answered);
                await SendAsync(new PipeMessage(PayloadPipe.Probe, Id: Interlocked.Increment(ref _probed)));
                await answered.Task.WaitAsync(_waits.Answer, _clock, _stopping.Token);
            }
        }
        catch (TimeoutException)
        {
            Kill(Unanswered);
        }
        catch (OperationCanceledException)
        {
            // The payload ends, or it ended.
        }
    }

    private string? _fault;

    /// <summary>Kills the payload and every process it started, and keeps the
    /// first <paramref name="fault"/>.</summary>
    private void Kill(string fault)
    {
        Interlocked.CompareExchange(ref _fault, fault, null);
        try
        {
            _process.Kill(entireProcessTree: true);
        }
        catch (Exception gone) when (gone is InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException)
        {
            // The payload ended by itself.
        }
    }
}
