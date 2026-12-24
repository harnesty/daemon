using System.Collections.Concurrent;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE DAEMON'S ONE TUNNEL (spec 1698, the daemon tunnel, §1; ADR-0172, the
// daemon is a governed platform, decision 1). While this computer holds an
// enrolled Machine, the payload obtains a credential, opens the tunnel,
// sends its telemetry, and opens the next tunnel after each end. It opens an
// outbound connection alone, and no port.
//
// EACH TRY WAITS LONGER THAN THE LAST, to a bound, and each wait holds a
// random part. Removal of the wait results in every daemon of a cell that
// calls together after an outage, and in a revoked Machine that calls with no
// pause.

/// <summary>The waits of the tunnel. A test states short ones.</summary>
/// <param name="First">The wait after the first failure.</param>
/// <param name="Longest">The longest wait.</param>
/// <param name="Report">The pause between two telemetry frames.</param>
internal sealed record TunnelWaits(TimeSpan First, TimeSpan Longest, TimeSpan Report)
{
    /// <summary>The waits of the supervisor.</summary>
    internal static TunnelWaits Default { get; } =
        new(TimeSpan.FromSeconds(1), TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(1));

    /// <summary>The wait after <paramref name="failures"/> failures in a row:
    /// it doubles from <see cref="First"/> to <see cref="Longest"/>, and
    /// <paramref name="part"/>, from 0 to 1, takes away up to half.</summary>
    internal TimeSpan After(int failures, double part)
    {
        var whole = Math.Min(Longest.TotalMilliseconds, First.TotalMilliseconds * Math.Pow(2, Math.Clamp(failures - 1, 0, 30)));
        return TimeSpan.FromMilliseconds(whole * (1 - (part / 2)));
    }
}

// A FORGOTTEN MACHINE ENDS ITS TUNNEL FIRST (spec 0628, the supervisor renews
// its credential, §2.3). `EndedAsync` ends the round that runs and holds the
// next one back while the files go. Removal of this results in a tunnel that
// stands for a Machine this computer no longer holds.

/// <summary>Holds the tunnel of one daemon.</summary>
/// <param name="paths">The daemon's paths.</param>
/// <param name="log">The local log.</param>
/// <param name="renewal">Obtains each credential and keeps it current.</param>
/// <param name="transport">Opens each tunnel.</param>
/// <param name="report">The daemon's telemetry.</param>
/// <param name="waits">The waits between two tunnels.</param>
/// <param name="clock">The clock.</param>
/// <param name="orders">Takes what the host orders, or null for a tunnel that
/// serves no order.</param>
/// <param name="stands">Takes true when a tunnel opened and false when it
/// ended.</param>
internal sealed class DaemonTunnel(
    DaemonPaths paths, LocalLog log, CredentialRenewal renewal, ITunnelTransport transport, DaemonReport report,
    TunnelWaits waits, TimeProvider clock, ITunnelOrders? orders = null, Action<bool>? stands = null) : ITunnelAsk, IDisposable
{
    /// <summary>The longest wait for the host's answer of one frame.</summary>
    private static readonly TimeSpan AnswerWait = TimeSpan.FromSeconds(30);

    private readonly ConcurrentDictionary<(string Kind, int Id), TaskCompletionSource<byte[]>> _asked = new();

    private readonly SemaphoreSlim _turn = new(1, 1);

    private readonly Lock _gate = new();

    private CancellationTokenSource? _round;

    // The tunnel that stands now, or null.
    private volatile Standing? _standing;

    // The code of the last end or failed open, or null where none followed the
    // last open.
    private volatile string? _failure;

    private int _asks;

    private TaskCompletionSource _enrolled = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>A tunnel stands.</summary>
    internal const string Open = "open";

    /// <summary>No tunnel stands, and none failed yet.</summary>
    internal const string Connecting = "connecting";

    /// <summary>No tunnel stands, and the last one ended or did not
    /// open.</summary>
    internal const string Closed = "closed";

    /// <summary>The state of the tunnel, and the code of its last end.
    /// Removal of this results in a <c>status</c> that reads the credential
    /// alone, so a network that blocks the tunnel reads as a computer in
    /// order.</summary>
    internal (string State, string? Reason) Standings =>
        _standing is not null ? (Open, null) : _failure is { } code ? (Closed, code) : (Connecting, null);

    /// <summary>Frees the turn, after <see cref="RunAsync"/> ended.</summary>
    public void Dispose() => _turn.Dispose();

    /// <summary>The Workspace host of the tunnel that stands, or null.</summary>
    internal string? WorkspaceHost => _standing?.WorkspaceHost;

    /// <inheritdoc/>
    public async Task<byte[]> AskAsync(byte[] frame, CancellationToken cancellationToken) =>
        await (_standing ?? throw new IOException("No tunnel stands.")).AskAsync(frame, cancellationToken);

    /// <summary>Starts the tunnel of a Machine that enrolled while the
    /// daemon runs.</summary>
    internal void Enrolled()
    {
        report.Event(DaemonReport.MachineEnrolled);
        _enrolled.TrySetResult();
    }

    /// <summary>Ends the tunnel, runs <paramref name="act"/> while none can
    /// open, and starts again from the stored Machine.</summary>
    internal async Task<T> EndedAsync<T>(Func<Task<T>> act, CancellationToken cancellationToken)
    {
        // THE PLACE IN THE QUEUE COMES BEFORE THE END OF THE ROUND, because the
        // turn goes to the waits in their order. Removal of this order results
        // in the next round of a stopped Machine, which takes the turn first
        // and holds it until a `resume`, so `forget` never runs. A cancelled
        // wait leaves the queue and holds no turn.
        var turn = _turn.WaitAsync(cancellationToken);
        lock (_gate)
        {
            // NO CONTINUATION RUNS HERE: `Cancel` would run the next round
            // inside this lock.
            _ = _round?.CancelAsync();
        }
        await turn;
        try
        {
            return await act();
        }
        finally
        {
            _turn.Release();
        }
    }

    /// <summary>Holds the tunnel until <paramref name="stop"/>. No failure of
    /// a tunnel ends the payload.</summary>
    internal async Task RunAsync(CancellationToken stop)
    {
        var failures = 0;
        try
        {
            while (true)
            {
                using var round = CancellationTokenSource.CreateLinkedTokenSource(stop);
                lock (_gate)
                {
                    _round = round;
                }
                try
                {
                    failures = await RoundAsync(failures, round.Token);
                }
                catch (OperationCanceledException) when (!stop.IsCancellationRequested && round.IsCancellationRequested)
                {
                    log.Write("tunnel-ended");
                    failures = 0;
                }
                finally
                {
                    lock (_gate)
                    {
                        _round = null;
                    }
                }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            // The payload stops.
        }
    }

    /// <summary>One read of the stored Machine, one tunnel to its end, and the
    /// wait after it. It answers the failures in a row.</summary>
    private async Task<int> RoundAsync(int failures, CancellationToken stop)
    {
        // THE SIGNAL IS TAKEN BEFORE THE READ, so an enrolment between the two
        // still wakes the wait.
        var enrolled = Volatile.Read(ref _enrolled).Task;
        await _turn.WaitAsync(stop);
        try
        {
            var (absent, machine) = Stored();
            if (machine is not null)
            {
                await renewal.UnstoppedAsync(machine.Machine, stop);
                // A FAILED GRANT WAITED ALREADY, on its own bound, so no wait of
                // the tunnel follows it.
                if (await TryAsync(machine, stop) is not { } stood)
                {
                    return failures;
                }
                failures = stood ? 1 : failures + 1;
            }
            // A FAILED READ IS A FAILED TRY. An enrolled computer refuses a
            // second enrolment, so a wait for one here results in a Machine
            // that stays offline until the service starts again.
            else if (!absent)
            {
                failures++;
            }
            if (!absent)
            {
                enrolled = null;
            }
        }
        finally
        {
            _turn.Release();
        }
        if (enrolled is not null)
        {
            await enrolled.WaitAsync(stop);
            Volatile.Write(ref _enrolled, new(TaskCreationOptions.RunContinuationsAsynchronously));
            return failures;
        }
        await Task.Delay(waits.After(failures, Random.Shared.NextDouble()), clock, stop);
        return failures;
    }

    /// <summary>The stored Machine, and whether this computer holds none. A
    /// file that stands and does not read answers no Machine and is not
    /// absent.</summary>
    private (bool Absent, StoredMachine? Machine) Stored()
    {
        try
        {
            return (false, JsonSerializer.Deserialize(File.ReadAllBytes(paths.Machine), DaemonJson.Default.StoredMachine)
                ?? throw new InvalidDataException("The stored Machine is null."));
        }
        catch (Exception missing) when (missing is FileNotFoundException or DirectoryNotFoundException)
        {
            return (true, null);
        }
        catch (Exception failure) when (
            failure is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            log.Write("machine-unread", failure.GetType().Name);
            return (false, null);
        }
    }

    /// <summary>One credential and one tunnel, to its end. It answers whether
    /// the tunnel stood for one report pause, so a tunnel that ends as soon as
    /// it opens counts as a failure and the next wait is longer. It answers
    /// null where the grant gave no credential.</summary>
    private async Task<bool?> TryAsync(StoredMachine machine, CancellationToken stop)
    {
        report.Count(DaemonReport.TunnelAttempts);
        if (await renewal.ObtainAsync(machine, opening: true, stop) is not { } credential)
        {
            return null;
        }
        var opened = false;
        var started = clock.GetTimestamp();
        try
        {
            await using var connection = await transport.OpenAsync(machine.WorkspaceHost, credential, stop);
            Opened(await connection.ReceiveAsync(stop));
            opened = true;
            started = clock.GetTimestamp();
            _failure = null;
            log.Write("tunnel-opened", machine.Machine);
            report.Event(DaemonReport.TunnelOpened);
            renewal.Stands();
            await HoldAsync(machine, credential, connection, stop);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            throw;
        }
        catch (TunnelEndedException refusal)
        {
            _failure = refusal.Code;
            log.Write(opened ? "tunnel-closed" : "tunnel-refused", refusal.Code);
            report.Event(opened ? DaemonReport.TunnelClosed : DaemonReport.TunnelRefused);
        }
        catch (Exception failure)
        {
            // NO MESSAGE, because one of the network stack can carry an
            // address.
            _failure = failure.GetType().Name;
            log.Write(opened ? "tunnel-lost" : "tunnel-failed", failure.GetType().Name);
            report.Count(DaemonReport.TunnelLosses);
            if (opened)
            {
                report.Event(DaemonReport.TunnelLost);
            }
        }
        finally
        {
            if (opened)
            {
                stands?.Invoke(false);
            }
        }
        return opened && clock.GetElapsedTime(started) >= waits.Report;
    }

    /// <summary>Reads the host's first message, and throws the code of a
    /// refused open.</summary>
    private static void Opened(byte[]? message)
    {
        if (message is null)
        {
            throw new IOException("The host answered no open.");
        }
        var (kind, code, _) = Read(message);
        if (kind != "opened" || code is not null)
        {
            throw new TunnelEndedException(code ?? WorkspaceGrant.AnswerUnread);
        }
    }

    /// <summary>Sends the telemetry, keeps the credential current, takes the
    /// orders and reads the host until the tunnel ends. It returns by a throw: the host's close,
    /// a lost connection or the stop.</summary>
    private async Task HoldAsync(
        StoredMachine machine, TunnelCredential credential, ITunnelConnection connection, CancellationToken stop)
    {
        using var ended = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var standing = new Standing(this, machine.WorkspaceHost, connection, ended.Token);
        _standing = standing;
        stands?.Invoke(true);
        Task[] parts =
        [
            ReadAsync(connection, standing, ended.Token),
            ReportAsync(connection, ended.Token),
            ServeAsync(standing, ended.Token),
            renewal.KeepAsync(machine, credential, (frame, token) => AskAsync(connection, frame, token), ended.Token),
        ];
        var first = await Task.WhenAny(parts);
        _standing = null;
        await ended.CancelAsync();
        foreach (var part in parts)
        {
            try
            {
                await part;
            }
            catch (Exception)
            {
                // The first end states the cause, and each other part only
                // follows it.
            }
        }
        await first;
    }

    /// <summary>Sends <paramref name="frame"/> and answers the host's message
    /// of the same kind and number. <b>Each ask takes a number of its own</b>,
    /// which the host answers back. Removal of the number results in a late
    /// answer to an ask that no longer waits, read as the answer to the next
    /// one of its kind.</summary>
    /// <exception cref="TimeoutException">No answer came in time.</exception>
    private async Task<byte[]> AskAsync(ITunnelConnection connection, byte[] frame, CancellationToken ended)
    {
        var kind = Read(frame).Kind ?? throw new InvalidOperationException("The frame names no kind.");
        var ask = (kind, (Interlocked.Increment(ref _asks) & int.MaxValue) is var number and > 0 ? number : 1);
        var answer = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        _asked[ask] = answer;
        try
        {
            await connection.SendAsync(Numbered(frame, ask.Item2), ended);
            return await answer.Task.WaitAsync(AnswerWait, clock, ended);
        }
        finally
        {
            _asked.TryRemove(KeyValuePair.Create(ask, answer));
        }
    }

    /// <summary>Tells the orders of the open, and then holds as long as the
    /// tunnel, because the end of a part ends it.</summary>
    private async Task ServeAsync(Standing standing, CancellationToken ended)
    {
        if (orders is not null)
        {
            await orders.OpenedAsync(standing, ended);
        }
        await Task.Delay(Timeout.InfiniteTimeSpan, clock, ended);
    }

    private async Task ReportAsync(ITunnelConnection connection, CancellationToken ended)
    {
        while (true)
        {
            await connection.SendAsync(report.Take(), ended);
            await Task.Delay(waits.Report, clock, ended);
        }
    }

    private async Task ReadAsync(ITunnelConnection connection, Standing standing, CancellationToken ended)
    {
        while (await connection.ReceiveAsync(ended) is { } message)
        {
            var (kind, code, id) = Read(message);
            if (kind == "close")
            {
                throw new TunnelEndedException(code ?? WorkspaceGrant.AnswerUnread);
            }
            if (kind == OrderKind)
            {
                Take(message, standing, ended);
                continue;
            }
            if (kind is not null && id is { } number)
            {
                if (_asked.TryRemove((kind, number), out var answer))
                {
                    answer.TrySetResult(message);
                }
                else
                {
                    log.Write("tunnel-answer-late", kind);
                }
                continue;
            }
            // EVERY OTHER MESSAGE ENDS NOTHING: a refused telemetry frame is
            // lost.
            log.Write("tunnel-message", code ?? kind ?? WorkspaceGrant.AnswerUnread);
        }
        throw new IOException("The tunnel ended with no close.");
    }

    /// <summary>The kind of an order of the host.</summary>
    private const string OrderKind = "order";

    /// <summary>Hands one order over. It waits for nothing, because the read
    /// loop also brings each answer.</summary>
    private void Take(byte[] message, Standing standing, CancellationToken ended)
    {
        using var document = JsonDocument.Parse(message);
        var root = document.RootElement;
        if (orders is null || Enrolment.Word(root, "order") is not { } order || !root.TryGetProperty("body", out var body))
        {
            log.Write("tunnel-message", OrderKind);
            return;
        }
        orders.Take(order, body.Clone(), standing, ended);
    }

    /// <summary>One tunnel that stands, for whoever asks on it.</summary>
    private sealed class Standing(
        DaemonTunnel tunnel, string workspaceHost, ITunnelConnection connection, CancellationToken ended) : ITunnelAsk
    {
        /// <summary>The host the tunnel goes to.</summary>
        internal string WorkspaceHost { get; } = workspaceHost;

        /// <inheritdoc/>
        public async Task<byte[]> AskAsync(byte[] frame, CancellationToken cancellationToken)
        {
            using var either = CancellationTokenSource.CreateLinkedTokenSource(ended, cancellationToken);
            try
            {
                return await tunnel.AskAsync(connection, frame, either.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new IOException("The tunnel ended before the answer.");
            }
        }
    }

    // A FRAME IS NEVER HTML. The default encoder writes each letter past ASCII
    // as six bytes, so a page of Czech file names passes the host's bound for a
    // frame, and the tunnel ends.
    private static readonly JsonWriterOptions Frame = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>The members of <paramref name="frame"/> with the number of its
    /// ask.</summary>
    private static byte[] Numbered(byte[] frame, int id)
    {
        using var document = JsonDocument.Parse(frame);
        using var numbered = new MemoryStream();
        using (var writer = new Utf8JsonWriter(numbered, Frame))
        {
            writer.WriteStartObject();
            foreach (var member in document.RootElement.EnumerateObject())
            {
                // THE NUMBER IS THIS TUNNEL'S ALONE, so a frame that states one
                // loses it.
                if (!member.NameEquals("id"))
                {
                    member.WriteTo(writer);
                }
            }
            writer.WriteNumber("id", id);
            writer.WriteEndObject();
        }
        return numbered.ToArray();
    }

    /// <summary>The kind and the code of one message, each a word or null, and
    /// the number of the ask it answers, or null.</summary>
    private static (string? Kind, string? Code, int? Id) Read(byte[] message)
    {
        try
        {
            using var document = JsonDocument.Parse(message);
            var root = document.RootElement;
            return (
                Enrolment.Word(root, "kind"), Enrolment.Word(root, "code"),
                root.ValueKind == JsonValueKind.Object && root.TryGetProperty("id", out var id)
                    && id.ValueKind == JsonValueKind.Number && id.TryGetInt32(out var number) ? number : null);
        }
        catch (Exception malformed) when (malformed is JsonException or InvalidOperationException)
        {
            return (null, null, null);
        }
    }
}
