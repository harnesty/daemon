using System.Text.Json;

namespace Harnesty.Daemon;

// THE MACHINE'S CREDENTIAL OVER ITS LIFE (spec 0628, the supervisor renews its
// credential, §2.1 and §2.3). Every grant of the daemon runs here: the first
// after a start, the grant of each reopen, and each renewal of a held tunnel.
//
// ONLY A DECISION STOPS THE GRANT: a 4xx answer that is no 429, with a typed
// code and a `fault` member that is false. The daemon records the stop and
// sends nothing more, after a restart too, until a person acts. After every
// other end the next grant follows a wait that grows to its ceiling.
//
// A PAYLOAD ON TRIAL WRITES NOTHING BEFORE ITS TUNNEL OPENS, and it never
// records a stop (spec 0622, the health-promoted update, §2.6). Removal of this
// results in an old version that reads the new one's stop after the revert and
// stays offline until a person runs `resume`.
//
// THIS CLASS KNOWS NO SUPERVISOR AND NO TUNNEL.

/// <summary>An error answer of the Workspace host or its issuer.</summary>
/// <param name="code">The typed code, or the word of an answer that names
/// none.</param>
/// <param name="decision">Whether the answer stays the same until a person
/// acts.</param>
/// <param name="retryAfter">The wait that a <c>429</c> asks for, or
/// null.</param>
internal sealed class GrantAnswerException(string code, bool decision, TimeSpan? retryAfter)
    : Exception("The Workspace answered: " + code)
{
    /// <summary>The code, which the local log takes.</summary>
    internal string Code { get; } = code;

    /// <summary>Whether the answer stops the grant.</summary>
    internal bool Decision { get; } = decision;

    /// <summary>The least wait before the next grant, or null.</summary>
    internal TimeSpan? RetryAfter { get; } = retryAfter;
}

/// <summary>Obtains the Machine's credential, renews it and presents it.</summary>
/// <param name="paths">The daemon's paths.</param>
/// <param name="log">The local log.</param>
/// <param name="grant">The client-credentials grant.</param>
/// <param name="report">The daemon's telemetry.</param>
/// <param name="settings">The bounds.</param>
/// <param name="clock">The clock.</param>
/// <param name="trial">Whether this process is a new payload on
/// trial.</param>
internal sealed class CredentialRenewal(
    DaemonPaths paths, LocalLog log, WorkspaceGrant grant, DaemonReport report, RenewalSettings settings, TimeProvider clock,
    bool trial = false)
{
    /// <summary>The kind of the message that presents a credential.</summary>
    internal const string PresentKind = "credential.present";

    /// <summary>The answer of a host that does not serve the message
    /// yet.</summary>
    internal const string KindUnknown = "errors.tunnel.kind-unknown";

    /// <summary>The longest sleep of the wait for a renewal, after which the
    /// wall clock is read again. A computer that slept past the instant
    /// otherwise renews that much too late.</summary>
    private static readonly TimeSpan Step = TimeSpan.FromSeconds(15);

    private readonly TunnelWaits _waits = new(settings.First, settings.Ceiling, settings.Ceiling);

    private TaskCompletionSource _resumed = new(TaskCreationOptions.RunContinuationsAsynchronously);

    // The last end of the grant where no file holds it: the disk refused the
    // record, or this payload is on trial.
    private volatile CredentialState? _unrecorded;

    private readonly bool _trial = trial;

    private bool _silent = trial;

    private int _failures;

    /// <summary>The state of <paramref name="machine"/>, for
    /// <c>status</c>.</summary>
    internal CredentialState State(string machine) =>
        _unrecorded is { } held && held.Machine == machine ? held : CredentialState.Read(paths, log, machine);

    /// <summary>Clears the stop, and starts the next grant at once.</summary>
    internal void Resume()
    {
        CredentialState.Clear(paths);
        _unrecorded = null;
        Interlocked.Exchange(ref _resumed, new(TaskCreationOptions.RunContinuationsAsynchronously)).TrySetResult();
    }

    /// <summary>Records what a payload on trial held back, once its tunnel
    /// opened.</summary>
    internal void Stands()
    {
        _silent = false;
        if (_unrecorded is { } held)
        {
            Record(held);
        }
    }

    private void Record(CredentialState state)
    {
        // IT HOLDS IN THIS PROCESS FIRST, so a disk that refuses the record of
        // a stop does not send the question again.
        _unrecorded = state;
        if (!_silent && !(_trial && state.State == CredentialState.Stopped) && state.Write(paths, log))
        {
            _unrecorded = null;
        }
    }

    /// <summary>Waits while a stop of <paramref name="machine"/> is
    /// recorded.</summary>
    internal async Task UnstoppedAsync(string machine, CancellationToken cancellationToken)
    {
        while (true)
        {
            // THE SIGNAL IS TAKEN BEFORE THE READ, so a resume between the two
            // still ends the wait.
            var resumed = Volatile.Read(ref _resumed).Task;
            if (State(machine) is not { State: CredentialState.Stopped } stop)
            {
                return;
            }
            log.Write("credential-stopped", stop.Code);
            await resumed.WaitAsync(cancellationToken);
        }
    }

    /// <summary>One grant for <paramref name="machine"/>. It answers null where
    /// the grant failed: a decision is then recorded as a stop, and the wait
    /// after any other failure is over.</summary>
    /// <param name="machine">The stored Machine.</param>
    /// <param name="opening">Whether a tunnel opens on the credential, so a
    /// failure is a tunnel that did not open.</param>
    /// <param name="cancellationToken">Ends the grant or its wait.</param>
    internal async Task<TunnelCredential?> ObtainAsync(StoredMachine machine, bool opening, CancellationToken cancellationToken)
    {
        string code;
        TimeSpan? least = null;
        try
        {
            var credential = await grant.ObtainAsync(machine, cancellationToken);
            _failures = 0;
            Record(new CredentialState(machine.Machine, CredentialState.Renewed, null, credential.Expires));
            return credential;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (GrantAnswerException answer)
        {
            code = answer.Code;
            least = answer.RetryAfter;
            Failed(opening, "refused", code);
            if (answer.Decision)
            {
                Record(new CredentialState(machine.Machine, CredentialState.Stopped, code));
                return null;
            }
        }
        catch (TunnelEndedException refusal)
        {
            code = refusal.Code;
            Failed(opening, "refused", code);
        }
        catch (Exception failure)
        {
            // THE TYPE NAME ALONE, because a message of the network stack can
            // carry an address, and one of the key store a path. The status of
            // a store that refused is one safe word. Removal of it results in
            // a TPM that no longer loads its key and a log that does not say
            // so.
            code = failure is KeyStoreFailedException refused
                ? $"{nameof(KeyStoreFailedException)} {refused.Status}"
                : failure.GetType().Name;
            Failed(opening, "failed", code);
        }
        Record(new CredentialState(machine.Machine, CredentialState.Retrying, code));
        await PauseAsync(++_failures, least, cancellationToken);
        return null;
    }

    /// <summary>Renews the credential of a held tunnel before each expiry, and
    /// presents each new one, until <paramref name="ended"/>. A stop leaves the
    /// tunnel to its host, which closes it at the expiry.</summary>
    /// <param name="machine">The stored Machine.</param>
    /// <param name="current">The credential that opened the tunnel.</param>
    /// <param name="ask">Sends one message and answers the host's
    /// answer.</param>
    /// <param name="ended">Fires at the end of the tunnel.</param>
    internal async Task KeepAsync(
        StoredMachine machine, TunnelCredential current, Func<byte[], CancellationToken, Task<byte[]>> ask, CancellationToken ended)
    {
        while (true)
        {
            await DueAsync(current, ended);
            TunnelCredential? next = null;
            while (next is null)
            {
                await UnstoppedAsync(machine.Machine, ended);
                next = await ObtainAsync(machine, opening: false, ended);
            }
            current = next;
            await PresentAsync(current, ask, ended);
        }
    }

    /// <summary>Presents <paramref name="credential"/> until the host takes it,
    /// or until its own renewal is due.</summary>
    private async Task PresentAsync(
        TunnelCredential credential, Func<byte[], CancellationToken, Task<byte[]>> ask, CancellationToken ended)
    {
        var frame = Frame(credential);
        for (var failures = 1; !Due(credential); failures++)
        {
            string code;
            try
            {
                if (Refusal(await ask(frame, ended)) is not { } refused)
                {
                    log.Write("credential-presented");
                    return;
                }
                code = refused;
            }
            catch (Exception unanswered) when (unanswered is IOException or TimeoutException)
            {
                code = unanswered.GetType().Name;
            }
            log.Write("credential-present-refused", code);
            // AN OLDER HOST SERVES NO SUCH MESSAGE, and it does not close a
            // tunnel at an expiry either.
            if (code == KindUnknown)
            {
                return;
            }
            await PauseAsync(failures, null, ended);
        }
    }

    /// <summary>Null where the host answered <c>ok</c>, and its code or
    /// <see cref="WorkspaceGrant.AnswerUnread"/> otherwise.</summary>
    internal static string? Refusal(byte[] answer)
    {
        try
        {
            using var document = JsonDocument.Parse(answer);
            var root = document.RootElement;
            return Enrolment.Word(root, "code")
                ?? (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.True
                    ? null
                    : WorkspaceGrant.AnswerUnread);
        }
        catch (Exception malformed) when (malformed is JsonException or InvalidOperationException)
        {
            return WorkspaceGrant.AnswerUnread;
        }
    }

    private static byte[] Frame(TunnelCredential credential)
    {
        using var text = new MemoryStream();
        using (var writer = new Utf8JsonWriter(text))
        {
            writer.WriteStartObject();
            writer.WriteString("kind", PresentKind);
            writer.WriteString("credential", credential.Value);
            writer.WriteEndObject();
        }
        return text.ToArray();
    }

    /// <summary>The life of <paramref name="credential"/> before its renewal:
    /// up to the lead time, or half of a life that the lead time
    /// covers.</summary>
    private TimeSpan Use(TunnelCredential credential) =>
        credential.Life > settings.Lead ? credential.Life - settings.Lead : credential.Life / 2;

    // TWO CLOCKS, AND THE FIRST ONE DECIDES. The wall clock counts a sleep of
    // the computer, and the other one stands when a person sets the wall clock
    // back.
    private bool Due(TunnelCredential credential) =>
        clock.GetUtcNow() >= credential.Expires - credential.Life + Use(credential)
        || clock.GetElapsedTime(credential.Obtained) >= Use(credential);

    private async Task DueAsync(TunnelCredential credential, CancellationToken cancellationToken)
    {
        while (!Due(credential))
        {
            var left = Use(credential) - clock.GetElapsedTime(credential.Obtained);
            await Task.Delay(left > Step ? Step : left > TimeSpan.Zero ? left : TimeSpan.FromMilliseconds(1), clock, cancellationToken);
        }
    }

    /// <summary>The wait after <paramref name="failures"/> failures in a row,
    /// and never less than <paramref name="least"/>.</summary>
    private Task PauseAsync(int failures, TimeSpan? least, CancellationToken cancellationToken)
    {
        var wait = _waits.After(failures, Random.Shared.NextDouble());
        return Task.Delay(least > wait ? least.Value : wait, clock, cancellationToken);
    }

    /// <summary>Writes one failed grant to the log and, where a tunnel waits
    /// for it, to the telemetry.</summary>
    private void Failed(bool opening, string end, string code)
    {
        log.Write((opening ? "tunnel-" : "credential-renewal-") + end, code);
        if (!opening)
        {
            return;
        }
        if (end == "refused")
        {
            report.Event(DaemonReport.TunnelRefused);
        }
        else
        {
            report.Count(DaemonReport.TunnelLosses);
        }
    }
}
