using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE UPDATE (spec 0622, the health-promoted update; ADR-0172, the daemon is a
// governed platform, decision 5). The supervisor asks for the signed manifest,
// verifies it, and puts the payload it names on trial in the slot that does
// not run. The payload that runs carries each message, because it alone holds
// the tunnel, and it decides nothing.
//
// THE ORDER OF ONE TURN IS THE ORDER OF THE RULES: the Workspace first takes
// the outcome of the last update, then the supervisor replaces itself, and
// only then does it look for another version. Removal of the first results in
// a supervisor that restarts with an outcome nobody heard. Removal of the
// second results in a supervisor that falls behind its payloads.

/// <summary>Updates one daemon.</summary>
/// <param name="paths">The daemon's paths.</param>
/// <param name="slots">The two slots.</param>
/// <param name="keeper">Runs the payload.</param>
/// <param name="key">The key the build pins, or null.</param>
/// <param name="settings">The bounds.</param>
/// <param name="log">The local log.</param>
/// <param name="clock">The clock.</param>
/// <param name="room">Answers the free bytes at a directory, or null where the
/// system states none. A test states its own.</param>
internal sealed class Updater(
    DaemonPaths paths, UpdateSlots slots, PayloadKeeper keeper, ECDsa? key, UpdateSettings settings, LocalLog log,
    TimeProvider clock, Func<string, long?>? room = null)
{
    /// <summary>The frame that asks for the manifest.</summary>
    private const string ManifestFrame = """{"kind":"update-manifest"}""";

    /// <summary>The longest wait for the answer of a frame. It is longer than
    /// the payload's own.</summary>
    private static readonly TimeSpan AnswerWait = TimeSpan.FromMinutes(1);

    /// <summary>The longest wait for a download. It is longer than the
    /// payload's own bound.</summary>
    private static readonly TimeSpan FetchWait = Payload.LoadWait + TimeSpan.FromMinutes(5);

    /// <summary>The pause between two looks at the payload's state, and the
    /// shortest pause between two turns.</summary>
    private static readonly TimeSpan Look = TimeSpan.FromSeconds(1);

    /// <summary>The pause before an outcome that nobody took is sent
    /// again.</summary>
    private static readonly TimeSpan ReportAgain = TimeSpan.FromSeconds(30);

    /// <summary>The most refusals of one outcome. A fault or a rate limit of
    /// the host is a refusal that a later try passes, and any other one stays
    /// refused, so the bound frees the next check.</summary>
    private const int MostRefusals = 10;

    /// <summary>The host's code for a frame of a kind it does not
    /// serve.</summary>
    private const string KindUnknown = "errors.tunnel.kind-unknown";

    /// <summary>The loads of one payload that start no trial before it waits as
    /// a failed version does. The second one follows at the next check, so one lost
    /// connection holds back no repair of the security.</summary>
    private const int MostLoads = 2;

    /// <summary>The copies of a payload that an update writes: the slot, and
    /// the file beside the supervisor's own executable.</summary>
    private const int Copies = 2;

    private int _refusals;

    /// <summary>The payload whose loads started no trial yet.</summary>
    private (string Sha256, int Times, long At)? _unloaded;

    /// <summary>Runs the updates until <paramref name="stop"/>. It answers
    /// true at once where it replaced the supervisor's own executable, and
    /// the supervisor then ends. No failure of an update ends the
    /// supervisor.</summary>
    internal async Task<bool> RunAsync(CancellationToken stop)
    {
        if (key is null)
        {
            log.Write("update-key-absent");
            return false;
        }
        var replaces = true;
        long? looked = null;
        while (true)
        {
            var pause = Look;
            try
            {
                await UntilTunnelAsync(stop);
                if (slots.Report is { } report)
                {
                    if (await DeliverAsync(report, stop) is { } again)
                    {
                        await Task.Delay(again, clock, stop);
                    }
                    continue;
                }
                if (replaces)
                {
                    if (slots.ReplaceSupervisor())
                    {
                        log.Write("supervisor-updated", slots.Version);
                        return true;
                    }
                    // ONE TRY A PROMOTION: a directory that takes no write now
                    // takes none in a second.
                    replaces = false;
                }
                var left = looked is { } last ? settings.Check - clock.GetElapsedTime(last) : TimeSpan.Zero;
                if (left <= TimeSpan.Zero)
                {
                    looked = clock.GetTimestamp();
                    replaces = await CheckAsync(key, stop);
                    continue;
                }
                pause = left;
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                return false;
            }
            catch (Exception failure)
            {
                log.Write("update-failed", failure.GetType().Name);
                pause = ReportAgain;
            }
            try
            {
                await Task.Delay(pause, clock, stop);
            }
            catch (OperationCanceledException)
            {
                return false;
            }
        }
    }

    private async Task UntilTunnelAsync(CancellationToken stop)
    {
        while (keeper.Current is not { TunnelOpen: true })
        {
            await Task.Delay(Look, clock, stop);
        }
    }

    /// <summary>Sends one outcome, and forgets it once the host took it, or
    /// refused it <see cref="MostRefusals"/> times. It answers the pause before
    /// the next try, or null where none follows.</summary>
    private async Task<TimeSpan?> DeliverAsync(UpdateReport report, CancellationToken stop)
    {
        var frame = JsonSerializer.Serialize(report, DaemonJson.Default.UpdateReport);
        if (await AskAsync(new PipeMessage(PayloadPipe.Send, Value: frame), AnswerWait, stop) is not { Value: { } answer })
        {
            return ReportAgain;
        }
        if (Code(answer) is { } code)
        {
            log.Write("update-report-refused", code);
            if (code == KindUnknown)
            {
                // AN OLDER HOST, as in a rollback of the Workspace. It refused
                // nothing, so the report waits for one that knows the kind.
                return settings.Check;
            }
            if (++_refusals < MostRefusals)
            {
                return ReportAgain;
            }
        }
        else
        {
            log.Write("update-reported", report.Kind);
        }
        _refusals = 0;
        slots.Reported();
        return null;
    }

    /// <summary>Asks for the manifest once, and runs the update it names. It
    /// answers whether a payload was put on trial.</summary>
    private async Task<bool> CheckAsync(ECDsa pinned, CancellationToken stop)
    {
        if (await AskAsync(new PipeMessage(PayloadPipe.Send, Value: ManifestFrame), AnswerWait, stop) is not { Value: { } text })
        {
            return false;
        }
        ManifestAnswer? answer;
        try
        {
            answer = JsonSerializer.Deserialize(text, DaemonJson.Default.ManifestAnswer);
        }
        catch (JsonException)
        {
            return Refuse("manifest-unread");
        }
        if (answer?.Code is not null)
        {
            // The Workspace serves this Machine no manifest.
            return Refuse(Code(text) ?? "manifest-unread");
        }
        if (answer is { Manifest: null, Signature: null })
        {
            // The channel publishes no release for this Machine.
            return false;
        }
        var (payload, refusal) = UpdatePayload.Read(pinned, answer?.Manifest, answer?.Signature);
        if (payload is null)
        {
            return Refuse(refusal!);
        }
        if (!slots.Wants(payload, answer!.Pinned, settings.Retry, clock.GetUtcNow()))
        {
            return false;
        }
        if (_unloaded is { } last && last.Sha256 == payload.Sha256 && last.Times >= MostLoads
            && clock.GetElapsedTime(last.At) < settings.Retry)
        {
            return false;
        }
        // THE ROOM IS READ BEFORE THE LOAD. Removal of this results in a full
        // disk that loads the same payload again and again, and the Workspace
        // pays for each one.
        if ((room ?? Room)(paths.Slots) is { } free && free < Copies * payload.Size)
        {
            log.Write("update-no-room", payload.Version);
            return false;
        }
        log.Write("update-found", payload.Version);
        var fetch = new PipeMessage(PayloadPipe.Fetch, payload.Sha256, paths.SlotWriting, Size: payload.Size);
        // A LOAD COUNTS BEFORE IT STARTS, and only the start of its trial takes
        // the count back. Removal of this results in a file that something on
        // this computer removes, and that is loaded and paid again at each
        // check.
        var before = _unloaded;
        _unloaded = (
            payload.Sha256, before is { } prior && prior.Sha256 == payload.Sha256 ? prior.Times + 1 : 1, clock.GetTimestamp());
        if (await AskAsync(fetch, FetchWait, stop) is not { Name: null } and var failed)
        {
            // AN OLDER PAYLOAD LEAVES ITS HALF FILE, so this half removes it
            // too.
            OwnerOnlyFile.Discard(paths.SlotWriting);
            if (failed?.Name is { } word
                && (word == Payload.Refused || word.StartsWith(TunnelTransport.StatusWord, StringComparison.Ordinal)))
            {
                // The host sent no byte of the payload.
                _unloaded = before;
            }
            return false;
        }
        string? slot;
        try
        {
            slot = slots.Stage(payload);
        }
        catch (Exception refused) when (refused is IOException or UnauthorizedAccessException)
        {
            return Refuse("slot-refused");
        }
        if (slot is null)
        {
            return Refuse("payload-digest");
        }
        await UntilIdleAsync(stop);
        await keeper.TryAsync(
            new PayloadTrial(
                () => Startable(slot, payload), settings.Probation,
                endedLiveWork => slots.Promoted(slot, payload, endedLiveWork),
                (fact, endedLiveWork) => slots.Reverted(payload, fact, endedLiveWork, clock.GetUtcNow())),
            stop);
        return true;
    }

    private static long? Room(string directory)
    {
        try
        {
            return new DriveInfo(directory).AvailableFreeSpace;
        }
        catch (Exception unread) when (unread is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // A load that finds no room then fails by itself.
            return null;
        }
    }

    /// <summary>The file a trial starts, or null. A <c>forget</c> can run
    /// during the download, and a new payload then reaches no Workspace, so its
    /// trial would record a sound version as faulty.</summary>
    private string? Startable(string slot, UpdatePayload payload)
    {
        var enrolled = File.Exists(paths.Machine);
        var path = enrolled ? slots.Candidate(slot, payload) : null;
        if (path is null)
        {
            _ = Refuse(enrolled ? "slot-changed" : "not-enrolled");
        }
        else
        {
            _unloaded = null;
        }
        return path;
    }

    /// <summary>Waits until the payload runs no order and holds no open data
    /// stream, so an update ends no work of a person. <b>The wait has a bound</b>, because
    /// a computer that is always busy would otherwise never take a repair of
    /// its security.</summary>
    private async Task UntilIdleAsync(CancellationToken stop)
    {
        var began = clock.GetTimestamp();
        while (keeper.Current is { Streams: > 0 } && clock.GetElapsedTime(began) < settings.LiveWork)
        {
            await Task.Delay(Look, clock, stop);
        }
    }

    /// <summary>Gives the payload one errand. The answer holds the word of a
    /// failure, or is null where none came, and the log names both.</summary>
    private async Task<PipeMessage?> AskAsync(PipeMessage errand, TimeSpan bound, CancellationToken stop)
    {
        var answer = keeper.Current is { } payload ? await payload.AskAsync(errand, bound, stop) : null;
        if (answer is { Name: null })
        {
            return answer;
        }
        log.Write("update-" + errand.Kind + "-failed", Enrolment.IsWord(answer?.Name) ? answer!.Name : "no-answer");
        return answer;
    }

    private bool Refuse(string word)
    {
        log.Write("update-refused", word);
        return false;
    }

    /// <summary>The code of the host's message, or null.</summary>
    private static string? Code(string message)
    {
        try
        {
            using var document = JsonDocument.Parse(Encoding.UTF8.GetBytes(message));
            return Enrolment.Word(document.RootElement, "code");
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
