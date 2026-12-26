using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Harnesty.Daemon;

// THE TWO SLOTS (ADR-0172, the daemon is a governed platform, decision 5;
// spec 0622, the health-promoted update, §1). The payload runs from the
// installed executable until the first promotion, and from a slot after it.
// A new payload always goes to the slot that does not run.
//
// ONE FILE HOLDS THE WHOLE STATE and moves into place, so a crash leaves the
// old state or the new one. A promotion and its report are one write. Removal
// of this results in a promoted version that the Workspace never hears of.
//
// THE STATE NAMES THE INSTALLED EXECUTABLE IT BELONGS TO. A package that
// installed another one starts from that one, so a person who installs a
// newer version gets it.

/// <summary>What the daemon runs, kept over a restart.</summary>
/// <param name="Installed">The digest of the supervisor's own
/// executable.</param>
/// <param name="Current">The promoted payload, or null where the installed
/// executable is the payload.</param>
/// <param name="Failed">The last payload that failed its probation.</param>
/// <param name="Report">The outcome the Workspace has yet to take.</param>
internal sealed record SlotState(string Installed, PromotedPayload? Current, FailedPayload? Failed, UpdateReport? Report);

/// <summary>A promoted payload.</summary>
internal sealed record PromotedPayload(string Slot, string Version, string Sha256);

/// <summary>A payload that failed, and when.</summary>
internal sealed record FailedPayload(string Sha256, DateTimeOffset At);

/// <summary>One outcome of an update, in the form its frame of the tunnel
/// takes.</summary>
/// <param name="Kind"><see cref="Promote"/> or <see cref="Revert"/>.</param>
/// <param name="Version">The version that was promoted, or that
/// failed.</param>
/// <param name="Prior">The version before a promotion.</param>
/// <param name="Fact">The health fact a revert names.</param>
/// <param name="EndedLiveWork">True where the replacement ended open data
/// streams.</param>
internal sealed record UpdateReport(string Kind, string Version, string? Prior, string? Fact, bool EndedLiveWork)
{
    /// <summary>The kind of a promotion.</summary>
    internal const string Promote = "update-promote";

    /// <summary>The kind of a revert.</summary>
    internal const string Revert = "update-revert";
}

/// <summary>The slots of one daemon.</summary>
internal sealed class UpdateSlots
{
    private static readonly string[] Names = ["a", "b"];

    /// <summary>The longest check of a new supervisor.</summary>
    private static readonly TimeSpan CheckWait = TimeSpan.FromMinutes(1);

    private readonly Lock _gate = new();
    private readonly DaemonPaths _paths;
    private readonly LocalLog _log;
    private readonly string _installed;
    private SlotState _state;

    private UpdateSlots(DaemonPaths paths, LocalLog log, string installed, SlotState state)
    {
        _paths = paths;
        _log = log;
        _installed = installed;
        _state = state;
    }

    /// <summary>The slots under <paramref name="paths"/>, for a supervisor that
    /// runs from <paramref name="installed"/>.</summary>
    internal static UpdateSlots Open(DaemonPaths paths, LocalLog log, string installed)
    {
        OwnerOnlyFile.Discard(Aside(installed));
        // A load that a stop cut off leaves its half file.
        OwnerOnlyFile.Discard(paths.SlotWriting);
        var digest = Digest(installed);
        SlotState? stored = null;
        try
        {
            stored = File.Exists(paths.SlotState)
                ? JsonSerializer.Deserialize(File.ReadAllBytes(paths.SlotState), DaemonJson.Default.SlotState)
                : null;
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException or JsonException)
        {
            log.Write("slots-unread", failure.GetType().Name);
        }
        // THE REPORT OUTLIVES A NEW PACKAGE, because it states what happened.
        var state = stored is null || stored.Installed != digest || (stored.Current is { } current && !Names.Contains(current.Slot))
            ? new SlotState(digest, null, null, stored?.Report)
            : stored;
        return new UpdateSlots(paths, log, installed, state);
    }

    /// <summary>The outcome the Workspace has yet to take, or null.</summary>
    internal UpdateReport? Report => Read().Report;

    /// <summary>The version that runs.</summary>
    internal string Version => Read().Current?.Version ?? UpdateSettings.Version;

    /// <summary>The executable to run as the payload. <b>A slot whose bytes
    /// changed after its promotion never runs</b>, and the installed
    /// executable takes its place.</summary>
    internal string Executable()
    {
        if (Read().Current is not { } current)
        {
            return _installed;
        }
        if (Intact(current.Slot, current.Sha256))
        {
            return _paths.Slot(current.Slot);
        }
        _log.Write("slot-refused", current.Version);
        Save(state => state with { Current = null });
        return _installed;
    }

    /// <summary>Whether an update to <paramref name="payload"/> is due: it is
    /// not what runs, and it did not fail within
    /// <paramref name="retry"/>. <b>A lower version is due only where a member
    /// pinned it.</b> Removal of this results in a daemon that goes back to an
    /// older signed version, because one replica of the host reads the releases
    /// later than another, or because a person installed a newer package. A
    /// version with no readable numbers is never due.</summary>
    internal bool Wants(UpdatePayload payload, bool pinned, TimeSpan retry, DateTimeOffset now)
    {
        var state = Read();
        return payload.Version != Version
            && UpdatePayload.Numbers(payload.Version) is { } next
            && (pinned || (UpdatePayload.Numbers(Version) is { } runs && next.CompareTo(runs) > 0))
            && payload.Sha256 != (state.Current?.Sha256 ?? state.Installed)
            && !(state.Failed is { } failed && failed.Sha256 == payload.Sha256 && now - failed.At < retry);
    }

    /// <summary>Moves the downloaded file to the slot that does not run and
    /// answers that slot, or null where the file is not
    /// <paramref name="payload"/>. A refused file changes no slot.</summary>
    internal string? Stage(UpdatePayload payload)
    {
        try
        {
            if (new FileInfo(_paths.SlotWriting).Length != payload.Size || Digest(_paths.SlotWriting) != payload.Sha256)
            {
                return null;
            }
            OwnerOnlyFile.AllowRun(_paths.SlotWriting);
            var idle = Names.First(name => name != Read().Current?.Slot);
            File.Move(_paths.SlotWriting, _paths.Slot(idle), overwrite: true);
            return idle;
        }
        finally
        {
            OwnerOnlyFile.Discard(_paths.SlotWriting);
        }
    }

    /// <summary>Lets a child of <paramref name="program"/> start under a
    /// person's account, where it is the file of a slot. <b>The payload calls
    /// it for itself</b>, because an older supervisor wrote the slot for the
    /// owner alone. Removal of this results in a shared folder that never opens
    /// after an update from a version without files.</summary>
    internal static void OpenToChild(DaemonPaths paths, LocalLog log, string program = FileChild.OwnProgram)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        try
        {
            using var running = Open(program);
            var state = FileSystemCalls.State(running);
            foreach (var slot in Names.Select(paths.Slot).Where(slot => new FileInfo(slot) is { Exists: true, LinkTarget: null }))
            {
                // THE FILE IS COMPARED, AND NOT ITS PATH, because the system
                // states the running program under its real path. A comparison
                // of the text finds no slot where the state directory is a
                // link.
                try
                {
                    using var file = Open(slot);
                    if (FileSystemCalls.State(file) is var other && other.Inode == state.Inode && other.Device == state.Device)
                    {
                        OwnerOnlyFile.AllowRun(file);
                    }
                }
                catch (Exception unread) when (Refused(unread))
                {
                    // One slot that does not read stops no look at the other.
                    log.Write("program-mode-refused", unread.GetType().Name);
                }
            }
            if ((FileSystemCalls.State(running).Mode & (uint)UnixFileMode.OtherExecute) == 0)
            {
                log.Write("program-closed-to-child");
            }
        }
        catch (Exception refused) when (Refused(refused))
        {
            log.Write("program-mode-refused", refused.GetType().Name);
        }

        static bool Refused(Exception failure) => failure is IOException or UnauthorizedAccessException or FileCallException;

        static SafeFileHandle Open(string path) =>
            File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    }

    /// <summary>The executable of <paramref name="slot"/>, read again directly
    /// before its start, or null where its bytes are no longer
    /// <paramref name="payload"/>.</summary>
    internal string? Candidate(string slot, UpdatePayload payload) =>
        Intact(slot, payload.Sha256) ? _paths.Slot(slot) : null;

    /// <summary>Makes <paramref name="slot"/> the one that runs.</summary>
    internal void Promoted(string slot, UpdatePayload payload, bool endedLiveWork)
    {
        var prior = Version;
        Save(state => state with
        {
            Current = new PromotedPayload(slot, payload.Version, payload.Sha256),
            Failed = null,
            Report = new UpdateReport(UpdateReport.Promote, payload.Version, prior, null, endedLiveWork),
        });
    }

    /// <summary>Records that <paramref name="payload"/> failed. The slot that
    /// ran stays the one that runs.</summary>
    internal void Reverted(UpdatePayload payload, string fact, bool endedLiveWork, DateTimeOffset now) =>
        Save(state => state with
        {
            Failed = new FailedPayload(payload.Sha256, now),
            Report = new UpdateReport(UpdateReport.Revert, payload.Version, null, fact, endedLiveWork),
        });

    /// <summary>Forgets the outcome that the Workspace took.</summary>
    internal void Reported() => Save(state => state with { Report = null });

    /// <summary>
    /// Puts the promoted payload in the place of the supervisor's own
    /// executable, and answers whether it did. The service manager then starts
    /// the new one. <b>Only a promoted payload that also passes
    /// <see cref="Supervisor.Check"/> takes the place</b>, because nothing
    /// reverts the code that performs the revert, and a trial runs the payload
    /// half alone.
    /// </summary>
    internal bool ReplaceSupervisor()
    {
        var before = Read();
        if (before.Current is not { } current || current.Sha256 == before.Installed)
        {
            return false;
        }
        var writing = _installed + ".new";
        try
        {
            // THE COPY IS MADE BESIDE THE EXECUTABLE, so the last step is a
            // rename, and it takes the mode and the label of that directory.
            using (var from = File.OpenRead(_paths.Slot(current.Slot)))
            using (var to = OwnerOnlyFile.Create(writing))
            {
                from.CopyTo(to);
                to.Flush(flushToDisk: true);
            }
            if (Digest(writing) != current.Sha256)
            {
                throw new InvalidDataException("The promoted slot changed.");
            }
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(writing, File.GetUnixFileMode(_installed));
            }
            if (!Supervises(writing))
            {
                throw new InvalidDataException("The promoted payload cannot supervise.");
            }
            // THE STATE GOES FIRST. A stop between the two results in a state
            // of another executable, so the installed one runs and updates
            // again.
            Save(state => state with { Installed = current.Sha256 });
            if (OperatingSystem.IsWindows())
            {
                // Windows renames a file that runs, and overwrites none.
                File.Move(_installed, Aside(_installed), overwrite: true);
            }
            File.Move(writing, _installed, overwrite: true);
            return true;
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            OwnerOnlyFile.Discard(writing);
            if (OperatingSystem.IsWindows() && !File.Exists(_installed))
            {
                File.Move(Aside(_installed), _installed);
            }
            Save(state => state with { Installed = before.Installed });
            _log.Write("supervisor-update-failed", failure.GetType().Name);
            return false;
        }
    }

    /// <summary>Whether <paramref name="executable"/> passes its own check. One
    /// that does not start, or does not end within the bound, does
    /// not.</summary>
    private bool Supervises(string executable)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
        };
        start.ArgumentList.Add(Supervisor.CheckVerb);
        try
        {
            using var check = Process.Start(start) ?? throw new InvalidOperationException("The system started no check.");
            check.StandardInput.Close();
            if (check.WaitForExit(CheckWait))
            {
                if (check.ExitCode == 0)
                {
                    return true;
                }
                _log.Write("supervisor-check-failed", check.ExitCode.ToString(CultureInfo.InvariantCulture));
                return false;
            }
            check.Kill(entireProcessTree: true);
            _log.Write("supervisor-check-failed", "overdue");
        }
        catch (Exception failure) when (failure is Win32Exception or InvalidOperationException)
        {
            _log.Write("supervisor-check-failed", failure.GetType().Name);
        }
        return false;
    }

    private static string Aside(string installed) => installed + ".old";

    private SlotState Read()
    {
        lock (_gate)
        {
            return _state;
        }
    }

    // A STATE THE DISK DOES NOT TAKE still holds for this run, so a full disk
    // stops no update that passed.
    private void Save(Func<SlotState, SlotState> change)
    {
        lock (_gate)
        {
            _state = change(_state);
            try
            {
                OwnerOnlyFile.Replace(
                    _paths.SlotStateWriting, _paths.SlotState,
                    JsonSerializer.SerializeToUtf8Bytes(_state, DaemonJson.Default.SlotState));
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                _log.Write("slots-unwritten", failure.GetType().Name);
            }
        }
    }

    private bool Intact(string slot, string digest)
    {
        try
        {
            return Digest(_paths.Slot(slot)) == digest;
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string Digest(string path)
    {
        using var file = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(file));
    }
}
