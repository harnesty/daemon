using System.Text.Json;

namespace Harnesty.Daemon;

// THE COMPUTER'S OWN LOCK (spec 0621, the daemon capability registry and the
// two-sided enable, §2). A row of the Workspace alone opens nothing here: the
// daemon serves a capability only where a person confirmed it on this
// computer. Removal of this results in a capability that the Workspace side
// turns on with nobody at the computer.
//
// THE SUPERVISOR'S ACCOUNT, ROOT, ALONE WRITES AND READS THE FILE, in a
// directory no other account enters. An unreadable file confirms nothing.
//
// TWO PROCESSES CHANGE THE FILE for a moment of an update: the old payload and
// the new one (spec 0622, the health-promoted update, §2.6). So each change
// runs under one lock of the computer, and the file holds the last order of
// each capability. Removal of either results in a confirmation that one
// process removed and the other writes back.
//
// THE RECORD NAMES ITS MACHINE. A computer that enrols again is a new Machine,
// with no confirmation.

/// <summary>The confirmations of one Machine.</summary>
/// <param name="Machine">The Machine they were given for.</param>
/// <param name="Capabilities">The enable that each one completed, by the key of
/// its capability.</param>
/// <param name="Ended">The last enable that an order ended, by the same key, or
/// null where none did.</param>
internal sealed record StoredConfirmations(
    string Machine, IReadOnlyDictionary<string, DateTimeOffset> Capabilities,
    IReadOnlyDictionary<string, DateTimeOffset>? Ended = null);

/// <summary>What an order to take a capability down found.</summary>
internal enum LocalRemoval
{
    /// <summary>No record of an enable the order ends stands.</summary>
    Over,

    /// <summary>A person confirmed a later enable than the order
    /// ends.</summary>
    LaterStands,

    /// <summary>A record can still stand on the disk.</summary>
    Failed,
}

/// <summary>Reads and writes the confirmations of this computer.</summary>
/// <param name="paths">The daemon's paths.</param>
/// <param name="log">The local log.</param>
internal sealed class LocalConfirmations(DaemonPaths paths, LocalLog log)
{
    /// <summary>The longest wait of a record for the other process. One that
    /// gives up serves nothing.</summary>
    private static readonly TimeSpan RecordWait = TimeSpan.FromSeconds(2);

    // AN ORDER WAITS LONGER THAN A RECORD, because one that gives up leaves the
    // record for the other payload, which then serves what the Workspace turned
    // off. It ends before the teardown's own bound.
    private static readonly TimeSpan OrderWait = TimeSpan.FromSeconds(20);

    private readonly Lock _gate = new();

    // THE LAST ORDER OF EACH CAPABILITY THIS BUILD HOLDS, where the file did
    // not take it. An order can arrive between the Workspace's `ok` and the
    // write of the record. Removal of this results in a record of an enable
    // that is over, and in a capability that is still served where its record
    // cannot be removed.
    private readonly Dictionary<string, DateTimeOffset> _ended = new(StringComparer.Ordinal);

    /// <summary>Whether a person confirmed <paramref name="key"/> here for the
    /// Machine this computer is now.</summary>
    internal bool Holds(string key)
    {
        lock (_gate)
        {
            return Read() is { Machine: not null } stored
                && stored.Capabilities.TryGetValue(key, out var enable)
                && !(Ended(stored, key) is { } ended && enable <= ended);
        }
    }

    /// <summary>
    /// Records that a person confirmed <paramref name="enable"/> of
    /// <paramref name="key"/> for <paramref name="machine"/>, and answers
    /// whether the record stands. It refuses where this computer is another
    /// Machine now, and where an order already ended that enable. A file that
    /// does not read gives way, because it confirms nothing.
    /// </summary>
    internal bool Record(string key, string machine, DateTimeOffset enable)
    {
        // THE FILE'S LOCK COMES BEFORE THE GATE, so a wait for the other
        // process holds back no read of another capability.
        using var held = OwnerOnlyFile.Lock(paths.ConfirmationsLock, RecordWait);
        lock (_gate)
        {
            if (held is null || Enrolled() != machine)
            {
                return false;
            }
            var stored = Read();
            var last = Ended(stored, key);
            // AN ORDER THAT NAMED NO INSTANT ended what stood before it, and
            // a confirmation after it stands.
            if (last != DateTimeOffset.MaxValue && enable <= last)
            {
                return false;
            }
            var records = Copy(stored?.Capabilities);
            records[key] = enable;
            var orders = Copy(stored?.Ended);
            if (last == DateTimeOffset.MaxValue)
            {
                orders.Remove(key);
            }
            if (!Write(machine, records, orders))
            {
                return false;
            }
            if (last == DateTimeOffset.MaxValue)
            {
                _ended.Remove(key);
            }
            return true;
        }
    }

    /// <summary>Forgets each enable of <paramref name="key"/> up to
    /// <paramref name="through"/>, or every one where it is null.</summary>
    /// <param name="key">The capability key.</param>
    /// <param name="through">The last enable that is over.</param>
    /// <param name="held">Whether this build holds the capability, which
    /// bounds what this keeps of the order.</param>
    /// <param name="wait">The longest wait for the other process, or null for
    /// <see cref="OrderWait"/>. <b>The order holds in this process
    /// before the wait.</b></param>
    internal LocalRemoval Forget(string key, DateTimeOffset? through, bool held, TimeSpan? wait = null)
    {
        var last = through ?? DateTimeOffset.MaxValue;
        lock (_gate)
        {
            if (held && !(_ended.TryGetValue(key, out var ended) && ended >= last))
            {
                _ended[key] = last;
            }
        }
        using var locked = OwnerOnlyFile.Lock(paths.ConfirmationsLock, wait ?? OrderWait);
        lock (_gate)
        {
            // A FILE THAT DOES NOT READ can hold the record, so it is never
            // "nothing to remove": after a restart it can read again.
            if (locked is null || Read() is not { } stored)
            {
                return LocalRemoval.Failed;
            }
            if (stored.Machine is null)
            {
                return LocalRemoval.Over;
            }
            var stood = stored.Capabilities.TryGetValue(key, out var enable);
            var later = stood && enable > last;
            var orders = Copy(stored.Ended);
            var ordered = held && !(orders.TryGetValue(key, out var known) && known >= last);
            if ((stood && !later) || ordered)
            {
                var records = Copy(stored.Capabilities);
                if (!later)
                {
                    records.Remove(key);
                }
                if (ordered)
                {
                    orders[key] = last;
                }
                if (Write(stored.Machine, records, orders))
                {
                    // THE FILE HOLDS THE ORDER NOW, for each process.
                    _ended.Remove(key);
                }
                else if (stood && !later)
                {
                    return LocalRemoval.Failed;
                }
            }
            return later ? LocalRemoval.LaterStands : LocalRemoval.Over;
        }
    }

    /// <summary>The last enable of <paramref name="key"/> that an order ended,
    /// from the file or from this process, or null.</summary>
    private DateTimeOffset? Ended(Standing? stored, string key)
    {
        DateTimeOffset? here = _ended.TryGetValue(key, out var kept) ? kept : null;
        DateTimeOffset? file = stored?.Ended.TryGetValue(key, out var written) == true ? written : null;
        return here is null || file > here ? file : here;
    }

    private static Dictionary<string, DateTimeOffset> Copy(IReadOnlyDictionary<string, DateTimeOffset>? of) =>
        new(of ?? new Dictionary<string, DateTimeOffset>(), StringComparer.Ordinal);

    /// <summary>The Machine this computer is, or null where it is none or its
    /// file does not read.</summary>
    private string? Enrolled() => ReadMachine(out var machine) ? machine : null;

    private bool ReadMachine(out string? machine)
    {
        machine = null;
        try
        {
            if (File.Exists(paths.Machine))
            {
                machine = JsonSerializer.Deserialize(
                    File.ReadAllBytes(paths.Machine), DaemonJson.Default.StoredMachine)?.Machine;
                return machine is not null;
            }
            return true;
        }
        catch (Exception unread) when (unread is IOException or UnauthorizedAccessException or JsonException)
        {
            log.Write("machine-unread", unread.GetType().Name);
            return false;
        }
    }

    /// <summary>The confirmations of the Machine this computer is now, none
    /// where it is no Machine or the file names another one, and null where a
    /// file does not read.</summary>
    private Standing? Read()
    {
        if (!ReadMachine(out var machine))
        {
            return null;
        }
        var none = new Standing(machine, Copy(null), Copy(null));
        try
        {
            if (machine is null || !File.Exists(paths.Confirmations))
            {
                return none;
            }
            if (JsonSerializer.Deserialize(
                File.ReadAllBytes(paths.Confirmations), DaemonJson.Default.StoredConfirmations)
                is { Machine: { } named, Capabilities: { } held } stored)
            {
                return named == machine ? new Standing(machine, held, Copy(stored.Ended)) : none;
            }
            log.Write("capability-confirmations-unread", "form");
        }
        catch (Exception unread) when (unread is IOException or UnauthorizedAccessException or JsonException)
        {
            log.Write("capability-confirmations-unread", unread.GetType().Name);
        }
        return null;
    }

    private sealed record Standing(
        string? Machine, IReadOnlyDictionary<string, DateTimeOffset> Capabilities, Dictionary<string, DateTimeOffset> Ended);

    /// <summary>Writes a new file and moves it over the old one, so a crash
    /// leaves no half record.</summary>
    private bool Write(string machine, Dictionary<string, DateTimeOffset> held, Dictionary<string, DateTimeOffset> ended)
    {
        try
        {
            OwnerOnlyFile.Replace(
                paths.ConfirmationsWriting, paths.Confirmations,
                JsonSerializer.SerializeToUtf8Bytes(
                    new StoredConfirmations(machine, held, ended.Count > 0 ? ended : null), DaemonJson.Default.StoredConfirmations));
            return true;
        }
        catch (Exception unwritten) when (unwritten is IOException or UnauthorizedAccessException)
        {
            log.Write("capability-confirmations-unwritten", unwritten.GetType().Name);
            return false;
        }
    }
}
