namespace Harnesty.Daemon;

// THE ONE PLACE OF THE DAEMON'S PATHS (spec 0090, the daemon runtime, §5
// item 3 and criterion 24). Every file the supervisor writes and the local
// channel it opens derive here, and no other file of this project joins a
// path. Spec 2661 (the console line run) criterion 6 reads the kept files
// from here, to prove that a console line cannot read them. Removal of this
// results in a path that no test can find.
//
// THE SERVICE MANAGER NAMES THE DIRECTORIES. systemd sets STATE_DIRECTORY,
// LOGS_DIRECTORY and RUNTIME_DIRECTORY for a unit that declares them, and
// each may list more than one directory, separated by a colon, the path
// separator of Linux. This code takes the first. Where the variable is absent, the default of the
// operating system holds, so a person who runs the enrol command reaches the
// channel the service opened.

/// <summary>The directories and files of one daemon.</summary>
/// <param name="State">The directory of the stored Machine and the key
/// store.</param>
/// <param name="Logs">The directory of the local log.</param>
/// <param name="Runtime">The directory of the local channel.</param>
/// <param name="Tpm">The command channel of the TPM 2.0 on Linux: a device,
/// or a Unix domain socket behind the prefix
/// <see cref="TpmChannel.SocketPrefix"/>.</param>
internal sealed record DaemonPaths(string State, string Logs, string Runtime, string Tpm)
{
    /// <summary>The variable that names <see cref="State"/>.</summary>
    internal const string StateVariable = "STATE_DIRECTORY";

    /// <summary>The variable that names <see cref="Logs"/>.</summary>
    internal const string LogsVariable = "LOGS_DIRECTORY";

    /// <summary>The variable that names <see cref="Runtime"/>.</summary>
    internal const string RuntimeVariable = "RUNTIME_DIRECTORY";

    /// <summary>The variable that names <see cref="Tpm"/>. The service
    /// manager of a host whose TPM sits elsewhere sets it.</summary>
    internal const string TpmVariable = "HARNESTY_DAEMON_TPM";

    /// <summary>The resource-manager device, which the kernel creates for a
    /// TPM 2.0 chip alone (spec 3331, the platform key stores, §2.2).</summary>
    private const string TpmDevice = "/dev/tpmrm0";

    /// <summary>The stored Machine id, its client id and the Workspace
    /// host.</summary>
    internal string Machine => Path.Combine(State, "machine.json");

    /// <summary>The file the Machine is written to before it moves to
    /// <see cref="Machine"/>, so a crash leaves no half file there.</summary>
    internal string MachineWriting => Path.Combine(State, "machine.json.new");

    /// <summary>The capabilities a person confirmed on this
    /// computer.</summary>
    internal string Confirmations => Path.Combine(State, "confirmed.json");

    /// <summary>The file they are written to before it moves to
    /// <see cref="Confirmations"/>.</summary>
    internal string ConfirmationsWriting => Path.Combine(State, "confirmed.json.new");

    /// <summary>The lock of that file between two processes of the daemon. It
    /// holds nothing.</summary>
    internal string ConfirmationsLock => Path.Combine(State, "confirmed.lock");

    /// <summary>The folder a person shared on this computer, with the key of
    /// the versions of its files.</summary>
    internal string Share => Path.Combine(State, "shared.json");

    /// <summary>The file it is written to before it moves to
    /// <see cref="Share"/>.</summary>
    internal string ShareWriting => Path.Combine(State, "shared.json.new");

    /// <summary>The lock of that file between two processes of the daemon. It
    /// holds nothing.</summary>
    internal string ShareLock => Path.Combine(State, "shared.lock");

    /// <summary>The last end of the Machine's credential grant, which
    /// <c>status</c> reads. It holds no credential.</summary>
    internal string Credential => Path.Combine(State, "credential.json");

    /// <summary>The file that state is written to before it moves to
    /// <see cref="Credential"/>.</summary>
    internal string CredentialWriting => Path.Combine(State, "credential.json.new");

    /// <summary>The key store, a directory that only the service account
    /// reads.</summary>
    internal string KeyStore => Path.Combine(State, "keys");

    /// <summary>The Machine's private key, in the key store, where the store
    /// is the owner-only file.</summary>
    internal string MachineKey => Path.Combine(KeyStore, "machine.key");

    /// <summary>The file the private key is written to before it moves to
    /// <see cref="MachineKey"/>, so a failed write leaves the key that
    /// stood.</summary>
    internal string MachineKeyWriting => Path.Combine(KeyStore, "machine.key.new");

    /// <summary>The Machine's key wrapped by the TPM of this computer, which
    /// alone can load it, where the store is the TPM.</summary>
    internal string MachineTpmKey => Path.Combine(KeyStore, "machine.tpm");

    /// <summary>The file the wrapped key is written to before it moves to
    /// <see cref="MachineTpmKey"/>, so a crash leaves no half file
    /// there.</summary>
    internal string MachineTpmKeyWriting => Path.Combine(KeyStore, "machine.tpm.new");

    /// <summary>The directory of the two payload slots (spec 0622, the
    /// health-promoted update, §1).</summary>
    internal string Slots => Path.Combine(State, "slots");

    /// <summary>The executable of the slot <paramref name="name"/>.</summary>
    internal string Slot(string name) => Path.Combine(Slots, OperatingSystem.IsWindows() ? name + ".exe" : name);

    /// <summary>The file a payload is downloaded to, before its digest is
    /// checked and it moves to a slot.</summary>
    internal string SlotWriting => Path.Combine(Slots, "download");

    /// <summary>Which slot runs, and what the Workspace has yet to
    /// hear.</summary>
    internal string SlotState => Path.Combine(State, "slots.json");

    /// <summary>The file the slot state is written to before it moves to
    /// <see cref="SlotState"/>.</summary>
    internal string SlotStateWriting => Path.Combine(State, "slots.json.new");

    /// <summary>The local log.</summary>
    internal string Log => Path.Combine(Logs, "daemon.log");

    /// <summary>The local channel, a Unix domain socket.</summary>
    internal string Channel => Path.Combine(Runtime, "supervisor.sock");

    /// <summary>The files the supervisor keeps after an enrolment on the
    /// owner-only file store, which spec 2661 criterion 6 reads. On a TPM
    /// <see cref="MachineTpmKey"/> stands in place of
    /// <see cref="MachineKey"/>.</summary>
    internal IReadOnlyList<string> Kept => [Machine, Log, MachineKey, Credential];

    /// <summary>The paths of this process's environment.</summary>
    internal static DaemonPaths FromEnvironment() => From(Environment.GetEnvironmentVariable);

    /// <summary>The paths that <paramref name="variable"/> names, or the
    /// defaults of the operating system.</summary>
    internal static DaemonPaths From(Func<string, string?> variable)
    {
        ArgumentNullException.ThrowIfNull(variable);
        var (state, logs, runtime) = Defaults();
        return new DaemonPaths(
            First(variable(StateVariable)) ?? state,
            First(variable(LogsVariable)) ?? logs,
            First(variable(RuntimeVariable)) ?? runtime,
            variable(TpmVariable) is { Length: > 0 } tpm ? tpm : TpmDevice);
    }

    /// <summary>Throws where a directory that stands is not the daemon's
    /// alone, and changes nothing. Only Windows lets every account create a
    /// folder where the daemon's directories go. On Linux each default stands
    /// under a folder that root alone writes, and arm MK2 of spec 3331 reads
    /// the macOS ones.</summary>
    /// <exception cref="DirectoryUntrustedException">A directory is
    /// refused.</exception>
    internal void CheckDirectories()
    {
        if (OperatingSystem.IsWindows())
        {
            DirectoryTrust.Check(Guarded(State, KeyStore, Slots, Logs, Runtime), Channel);
        }
    }

    /// <summary>What stops this process from trusting whatever answers on the
    /// local channel, or null where nothing does. The enrol command reads it
    /// before it sends the code, and the supervisor before it takes an answer
    /// for another supervisor's.</summary>
    internal DirectoryFault? ChannelFault() =>
        OperatingSystem.IsWindows() ? DirectoryTrust.CheckChannel(Guarded(Runtime), Channel) : null;

    /// <summary>Creates each directory, readable by its owner alone.</summary>
    /// <exception cref="DirectoryUntrustedException">A directory that stood is
    /// refused.</exception>
    internal void CreateDirectories()
    {
        if (OperatingSystem.IsWindows())
        {
            DirectoryTrust.Secure(Guarded(State, KeyStore, Slots, Logs, Runtime), Runtime, Channel);
            return;
        }
        foreach (var directory in new[] { State, KeyStore, Slots, Logs, Runtime })
        {
            OwnerOnlyFile.CreateDirectory(directory);
        }
    }

    private static IReadOnlyList<string> Guarded(params ReadOnlySpan<string> directories) =>
        WithParents(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), directories);

    /// <summary>Each of <paramref name="directories"/> behind its own parents
    /// below <paramref name="shared"/>, the folder in which every account can
    /// create one. The parents of a directory that the service manager placed
    /// elsewhere are the service manager's.</summary>
    internal static IReadOnlyList<string> WithParents(string shared, params ReadOnlySpan<string> directories)
    {
        var ordered = new List<string>();
        foreach (var directory in directories)
        {
            var chain = new Stack<string>();
            for (var at = directory; at is not null; at = Path.GetDirectoryName(at))
            {
                if (string.Equals(at, shared, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }
                chain.Push(at);
            }
            var below = directory.StartsWith(shared + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
            foreach (var path in below ? chain.ToArray() : [directory])
            {
                if (!ordered.Contains(path, StringComparer.OrdinalIgnoreCase))
                {
                    ordered.Add(path);
                }
            }
        }
        return ordered;
    }

    private static string? First(string? value) =>
        string.IsNullOrEmpty(value) ? null : value.Split(Path.PathSeparator)[0] is { Length: > 0 } first ? first : null;

    private static (string State, string Logs, string Runtime) Defaults()
    {
        if (OperatingSystem.IsWindows())
        {
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Harnesty", "Daemon");
            return (Path.Combine(root, "state"), Path.Combine(root, "logs"), Path.Combine(root, "run"));
        }
        if (OperatingSystem.IsMacOS())
        {
            return ("/Library/Application Support/Harnesty/Daemon", "/Library/Logs/Harnesty/Daemon", "/var/run/harnesty-daemon");
        }
        return ("/var/lib/harnesty-daemon", "/var/log/harnesty-daemon", "/run/harnesty-daemon");
    }
}
