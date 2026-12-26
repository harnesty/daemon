using System.Text.Json;

namespace Harnesty.Daemon;

// WHAT `forget` REMOVES FROM THIS COMPUTER (spec 0628, the supervisor renews
// its credential, §2.3): the private key, the state of the credential and the
// stored Machine. The computer can then enrol again. It sends nothing to the
// Workspace, where the Machine stands until somebody revokes it. A recorded
// stop that names a revoke goes into the reply.
//
// THE STORED MACHINE GOES LAST, because it names what is left to remove: a
// later build reads from it which key store holds the key. A crash before that
// step leaves a Machine whose grant fails for want of its key, and `forget`
// runs again from the start. Removal of the Machine first results in a crash
// that leaves a private key which no later command finds.

/// <summary>Removes the Machine this computer holds.</summary>
/// <param name="paths">The daemon's paths.</param>
/// <param name="log">The local log.</param>
/// <param name="open">Opens the key store that holds the key.</param>
internal sealed class ForgetMachine(DaemonPaths paths, LocalLog log, Func<IMachineKeyStore> open)
{
    /// <summary>The state of a reply whose Machine is removed.</summary>
    internal const string Forgotten = "forgotten";

    /// <summary>The codes of a Workspace that revoked the Machine.</summary>
    private static readonly string[] Revoked = ["errors.credential.subject-retired", "errors.daemon.machine-retired"];

    /// <summary>The key store did not delete the key, so the key still signs
    /// for the Machine until somebody revokes it in the Workspace.</summary>
    internal const string KeyKept = "daemon-forget-key-kept";

    /// <summary>Removes the Machine, or answers
    /// <see cref="CredentialState.Absent"/> where this computer holds none. A
    /// key store that refuses keeps its key, and keeps no Machine, and the reply names
    /// it. The reply gives a reason only where the Workspace revoked the Machine
    /// before.</summary>
    internal ChannelReply Run()
    {
        if (!File.Exists(paths.Machine))
        {
            return new ChannelReply(null, null, State: CredentialState.Absent);
        }
        var stored = Stored();
        string? kept = null;
        try
        {
            open().Delete();
        }
        catch (KeyStoreFailedException refused)
        {
            kept = KeyKept;
            log.Write("key-store-kept-key", refused.Status);
        }
        catch (Exception failure)
        {
            kept = KeyKept;
            log.Write("key-store-kept-key", failure.GetType().Name);
        }
        // THE RECORD KNOWS A REVOKE, and it goes now. Removal of this results in
        // a person who looks in the Workspace for a Machine to revoke that is
        // revoked already.
        var ended = stored is null ? null : CredentialState.Read(paths, log, stored.Machine);
        var revoked = ended is { State: CredentialState.Stopped, Code: { } code } && Revoked.Contains(code) ? code : null;
        CredentialState.Clear(paths);
        // THE LOG NAMES THE MACHINE BEFORE THE FILE GOES, so the identity a
        // person revokes in the Workspace is never lost.
        log.Write("machine-forgotten", stored?.Machine);
        File.Delete(paths.MachineWriting);
        File.Delete(paths.Machine);
        return new ChannelReply(stored?.Machine, null, State: Forgotten, Reason: revoked, KeptKey: kept, Host: stored?.WorkspaceHost);
    }

    /// <summary>The stored Machine, or null where the file does not read. A
    /// file that does not read is forgotten too.</summary>
    private StoredMachine? Stored()
    {
        try
        {
            return StoredMachine.Read(paths);
        }
        catch (Exception unread) when (unread is IOException or UnauthorizedAccessException or JsonException)
        {
            log.Write("machine-unread", unread.GetType().Name);
            return null;
        }
    }
}
