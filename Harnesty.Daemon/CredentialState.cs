using System.Text.Json;

namespace Harnesty.Daemon;

// THE LOCAL RECORD OF THE MACHINE'S CREDENTIAL (spec 0628, the supervisor
// renews its credential, §2.3): the last end of the grant, and never the
// credential, the key or the assertion (invariant 11). `status` reads it, and
// a recorded stop holds each later supervisor back until a person runs
// `resume`.
//
// A RECORD BELONGS TO ONE MACHINE. A record that names another Machine counts
// as none, so a computer that enrolled again never starts stopped.

/// <summary>The last end of the grant of one Machine.</summary>
/// <param name="Machine">The Machine.</param>
/// <param name="State">One of the words below.</param>
/// <param name="Code">The code of the last refusal or failure, where the state
/// has one.</param>
/// <param name="Expires">The expiry of the last credential the grant
/// issued, where the state is <see cref="Renewed"/>.</param>
internal sealed record CredentialState(string Machine, string State, string? Code = null, DateTimeOffset? Expires = null)
{
    /// <summary>No Machine stands on this computer.</summary>
    internal const string Absent = "absent";

    /// <summary>The grant has not ended once yet.</summary>
    internal const string Starting = "starting";

    /// <summary>The last grant issued a credential.</summary>
    internal const string Renewed = "renewed";

    /// <summary>The last grant failed, and another one follows.</summary>
    internal const string Retrying = "retrying";

    /// <summary>The Workspace decided, and no grant follows until a person
    /// runs <c>resume</c>.</summary>
    internal const string Stopped = "stopped";

    /// <summary>The record of <paramref name="machine"/>. A file that does not
    /// read counts as none, and the log names it, because a daemon that waits
    /// on an unread file waits for good.</summary>
    internal static CredentialState Read(DaemonPaths paths, LocalLog log, string machine)
    {
        try
        {
            var stored = JsonSerializer.Deserialize(File.ReadAllBytes(paths.Credential), DaemonJson.Default.CredentialState);
            if (stored?.Machine == machine)
            {
                return stored;
            }
        }
        catch (Exception missing) when (missing is FileNotFoundException or DirectoryNotFoundException)
        {
            // Nothing is recorded yet.
        }
        catch (Exception unread) when (unread is IOException or UnauthorizedAccessException or JsonException)
        {
            log.Write("credential-state-unread", unread.GetType().Name);
        }
        return new CredentialState(machine, Starting);
    }

    /// <summary>Records this end. The file moves into place, so a crash leaves
    /// the last whole record.</summary>
    /// <returns>Whether the record stands on the disk.</returns>
    internal bool Write(DaemonPaths paths, LocalLog log)
    {
        try
        {
            OwnerOnlyFile.Replace(
                paths.CredentialWriting, paths.Credential,
                JsonSerializer.SerializeToUtf8Bytes(this, DaemonJson.Default.CredentialState));
            return true;
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            log.Write("credential-state-unwritten", failure.GetType().Name);
            return false;
        }
    }

    /// <summary>Removes the record.</summary>
    internal static void Clear(DaemonPaths paths) => File.Delete(paths.Credential);
}
