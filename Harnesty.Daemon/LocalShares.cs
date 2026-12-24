using System.Security.Cryptography;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE ONE FOLDER A PERSON SHARED ON THIS COMPUTER. Root alone writes and reads
// the file, and no order and no Workspace row changes it. Removal of
// this results in a folder that whoever controls the Workspace side chooses.
//
// THE RECORD NAMES ITS MACHINE. A computer that enrols again shares nothing
// until a person shares again.
//
// THE ROOT AND THE KEY LIVE AS LONG AS THE SHARE STANDS. A person who runs
// `unshare` means "nobody any more", so a later share of the same folder has a
// new root, and an old Mandate opens nothing.
//
// EACH ORDER READS THE FILE, because two payloads can serve during an
// update (spec 0622, the health-promoted update, §2.6), and an `unshare`
// reaches one of them.

/// <summary>The shared folder of one Machine.</summary>
/// <param name="Machine">The Machine it was shared for.</param>
/// <param name="Folder">The folder.</param>
/// <param name="Mark">Its mark, see <see cref="FileState.Mark"/>.</param>
/// <param name="Root">The word that stands for it in every path.</param>
/// <param name="Account">The account the file work runs as.</param>
/// <param name="User">Its number. A name can go to another person after an
/// account is deleted, so a comparison of two accounts reads this.</param>
/// <param name="Write">Whether a write is served.</param>
/// <param name="Key">The key of the versions of its files.</param>
internal sealed record StoredShare(
    string Machine, string Folder, string Mark, string Root, string Account, uint User, bool Write, byte[] Key)
{
    // THE KEY AND THE FOLDER STAND IN NO TEXT OF THIS RECORD, so no log line
    // or message of a failure can hold them.
    /// <inheritdoc/>
    public override string ToString() => $"{nameof(StoredShare)} {Root}";
}

/// <summary>Reads and writes the shared folder of this computer.</summary>
/// <param name="paths">The daemon's paths.</param>
/// <param name="log">The local log.</param>
internal sealed class LocalShares(DaemonPaths paths, LocalLog log)
{
    private const int KeyLength = 32;

    /// <summary>The longest wait of a person's command for the other
    /// process.</summary>
    private static readonly TimeSpan CommandWait = TimeSpan.FromSeconds(2);

    /// <summary>The share that stands for the Machine this computer is now, or
    /// null. A file that does not read shares nothing.</summary>
    internal StoredShare? Read()
    {
        try
        {
            return File.Exists(paths.Share) && File.Exists(paths.Machine)
                && JsonSerializer.Deserialize(File.ReadAllBytes(paths.Share), DaemonJson.Default.StoredShare)
                    is { Folder: not null, Mark: not null, Account: not null, Key.Length: KeyLength } stored
                && FileOrder.IsRoot(stored.Root)
                && StoredMachine.Read(paths).Machine == stored.Machine
                ? stored
                : null;
        }
        catch (Exception unread) when (unread is IOException or UnauthorizedAccessException or JsonException)
        {
            log.Write("share-unread", unread.GetType().Name);
            return null;
        }
    }

    /// <summary>The name of the account that is in use on this Machine where it
    /// is not <paramref name="user"/>, or null. ONE MACHINE WORKS AS ONE ACCOUNT
    /// (founder ruling 2026-11-26, one operating-system user a Machine), and this
    /// is the one place that answers it: a second use of the account joins
    /// <paramref name="stood"/> here. Removal of this results in a computer whose
    /// Agents change from one person's files to another's with no word to
    /// either.</summary>
    /// <param name="stood">The share that stands, or null.</param>
    /// <param name="user">The number of the account a person names now.</param>
    internal static string? OtherAccount(StoredShare? stood, uint user) =>
        stood is not null && stood.User != user ? stood.Account : null;

    /// <summary>Shares <paramref name="folder"/> in place of what stood, and
    /// answers the record. The same folder keeps the root and the key. It
    /// answers no record where it does not write, and the name of the account in
    /// use where that is another one.
    /// <b>The lock is held over the read and the write</b>, so of two commands at
    /// once the second reads what the first shared.</summary>
    internal (StoredShare? Share, string? Other) Share(
        string machine, string folder, string mark, string account, uint user, bool write)
    {
        using var held = OwnerOnlyFile.Lock(paths.ShareLock, CommandWait);
        if (held is null)
        {
            return (null, null);
        }
        var stood = Read();
        if (OtherAccount(stood, user) is { } other)
        {
            return (null, other);
        }
        var kept = stood is not null && stood.Machine == machine && stood.Folder == folder && stood.Mark == mark;
        var share = new StoredShare(
            machine, folder, mark, kept ? stood!.Root : FileOrder.NewRoot(), account, user, write,
            kept ? stood!.Key : RandomNumberGenerator.GetBytes(KeyLength));
        return (Write(share) ? share : null, null);
    }

    /// <summary>Puts <paramref name="before"/> back in place of
    /// <paramref name="share"/>, where that one still stands. It answers
    /// whether <paramref name="share"/> is gone.</summary>
    internal bool TakeBack(StoredShare share, StoredShare? before)
    {
        using var held = OwnerOnlyFile.Lock(paths.ShareLock, CommandWait);
        return held is not null
            && (Read() is not { } stands || stands.Root != share.Root || (before is null ? Remove() : Write(before)));
    }

    /// <summary>Forgets the share, its root and its key, and answers whether
    /// they are gone.</summary>
    internal bool Forget()
    {
        using var held = OwnerOnlyFile.Lock(paths.ShareLock, CommandWait);
        return held is not null && Remove();
    }

    private bool Write(StoredShare share)
    {
        try
        {
            OwnerOnlyFile.Replace(
                paths.ShareWriting, paths.Share, JsonSerializer.SerializeToUtf8Bytes(share, DaemonJson.Default.StoredShare));
            return true;
        }
        catch (Exception unwritten) when (unwritten is IOException or UnauthorizedAccessException)
        {
            log.Write("share-unwritten", unwritten.GetType().Name);
            return false;
        }
    }

    private bool Remove()
    {
        try
        {
            File.Delete(paths.ShareWriting);
            File.Delete(paths.Share);
            return true;
        }
        catch (Exception kept) when (kept is IOException or UnauthorizedAccessException)
        {
            log.Write("share-kept", kept.GetType().Name);
            return false;
        }
    }
}
