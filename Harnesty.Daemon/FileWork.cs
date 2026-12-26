using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Unicode;
using Microsoft.Win32.SafeHandles;

namespace Harnesty.Daemon;

// THE WORK OF ONE FILE ORDER. It runs in the child, under the person's account,
// and knows nothing of the daemon, the tunnel or the state folder. The folder
// comes from the computer's own state, and the order states names below it.
//
// THE FOLDER IS KNOWN BY ITS MARK, so another folder that took its path is not
// shared. Each path resolves beneath the open folder, with no link and no other
// file system.
//
// A NAME THAT STARTS WITH A DOT IS NOT SERVED, at any depth: keys, logins and
// the start files of a shell live there.
//
// A WRITE GOES TO A NEW FILE BESIDE THE OLD ONE, reaches the disk, and takes the
// name in one step. Removal of this results in half a file after a crash or on
// a full disk.

/// <summary>Serves file orders.</summary>
internal static class FileWork
{
    /// <summary>The most bytes of a file, because each part reads the whole
    /// file for its version.</summary>
    internal const int FileLimit = 8 * 1024 * 1024;

    /// <summary>The most bytes of one part.</summary>
    internal const int PartLimit = 32 * 1024;

    /// <summary>The most names of one page.</summary>
    internal const int PageLimit = 200;

    /// <summary>The start of the name of a file that a write has not finished.
    /// Its dot keeps it out of every list.</summary>
    internal const string Unfinished = ".harnesty-write-";

    /// <summary>How old an unfinished file is before a later write removes it:
    /// ten times the longest order.</summary>
    internal static readonly TimeSpan UnfinishedAge = TimeSpan.FromSeconds(10 * FileOrder.MostSeconds);

    /// <summary>The answer to <paramref name="input"/>.</summary>
    /// <exception cref="JsonException">The order is no order.</exception>
    internal static byte[] Serve(FileChildInput input)
    {
        using var body = JsonDocument.Parse(input.Order);
        var order = FileOrder.Read(body.RootElement) ?? throw new JsonException("This is no file order.");
        if (!OperatingSystem.IsLinux())
        {
            return FileAnswer.Refused(order.Order, FileAnswer.Unsupported);
        }
        try
        {
            return Serve(input, order);
        }
        catch (Refusal refused)
        {
            return FileAnswer.Refused(order.Order, refused.Code);
        }
        catch (FileCallException failed)
        {
            return FileAnswer.Refused(order.Order, Code(failed.Error));
        }
    }

    [SupportedOSPlatform("linux")]
    private static byte[] Serve(FileChildInput input, FileOrder order)
    {
        var names = order.Below(input.Root) ?? throw new Refusal(FileAnswer.NotShared);
        if (names.Any(name => name[0] == '.'))
        {
            throw new Refusal(FileAnswer.Denied);
        }
        if (order.Op == FileOp.Write && !input.Write)
        {
            throw new Refusal(FileAnswer.ReadOnly);
        }
        using var folder = Shared(input);
        return order.Op switch
        {
            FileOp.List => List(folder, names, order),
            FileOp.Read => Read(folder, names, order, input.Key),
            _ => Write(folder, names, order, input.Key),
        };
    }

    /// <summary>Opens the shared folder where it is still the one the person
    /// shared.</summary>
    [SupportedOSPlatform("linux")]
    private static SafeFileHandle Shared(FileChildInput input)
    {
        SafeFileHandle folder;
        try
        {
            folder = FileSystemCalls.OpenFolder(input.Folder);
        }
        catch (FileCallException gone) when (gone.Error is FileSystemCalls.NoEntry or FileSystemCalls.NotDirectory or FileSystemCalls.Loop)
        {
            throw new Refusal(FileAnswer.NotShared);
        }
        if (FileSystemCalls.State(folder).Mark != input.Mark)
        {
            folder.Dispose();
            throw new Refusal(FileAnswer.NotShared);
        }
        return folder;
    }

    [SupportedOSPlatform("linux")]
    private static byte[] List(SafeFileHandle folder, IReadOnlyList<string> names, FileOrder order)
    {
        using var listed = OpenFolder(folder, names, FileAnswer.NotAFolder);
        // THE FIRST NAMES AFTER THE LAST PAGE, one more than a page holds, and
        // never the whole folder in memory. Names are ordered by their bytes.
        var after = order.After is null ? null : Encoding.UTF8.GetBytes(order.After);
        var page = new SortedSet<(byte[] Name, FileEntry Entry)>(
            Comparer<(byte[] Name, FileEntry Entry)>.Create((one, other) => one.Name.AsSpan().SequenceCompareTo(other.Name)));
        FileSystemCalls.Names(listed, name =>
        {
            if ((after is not null && name.AsSpan().SequenceCompareTo(after) <= 0)
                || (page.Count > PageLimit && name.AsSpan().SequenceCompareTo(page.Max.Name) >= 0)
                || Entry(listed, name) is not { } entry)
            {
                return;
            }
            page.Add((name, entry));
            if (page.Count > PageLimit + 1)
            {
                page.Remove(page.Max);
            }
        });
        return FileAnswer.Page(order.Order, [.. page.Take(PageLimit).Select(each => each.Entry)], page.Count > PageLimit);
    }

    /// <summary>The entry of <paramref name="name"/>, or null where a list
    /// leaves it out: a dot name, a name no order can state, and everything
    /// that is no regular file and no folder. <b>A page that ends with a name
    /// the server refuses has no next page</b>, so a hidden character leaves
    /// the name out.</summary>
    [SupportedOSPlatform("linux")]
    private static FileEntry? Entry(SafeFileHandle folder, byte[] name)
    {
        if (name is [] or [(byte)'.', ..] || !Utf8.IsValid(name))
        {
            return null;
        }
        var text = Encoding.UTF8.GetString(name);
        if (!FileOrder.IsName(text) || FileOrder.HoldsHidden(text))
        {
            return null;
        }
        try
        {
            var state = FileSystemCalls.State(folder, name);
            // A year no date holds is a damaged state, and not a reason to
            // refuse the whole folder.
            var changed = DateTimeOffset.FromUnixTimeSeconds(Math.Clamp(state.Changed, 0, 253402300799));
            return state.IsFile ? new FileEntry(text, state.Size, changed)
                : state.IsFolder ? new FileEntry(text, null, changed)
                : null;
        }
        catch (FileCallException)
        {
            // It went away, or the account may not ask.
            return null;
        }
    }

    [SupportedOSPlatform("linux")]
    private static byte[] Read(SafeFileHandle folder, IReadOnlyList<string> names, FileOrder order, byte[] key)
    {
        if (names.Count == 0)
        {
            throw new Refusal(FileAnswer.NotAFile);
        }
        var path = string.Join('/', names);
        using var file = OpenFile(folder, path, write: false);
        var (bytes, _) = Text(file);
        // A POSITION INSIDE A CHARACTER moves to its start, and a part ends at
        // the end of one, so each part is text by itself.
        var start = Boundary(bytes, (int)Math.Min(order.Position, bytes.Length));
        var end = Boundary(bytes, Math.Min(start + PartLimit, bytes.Length));
        return FileAnswer.Part(
            order.Order, bytes.AsMemory(start, end - start), Version(key, path, bytes), bytes.Length, end < bytes.Length ? end : null);
    }

    [SupportedOSPlatform("linux")]
    private static byte[] Write(SafeFileHandle folder, IReadOnlyList<string> names, FileOrder order, byte[] key)
    {
        if (names.Count == 0)
        {
            throw new Refusal(FileAnswer.NotAFile);
        }
        var content = order.Content!;
        if (content.Length > FileOrder.WriteLimit)
        {
            throw new Refusal(FileAnswer.TooLarge);
        }
        CheckText(content);
        if (content.Contains((byte)'\r'))
        {
            throw new Refusal(FileAnswer.LineEnds);
        }
        var path = string.Join('/', names);
        var name = names[^1];
        using var parent = OpenFolder(folder, [.. names.SkipLast(1)], FileAnswer.NotFound);
        using var old = order.Replaces is null ? null : OpenFile(parent, name, write: true);
        var before = old is null ? (FileState?)null : Replaceable(old, path, order.Replaces!, key);
        if (old is null && Stands(parent, name) is not null)
        {
            throw new Refusal(FileAnswer.Exists);
        }

        RemoveUnfinished(parent);
        var writing = Unfinished + order.Order;
        using (var file = FileSystemCalls.CreateFile(parent, writing))
        {
            var renamed = false;
            try
            {
                FileSystemCalls.WriteAll(file, content);
                if (before is { } state)
                {
                    FileSystemCalls.CopyRights(old!, file, state);
                }
                FileSystemCalls.Flush(file);
                // THE LAST LOOK STANDS DIRECTLY BEFORE THE RENAME. A person who
                // saves between the two loses that save.
                if (before is not null && Stands(parent, name) != before)
                {
                    throw new Refusal(FileAnswer.Changed);
                }
                renamed = Rename(parent, writing, name, before is not null);
            }
            finally
            {
                if (!renamed)
                {
                    Discard(parent, writing);
                }
            }
        }
        try
        {
            FileSystemCalls.Flush(parent);
        }
        catch (FileCallException)
        {
            // The name changed, and the disk may not hold the change.
            throw new Refusal(FileAnswer.Failed);
        }
        return FileAnswer.Written(order.Order, Version(key, path, content), content.Length);
    }

    /// <summary>The state of the file that a write replaces, where it may and
    /// where the file is in the state the order names.</summary>
    [SupportedOSPlatform("linux")]
    private static FileState Replaceable(SafeFileHandle old, string path, string replaces, byte[] key)
    {
        var first = FileSystemCalls.State(old);
        if (first is { IsFile: true, Runs: true })
        {
            throw new Refusal(FileAnswer.Runnable);
        }
        // THE OWNER STAYS, and only root gives a file to another account.
        if (first.IsFile && first.User != FileSystemCalls.Account())
        {
            throw new Refusal(FileAnswer.Denied);
        }
        var (bytes, state) = Text(old);
        if (!CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(Version(key, path, bytes)), Encoding.ASCII.GetBytes(replaces)))
        {
            throw new Refusal(FileAnswer.Changed);
        }
        // The content holds no carriage return, so this write would take each
        // one out of the file in silence.
        return bytes.Contains((byte)'\r') ? throw new Refusal(FileAnswer.LineEnds) : state;
    }

    /// <summary>The whole text of <paramref name="file"/> and the state it was
    /// read in.</summary>
    [SupportedOSPlatform("linux")]
    private static (byte[] Bytes, FileState State) Text(SafeFileHandle file)
    {
        // A FILE THAT CHANGES WHILE IT IS READ is read again. Removal of this
        // results in a version of a text that never stood on the disk.
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var state = FileSystemCalls.State(file);
            if (!state.IsFile)
            {
                throw new Refusal(FileAnswer.NotAFile);
            }
            if (state.Links != 1)
            {
                throw new Refusal(state.Links == 0 ? FileAnswer.NotFound : FileAnswer.Denied);
            }
            if (state.Size > FileLimit)
            {
                throw new Refusal(FileAnswer.TooLarge);
            }
            var bytes = FileSystemCalls.ReadAll(file, state.Size, FileLimit);
            if (bytes.Length > FileLimit)
            {
                throw new Refusal(FileAnswer.TooLarge);
            }
            if (FileSystemCalls.State(file) == state)
            {
                CheckText(bytes);
                return (bytes, state);
            }
        }
        throw new Refusal(FileAnswer.Failed);
    }

    private static void CheckText(byte[] bytes)
    {
        if (!Utf8.IsValid(bytes) || bytes.Contains((byte)0))
        {
            throw new Refusal(FileAnswer.NotText);
        }
    }

    /// <summary>The first byte of the character that holds the byte at
    /// <paramref name="position"/>.</summary>
    private static int Boundary(byte[] text, int position)
    {
        while (position > 0 && position < text.Length && (text[position] & 0xC0) == 0x80)
        {
            position--;
        }
        return position;
    }

    /// <summary>
    /// The version of <paramref name="bytes"/> at <paramref name="path"/>
    /// below the root: an HMAC-SHA256 under a key that never leaves the
    /// computer. <b>A plain digest of a short file confirms a guess of its
    /// text.</b> The path goes in with its length in front, so two files with
    /// one text do not show it, and a version of one file replaces no other.
    /// </summary>
    internal static string Version(byte[] key, string path, byte[] bytes)
    {
        var name = Encoding.UTF8.GetBytes(path);
        var length = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(length, name.Length);
        using var hash = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        hash.AppendData(length);
        hash.AppendData(name);
        hash.AppendData(bytes);
        return System.Buffers.Text.Base64Url.EncodeToString(hash.GetHashAndReset());
    }

    [SupportedOSPlatform("linux")]
    private static SafeFileHandle OpenFolder(SafeFileHandle folder, IReadOnlyList<string> names, string notAFolder)
    {
        try
        {
            return FileSystemCalls.OpenFolder(folder, names.Count == 0 ? "." : string.Join('/', names));
        }
        catch (FileCallException failed) when (failed.Error == FileSystemCalls.NotDirectory)
        {
            throw new Refusal(notAFolder);
        }
    }

    [SupportedOSPlatform("linux")]
    private static SafeFileHandle OpenFile(SafeFileHandle folder, string path, bool write)
    {
        try
        {
            return FileSystemCalls.OpenFile(folder, path, write);
        }
        catch (FileCallException busy) when (busy.Error == FileSystemCalls.TextBusy)
        {
            throw new Refusal(FileAnswer.Runnable);
        }
    }

    /// <summary>The state of <paramref name="name"/>, or null where nothing has
    /// that name.</summary>
    [SupportedOSPlatform("linux")]
    private static FileState? Stands(SafeFileHandle folder, string name)
    {
        try
        {
            return FileSystemCalls.State(folder, Encoding.UTF8.GetBytes(name));
        }
        catch (FileCallException none) when (none.Error == FileSystemCalls.NoEntry)
        {
            return null;
        }
    }

    // ONLY AN ERROR THAT PROVES THE OLD STATE TAKES A CODE OF ITS OWN. A file
    // system on a network can rename and then lose the answer, which is
    // `failed`: nobody knows.
    [SupportedOSPlatform("linux")]
    private static bool Rename(SafeFileHandle folder, string from, string to, bool replace)
    {
        try
        {
            FileSystemCalls.Rename(folder, from, to, replace);
            return true;
        }
        catch (FileCallException failed)
        {
            throw failed.Error switch
            {
                FileSystemCalls.AlreadyExists => new Refusal(FileAnswer.Exists),
                FileSystemCalls.Invalid or FileSystemCalls.NoCall => new Refusal(FileAnswer.Unsupported),
                FileSystemCalls.NoEntry or FileSystemCalls.IsDirectory => new Refusal(FileAnswer.Changed),
                FileSystemCalls.AccessDenied or FileSystemCalls.NotPermitted or FileSystemCalls.ReadOnlySystem
                    or FileSystemCalls.NoSpace or FileSystemCalls.QuotaExceeded => new Refusal(Code(failed.Error)),
                _ => new Refusal(FileAnswer.Failed),
            };
        }
    }

    [SupportedOSPlatform("linux")]
    private static void Discard(SafeFileHandle folder, string name)
    {
        try
        {
            FileSystemCalls.Remove(folder, name);
        }
        catch (FileCallException)
        {
            // The next write in this folder removes it.
        }
    }

    /// <summary>
    /// Removes what a killed write left in <paramref name="folder"/>: a regular
    /// file of this account whose whole name has our form. A younger one can
    /// belong to a write that runs, because two payloads serve during an
    /// update. <b>A failure here never fails the write.</b>
    /// </summary>
    [SupportedOSPlatform("linux")]
    private static void RemoveUnfinished(SafeFileHandle folder)
    {
        var over = DateTimeOffset.UtcNow.Subtract(UnfinishedAge).ToUnixTimeSeconds();
        var left = new List<string>();
        try
        {
            FileSystemCalls.Names(folder, name =>
            {
                if (left.Count < PageLimit && Encoding.UTF8.GetString(name) is var text
                    && text.StartsWith(Unfinished, StringComparison.Ordinal) && FileOrder.IsIdentity(text[Unfinished.Length..]))
                {
                    left.Add(text);
                }
            });
            foreach (var name in left)
            {
                if (Stands(folder, name) is { IsFile: true } state && state.Changed < over && state.User == FileSystemCalls.Account())
                {
                    Discard(folder, name);
                }
            }
        }
        catch (FileCallException)
        {
            // The next write in this folder looks again.
        }
    }

    [SupportedOSPlatform("linux")]
    private static string Code(int error) => error switch
    {
        FileSystemCalls.NoEntry or FileSystemCalls.NotDirectory => FileAnswer.NotFound,
        FileSystemCalls.NotPermitted or FileSystemCalls.AccessDenied or FileSystemCalls.CrossDevice
            or FileSystemCalls.ReadOnlySystem or FileSystemCalls.Loop => FileAnswer.Denied,
        FileSystemCalls.IsDirectory or FileSystemCalls.NoDevice => FileAnswer.NotAFile,
        FileSystemCalls.NoSpace or FileSystemCalls.QuotaExceeded => FileAnswer.NoSpace,
        FileSystemCalls.NoCall => FileAnswer.Unsupported,
        _ => FileAnswer.Failed,
    };

    /// <summary>The order ends with a code.</summary>
    private sealed class Refusal(string code) : Exception(code)
    {
        internal string Code { get; } = code;
    }
}
