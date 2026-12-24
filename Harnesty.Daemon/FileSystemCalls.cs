using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Harnesty.Daemon;

// THE LINUX CALLS OF THE FILE WORK (openat2(2), statx(2), getdents64(2),
// rename(2), xattr(7)). The runtime opens a path by its text alone, so each
// check there is over before the open, and a link swapped in between leads out
// of the folder. Here the kernel resolves the whole path beneath an open
// folder, in one call.
//
// A KERNEL WITHOUT openat2 REFUSES, and nothing falls back to an open by text.

/// <summary>A call that failed, with the system's number.</summary>
/// <param name="error">The system's number (errno(3)).</param>
internal sealed class FileCallException(int error) : Exception("A file call failed.")
{
    /// <summary>The system's number.</summary>
    internal int Error => error;
}

/// <summary>What the system states about one file.</summary>
internal readonly record struct FileState(
    uint Mode, uint Links, uint User, uint Group, ulong Inode, long Size, ulong Device,
    long Changed, uint ChangedNanos, long Status, uint StatusNanos, long? Born, uint BornNanos)
{
    /// <summary>Whether it is a regular file.</summary>
    internal bool IsFile => (Mode & 0xF000) == 0x8000;

    /// <summary>Whether it is a folder.</summary>
    internal bool IsFolder => (Mode & 0xF000) == 0x4000;

    /// <summary>Whether it can run: any execute, setuid or setgid
    /// bit.</summary>
    internal bool Runs => (Mode & 0xC49) != 0;

    /// <summary>
    /// The mark by which a folder is known again: its inode and the instant it
    /// was made. <b>A device number alone is no mark</b>: the system gives a
    /// btrfs volume a new one at each mount, which would end every share at a
    /// restart. It stands in only where the file system states no birth.
    /// </summary>
    internal string Mark => Born is { } born
        ? string.Create(CultureInfo.InvariantCulture, $"birth:{Inode}:{born}.{BornNanos}")
        : string.Create(CultureInfo.InvariantCulture, $"device:{Inode}:{Device}");
}

/// <summary>The native calls of the file work.</summary>
[SupportedOSPlatform("linux")]
internal static class FileSystemCalls
{
    internal const int NotPermitted = 1;
    internal const int NoEntry = 2;
    internal const int Interrupted = 4;
    internal const int NoDevice = 6;
    internal const int AccessDenied = 13;
    internal const int AlreadyExists = 17;
    internal const int CrossDevice = 18;
    internal const int NotDirectory = 20;
    internal const int IsDirectory = 21;
    internal const int Invalid = 22;
    internal const int TextBusy = 26;
    internal const int NoSpace = 28;
    internal const int ReadOnlySystem = 30;
    internal const int NoCall = 38;
    internal const int Loop = 40;
    internal const int NoData = 61;
    internal const int NotSupported = 95;
    internal const int QuotaExceeded = 122;

    // fcntl(2). The flag of a folder alone differs between the two
    // architectures.
    private const ulong WriteOnly = 1;
    private const ulong ReadWrite = 2;
    private const ulong Create = 0x40;
    private const ulong Exclusive = 0x80;
    private const ulong NoTerminal = 0x100;
    private const ulong NoBlock = 0x800;
    private const ulong CloseOnExec = 0x80000;

    private static readonly ulong Folder = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 0x4000UL : 0x10000UL;

    private static readonly nint ListCall = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 61 : 217;

    private const nint OpenCall = 437;

    // linux/openat2.h: no other file system, no magic link, no link at all,
    // and nothing above the folder.
    private const ulong NoMagicLinks = 2;
    private const ulong NoLinks = 4;
    private const ulong Beneath = 1 | NoMagicLinks | NoLinks | 8;

    private const int WorkingFolder = -100;
    private const string Acl = "system.posix_acl_access";

    /// <summary>Opens the folder at the absolute <paramref name="path"/>, with
    /// no link in any part of it.</summary>
    internal static SafeFileHandle OpenFolder(string path) =>
        Open(WorkingFolder, path, Folder, 0, NoMagicLinks | NoLinks);

    /// <summary>Opens the folder at <paramref name="path"/> beneath
    /// <paramref name="folder"/>.</summary>
    internal static SafeFileHandle OpenFolder(SafeFileHandle folder, string path) =>
        With(folder, at => Open(at, path, Folder, 0, Beneath));

    /// <summary>Opens the file at <paramref name="path"/> beneath
    /// <paramref name="folder"/>, and never waits for the other end of a
    /// pipe. With <paramref name="write"/> the account must hold the right to
    /// write it too.</summary>
    internal static SafeFileHandle OpenFile(SafeFileHandle folder, string path, bool write) =>
        With(folder, at => Open(at, path, NoBlock | NoTerminal | (write ? ReadWrite : 0), 0, Beneath));

    /// <summary>Creates the file <paramref name="name"/> in
    /// <paramref name="folder"/>, for its owner alone.</summary>
    internal static SafeFileHandle CreateFile(SafeFileHandle folder, string name) =>
        With(folder, at => Open(at, name, WriteOnly | Create | Exclusive, 0x180, Beneath));

    /// <summary>The state of an open file.</summary>
    internal static FileState State(SafeFileHandle file) => With(file, at => State(at, [0], 0x1000));

    /// <summary>The state of <paramref name="name"/> in
    /// <paramref name="folder"/>, of a link itself and never of its
    /// target.</summary>
    internal static FileState State(SafeFileHandle folder, byte[] name) =>
        With(folder, at => State(at, [.. name, 0], 0x100 | 0x800));

    /// <summary>Calls <paramref name="each"/> with the bytes of each name in
    /// <paramref name="folder"/>.</summary>
    internal static void Names(SafeFileHandle folder, Action<byte[]> each) => With(folder, at =>
    {
        var records = new byte[64 * 1024];
        while (true)
        {
            var read = (int)Checked(() => ListEntries(ListCall, at, records, records.Length));
            if (read == 0)
            {
                return true;
            }
            for (var record = 0; record < read;)
            {
                // struct linux_dirent64: inode 8, offset 8, length 2, type 1,
                // and the name up to its NUL.
                var length = BinaryPrimitives.ReadUInt16LittleEndian(records.AsSpan(record + 16));
                var name = records.AsSpan(record + 19, length - 19);
                each(name[..name.IndexOf((byte)0)].ToArray());
                record += length;
            }
        }
    });

    /// <summary>The bytes of <paramref name="file"/>, one more than
    /// <paramref name="limit"/> where it holds more.</summary>
    internal static byte[] ReadAll(SafeFileHandle file, long expected, int limit) => With(file, at =>
    {
        var bytes = new byte[Math.Clamp(expected, 0, limit) + 1];
        var held = 0;
        while (held <= limit)
        {
            if (held == bytes.Length)
            {
                Array.Resize(ref bytes, (int)Math.Min(limit + 1L, bytes.Length * 2L));
            }
            var read = (int)Checked(() => ReadAt(at, ref bytes[held], bytes.Length - held, held));
            if (read == 0)
            {
                break;
            }
            held += read;
        }
        return bytes[..held];
    });

    /// <summary>Writes <paramref name="bytes"/> to the new
    /// <paramref name="file"/>, up to the disk itself.</summary>
    internal static void WriteAll(SafeFileHandle file, byte[] bytes) => With(file, at =>
    {
        for (var written = 0; written < bytes.Length;)
        {
            written += (int)Checked(() => WriteAt(at, ref bytes[written], bytes.Length - written, written));
        }
        return true;
    });

    /// <summary>Flushes <paramref name="file"/> to the disk.</summary>
    internal static void Flush(SafeFileHandle file) => With(file, at => Checked(() => Sync(at)));

    /// <summary>Gives <paramref name="copy"/> the group, the access list and
    /// the mode of <paramref name="from"/>. The mode goes last, because each of
    /// the others can change it, and without its setuid, setgid and sticky
    /// bits, as the system takes them at a write.</summary>
    internal static void CopyRights(SafeFileHandle from, SafeFileHandle copy, FileState state) => With(from, source => With(copy, target =>
    {
        if (State(copy).Group != state.Group)
        {
            Checked(() => ChangeOwner(target, uint.MaxValue, state.Group));
        }
        // A NEW FILE TAKES THE LIST ITS FOLDER HANDS DOWN. Removal of this
        // results in a file that opens to accounts its old state kept out.
        var list = new byte[64 * 1024];
        try
        {
            var length = Checked(() => GetAttribute(source, Acl, list, (nuint)list.Length));
            Checked(() => SetAttribute(target, Acl, list, (nuint)length, 0));
        }
        catch (FileCallException none) when (none.Error is NoData or NotSupported)
        {
            try
            {
                Checked(() => RemoveAttribute(target, Acl));
            }
            catch (FileCallException already) when (already.Error is NoData or NotSupported)
            {
            }
        }
        return Checked(() => ChangeMode(target, state.Mode & 0x1FF));
    }));

    /// <summary>Gives the file <paramref name="from"/> the name
    /// <paramref name="to"/> in one step. Without <paramref name="replace"/> it
    /// refuses where that name stands.</summary>
    internal static void Rename(SafeFileHandle folder, string from, string to, bool replace) =>
        With(folder, at => Checked(() => RenameAt(at, Text(from), at, Text(to), replace ? 0u : 1u)));

    /// <summary>Removes the file <paramref name="name"/>.</summary>
    internal static void Remove(SafeFileHandle folder, string name) =>
        With(folder, at => Checked(() => UnlinkAt(at, Text(name), 0)));

    /// <summary>The account this process runs as.</summary>
    internal static uint Account() => EffectiveUser();

    private static SafeFileHandle Open(int at, string path, ulong flags, ulong mode, ulong resolve)
    {
        var how = new OpenHow { Flags = flags | CloseOnExec, Mode = mode, Resolve = resolve };
        return new SafeFileHandle(
            Checked(() => OpenAt(OpenCall, at, Text(path), in how, (nuint)Marshal.SizeOf<OpenHow>())), ownsHandle: true);
    }

    // struct statx of linux/stat.h, the same on each architecture. The mask
    // asks the basic fields and the birth.
    private static FileState State(int at, byte[] name, int flags)
    {
        var state = new byte[256];
        Checked(() => StatAt(at, name, flags, 0xFFF, state));
        uint Four(int offset) => BinaryPrimitives.ReadUInt32LittleEndian(state.AsSpan(offset));
        ulong Eight(int offset) => BinaryPrimitives.ReadUInt64LittleEndian(state.AsSpan(offset));
        return new FileState(
            BinaryPrimitives.ReadUInt16LittleEndian(state.AsSpan(28)), Four(16), Four(20), Four(24), Eight(32), (long)Eight(40),
            ((ulong)Four(136) << 32) | Four(140), (long)Eight(112), Four(120), (long)Eight(96), Four(104),
            (Four(0) & 0x800) != 0 ? (long)Eight(80) : null, Four(88));
    }

    private static byte[] Text(string text) => [.. Encoding.UTF8.GetBytes(text), 0];

    // The handle stays open for the whole of the call.
    private static T With<T>(SafeFileHandle file, Func<int, T> call)
    {
        var held = false;
        try
        {
            file.DangerousAddRef(ref held);
            return call((int)file.DangerousGetHandle());
        }
        finally
        {
            if (held)
            {
                file.DangerousRelease();
            }
        }
    }

    private static nint Checked(Func<nint> call)
    {
        while (true)
        {
            var answer = call();
            if (answer >= 0)
            {
                return answer;
            }
            if (Marshal.GetLastPInvokeError() is var error && error != Interrupted)
            {
                throw new FileCallException(error);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct OpenHow
    {
        internal ulong Flags;
        internal ulong Mode;
        internal ulong Resolve;
    }

    [DllImport("libc", EntryPoint = "syscall", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenAt(nint number, nint folder, byte[] path, in OpenHow how, nuint size);

    [DllImport("libc", EntryPoint = "syscall", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint ListEntries(nint number, nint folder, byte[] records, nint size);

    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int StatAt(int folder, byte[] name, int flags, uint mask, byte[] state);

    [DllImport("libc", EntryPoint = "pread", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint ReadAt(int file, ref byte bytes, nint count, long position);

    [DllImport("libc", EntryPoint = "pwrite", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint WriteAt(int file, ref byte bytes, nint count, long position);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int Sync(int file);

    [DllImport("libc", EntryPoint = "fchown", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int ChangeOwner(int file, uint user, uint group);

    [DllImport("libc", EntryPoint = "fchmod", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int ChangeMode(int file, uint mode);

    [DllImport("libc", EntryPoint = "fgetxattr", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint GetAttribute(int file, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, byte[] value, nuint size);

    [DllImport("libc", EntryPoint = "fsetxattr", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int SetAttribute(
        int file, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, byte[] value, nuint size, int flags);

    [DllImport("libc", EntryPoint = "fremovexattr", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int RemoveAttribute(int file, [MarshalAs(UnmanagedType.LPUTF8Str)] string name);

    [DllImport("libc", EntryPoint = "renameat2", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int RenameAt(int fromFolder, byte[] from, int toFolder, byte[] to, uint flags);

    [DllImport("libc", EntryPoint = "unlinkat", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int UnlinkAt(int folder, byte[] name, int flags);

    [DllImport("libc", EntryPoint = "geteuid")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern uint EffectiveUser();
}
