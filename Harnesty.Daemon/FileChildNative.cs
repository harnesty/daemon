using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Harnesty.Daemon;

// THE LINUX CALLS OF THE FILE CHILD that the runtime offers nowhere. The
// numbers are those of asm-generic/unistd.h, linux/prctl.h, linux/close_range.h
// and asm-generic/resource.h, the same on x64 and ARM64 (read 2026-12-22).

/// <summary>The native calls of the file child.</summary>
[SupportedOSPlatform("linux")]
internal static class FileChildNative
{
    private const nint CloseRangeCall = 436;
    private const nuint CloseOnExec = 4;
    private const int Dumpable = 4;
    private const int NoNewPrivileges = 38;
    private const int DataLimit = 2;
    private const int CoreLimit = 4;

    /// <summary>Marks every file of this process from descriptor 3 up, so that
    /// no program it starts inherits one. The three standard ones carry the
    /// order, the answer and nothing. A kernel before 5.11 refuses, and then no
    /// child starts.</summary>
    internal static bool CloseFilesAtStart() => SystemCall(CloseRangeCall, 3, uint.MaxValue, CloseOnExec) == 0;

    /// <summary>Bars every other process of the account from the memory of this
    /// one, and the system from a core file that would hold content.</summary>
    internal static bool HideMemory() => ProcessControl(Dumpable, 0, 0, 0, 0) == 0;

    /// <summary>Sets the bounds and replaces this process with its own program
    /// under <paramref name="verb"/>. The runtime's heap limit is the whole
    /// environment. It returns only where a call failed.</summary>
    internal static void StartAgainBounded(string verb, ulong heap, ulong memory)
    {
        // The owner alone reads what the child creates (umask 077).
        _ = SetUmask(0x3F);
        var none = default(Limit);
        var data = new Limit { Soft = memory, Hard = memory };
        if (SetLimit(CoreLimit, in none) != 0 || SetLimit(DataLimit, in data) != 0
            || ProcessControl(NoNewPrivileges, 1, 0, 0, 0) != 0)
        {
            return;
        }
        var program = Marshal.StringToCoTaskMemUTF8(FileChild.OwnProgram);
        var word = Marshal.StringToCoTaskMemUTF8(verb);
        var bound = Marshal.StringToCoTaskMemUTF8(
            "DOTNET_GCHeapHardLimit=0x" + heap.ToString("X", CultureInfo.InvariantCulture));
        _ = Execute(program, [program, word, 0], [bound, 0]);
        Marshal.FreeCoTaskMem(bound);
        Marshal.FreeCoTaskMem(word);
        Marshal.FreeCoTaskMem(program);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Limit
    {
        internal ulong Soft;
        internal ulong Hard;
    }

    [DllImport("libc", EntryPoint = "syscall")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint SystemCall(nint number, nuint first, nuint last, nuint flags);

    [DllImport("libc", EntryPoint = "prctl")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int ProcessControl(int option, nuint second, nuint third, nuint fourth, nuint fifth);

    [DllImport("libc", EntryPoint = "umask")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern uint SetUmask(uint mask);

    [DllImport("libc", EntryPoint = "setrlimit")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int SetLimit(int resource, in Limit limit);

    [DllImport("libc", EntryPoint = "execve")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int Execute(nint path, nint[] arguments, nint[] environment);
}
