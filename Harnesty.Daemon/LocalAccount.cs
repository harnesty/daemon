using System.Runtime.InteropServices;
using System.Text;

namespace Harnesty.Daemon;

/// <summary>One account of this computer, as the system's own account service
/// states it, a directory service included (getpwnam_r(3)).</summary>
/// <param name="User">Its number.</param>
/// <param name="Home">Its home folder.</param>
internal sealed record LocalAccount(uint User, string Home)
{
    /// <summary>The first number of a person's account (login.defs(5),
    /// UID_MIN).</summary>
    private const uint FirstPerson = 1000;

    /// <summary>The account `nobody`.</summary>
    private const uint Nobody = 65534;

    private const int RangeError = 34;

    /// <summary>PATH_MAX, the bytes realpath(3) can write.</summary>
    private const int PathLimit = 4096;

    /// <summary>Whether it is a person's, and never root's or a
    /// service's.</summary>
    internal bool IsPerson => User is >= FirstPerson and not Nobody;

    /// <summary>The account <paramref name="name"/>, or null where the system
    /// knows none.</summary>
    internal static LocalAccount? Find(string name)
    {
        // Only Linux shares a folder.
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }
        for (var length = 4 * 1024; length <= 1024 * 1024; length *= 4)
        {
            var texts = Marshal.AllocHGlobal(length);
            try
            {
                var error = Read(name, out var entry, texts, (nuint)length, out var found);
                if (error == RangeError)
                {
                    continue;
                }
                return error == 0 && found != 0
                    ? new LocalAccount(entry.User, Marshal.PtrToStringUTF8(entry.Home) ?? "")
                    : null;
            }
            finally
            {
                Marshal.FreeHGlobal(texts);
            }
        }
        return null;
    }

    /// <summary>The home folder with each link in its path resolved
    /// (realpath(3)), or null where none is there. On some systems
    /// <c>/home</c> is a link, and the home then has a second path that no
    /// account names.</summary>
    internal string? RealHome()
    {
        if (!OperatingSystem.IsLinux() || Home.Length == 0)
        {
            return null;
        }
        var resolved = new byte[PathLimit];
        return Resolve(Encoding.UTF8.GetBytes(Home + '\0'), resolved) == 0
            ? null
            : Encoding.UTF8.GetString(resolved.AsSpan(0, resolved.AsSpan().IndexOf((byte)0)));
    }

    // struct passwd of glibc and musl on Linux.
    [StructLayout(LayoutKind.Sequential)]
    private struct Entry
    {
        internal nint Name;
        internal nint Password;
        internal uint User;
        internal uint Group;
        internal nint Comment;
        internal nint Home;
        internal nint Shell;
    }

    [DllImport("libc", EntryPoint = "realpath")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint Resolve(byte[] path, [Out] byte[] resolved);

    [DllImport("libc", EntryPoint = "getpwnam_r")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int Read(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string name, out Entry entry, nint texts, nuint length, out nint found);
}
