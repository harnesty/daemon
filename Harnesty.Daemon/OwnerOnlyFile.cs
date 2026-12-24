using System.Diagnostics;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Harnesty.Daemon;

// Every directory and file the supervisor creates is readable by its owner,
// the service account, alone (ADR-0172, the daemon is a governed platform,
// decision 4; invariant 11). On Linux and macOS the mode is set at creation,
// so no other account can open the file between its creation and a later
// change of mode. On Windows `DirectoryTrust` gives each directory a protected
// access list, and every file in it takes that list by inheritance.

/// <summary>Creates directories and files that their owner alone
/// reads.</summary>
internal static class OwnerOnlyFile
{
    private const UnixFileMode OwnerReadWrite = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    private const UnixFileMode OwnerDirectory = OwnerReadWrite | UnixFileMode.UserExecute;

    /// <summary>Creates <paramref name="path"/> and its parents where they
    /// are absent. A directory that stands keeps its owner and its mode,
    /// which the service manager set. Windows takes
    /// <see cref="DirectoryTrust"/>.</summary>
    internal static void CreateDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("DirectoryTrust creates each directory on Windows.");
        }
        Directory.CreateDirectory(path, OwnerDirectory);
    }

    /// <summary>
    /// Puts <paramref name="bytes"/> at <paramref name="path"/> through
    /// <paramref name="writing"/>, a file this call creates. <b>It writes over
    /// no file that stands</b>: a file another account made keeps that
    /// account's rights, and a link keeps its target. So the old file at
    /// <paramref name="path"/> stays whole until the new one replaces it, and
    /// a failure removes the new one alone.
    /// </summary>
    internal static void Replace(string writing, string path, ReadOnlySpan<byte> bytes)
    {
        File.Delete(writing);
        try
        {
            using (var stream = new FileStream(writing, Options(FileMode.CreateNew)))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(writing, path, overwrite: true);
        }
        catch
        {
            Discard(writing);
            throw;
        }
    }

    /// <summary>A new empty file at <paramref name="path"/>. A file that stood
    /// there goes first, for the reason <see cref="Replace"/> states.</summary>
    internal static FileStream Create(string path)
    {
        File.Delete(path);
        return new FileStream(path, Options(FileMode.CreateNew));
    }

    /// <summary>Holds the lock at <paramref name="path"/> against every other
    /// process and every other holder until the caller disposes it, or answers
    /// null where it does not have it within <paramref name="wait"/>. The
    /// system frees the lock of a process that ends.</summary>
    internal static FileStream? Lock(string path, TimeSpan wait)
    {
        var options = Options(FileMode.OpenOrCreate);
        options.Share = FileShare.None;
        var began = Stopwatch.GetTimestamp();
        while (true)
        {
            try
            {
                return new FileStream(path, options);
            }
            catch (UnauthorizedAccessException)
            {
                return null;
            }
            // A DISK THAT REFUSES THE FILE answers at once, and only another
            // holder is worth a wait.
            catch (IOException held) when (IsHeld(held) && Stopwatch.GetElapsedTime(began) < wait)
            {
                Thread.Sleep(10);
            }
            catch (IOException)
            {
                return null;
            }
        }
    }

    // THE RUNTIME ANSWERS THE SYSTEM'S OWN CODE: EWOULDBLOCK is 11 on Linux and
    // 35 on macOS, and Windows answers ERROR_SHARING_VIOLATION (dotnet/runtime,
    // Interop.IOErrors.cs and Win32Marshal.cs).
    private static bool IsHeld(IOException failure) =>
        failure.HResult is 11 or 35 or unchecked((int)0x80070020);

    private const UnixFileMode Runnable =
        OwnerDirectory | UnixFileMode.GroupRead | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;

    /// <summary><see cref="AllowRun(string)"/> of an open file.</summary>
    [UnsupportedOSPlatform("windows")]
    internal static void AllowRun(SafeFileHandle file) => File.SetUnixFileMode(file, Runnable);

    /// <summary>Lets the owner write the file and every account run it. The
    /// payload starts a child of its own file under a person's account
    /// (<see cref="FileChild"/>), and its directory still opens for the owner
    /// alone, so no other account finds the file by its path.</summary>
    internal static void AllowRun(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, Runnable);
        }
    }

    /// <summary>Removes a file, where it can.</summary>
    internal static void Discard(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            // The caller reads the failure of the write.
        }
    }

    /// <summary>Appends <paramref name="bytes"/> to <paramref name="path"/>.</summary>
    internal static void Append(string path, ReadOnlySpan<byte> bytes)
    {
        using var stream = new FileStream(path, Options(FileMode.Append));
        stream.Write(bytes);
    }

    /// <summary>Restricts an existing file, such as a socket, to its
    /// owner.</summary>
    internal static void Restrict(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, OwnerReadWrite);
        }
    }

    private static FileStreamOptions Options(FileMode mode)
    {
        var options = new FileStreamOptions { Mode = mode, Access = FileAccess.Write, Share = FileShare.Read };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = OwnerReadWrite;
        }
        return options;
    }
}
