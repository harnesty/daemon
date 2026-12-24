using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE FILE WORK RUNS IN A CHILD PROCESS UNDER THE PERSON'S ACCOUNT, and never
// as root. The daemon starts one child for each order, and the child ends with
// it. Removal of this results in root reading whatever an order names.
//
// WHAT THE RUNTIME DOES AT A START WITH AN ACCOUNT, and what it leaves
// (dotnet/runtime tag v11.0.0, src/native/libs/System.Native/pal_process.c and
// ProcessUtils.Unix.cs, read 2026-12-22). It asks the system for every group of
// the account, then calls setgroups, setgid and setuid in the new process. It
// closes no file, and it refuses its own InheritedHandles together with an
// account. So this side marks each of its files close-on-exec first. It sets
// no umask, no limit and no bar against new rights: FileChildEntry does.
//
// AN ACCOUNT THE SYSTEM DOES NOT KNOW throws there before a process exists, and
// the groups are those of this very moment, so neither falls back to root. The
// runtime asks nobody whether the account expired, so this side does. A locked
// password is no expired account: a person who signs in with a key has one.

/// <summary>How one child ended.</summary>
internal enum FileChildOutcome
{
    /// <summary>It answered.</summary>
    Answered,

    /// <summary>It did not end before the deadline, and it was
    /// killed.</summary>
    Late,

    /// <summary>The caller ended it.</summary>
    Ended,

    /// <summary>It did not start, or it ended without a whole
    /// answer.</summary>
    Failed,
}

/// <summary>The end of one child.</summary>
/// <param name="Outcome">How it ended.</param>
/// <param name="Answer">Its answer, empty where it gave none.</param>
internal sealed record FileChildEnd(FileChildOutcome Outcome, byte[] Answer)
{
    /// <summary>The step that failed, for the local log, or null. It is a word
    /// of this file and never a text of the child, so it holds no path and no
    /// content.</summary>
    internal string? Step { get; init; }
}

/// <summary>The daemon's side of the child.</summary>
internal static class FileChild
{
    /// <summary>The program of a child: the file this very process runs, which
    /// is the payload's. An update runs two payloads from two files, and each
    /// starts its own version. The link opens the file and not its path, so the
    /// closed directory of a slot stops no child.</summary>
    internal const string OwnProgram = "/proc/self/exe";

    /// <summary>The most bytes of an answer. One part of a file and one page
    /// of names both stay under it.</summary>
    internal const int AnswerLimit = 256 * 1024;

    /// <summary>Runs one order in a child under
    /// <paramref name="account"/>.</summary>
    /// <param name="account">The person's account.</param>
    /// <param name="input">The shared folder, the key and the order.</param>
    /// <param name="deadline">How long the child may live.</param>
    /// <param name="ended">Ends the child early.</param>
    /// <param name="program">The program, which a test names.</param>
    internal static async Task<FileChildEnd> RunAsync(
        string account, FileChildInput input, TimeSpan deadline, CancellationToken ended, string program = OwnProgram)
    {
        ArgumentException.ThrowIfNullOrEmpty(account);
        if (!OperatingSystem.IsLinux())
        {
            return Failed("system-unsupported");
        }
        if (Expired(account))
        {
            return Failed("account-expired");
        }
        if (!FileChildNative.CloseFilesAtStart())
        {
            return Failed("files-not-closed");
        }
        using var nowhere = File.OpenHandle("/dev/null", FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
        var start = new ProcessStartInfo(program)
        {
            UserName = account,
            WorkingDirectory = "/",
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            // A FAULT OF THE CHILD can name a path or hold content, so its
            // error output goes nowhere.
            StandardErrorHandle = nowhere,
            KillOnParentExit = true,
        };
        start.ArgumentList.Add(FileChildEntry.EnterVerb);
        start.Environment.Clear();

        using var child = new Process { StartInfo = start };
        try
        {
            child.Start();
        }
        catch (Win32Exception unstarted)
        {
            // An unknown account ends here too.
            return Failed("not-started-" + unstarted.NativeErrorCode.ToString(CultureInfo.InvariantCulture));
        }
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ended);
        limit.CancelAfter(deadline);
        try
        {
            var reading = ReadAsync(child.StandardOutput.BaseStream, limit.Token);
            await WriteAsync(child, input, limit.Token);
            var answer = await reading;
            if (answer is null)
            {
                return Failed("answer-too-long");
            }
            await child.WaitForExitAsync(limit.Token);
            return child.ExitCode == 0
                ? new FileChildEnd(FileChildOutcome.Answered, answer)
                : Failed(child.ExitCode == FileChildEntry.Refused
                    ? "bounds-refused" : "exit-" + child.ExitCode.ToString(CultureInfo.InvariantCulture));
        }
        catch (OperationCanceledException)
        {
            return None(ended.IsCancellationRequested ? FileChildOutcome.Ended : FileChildOutcome.Late);
        }
        finally
        {
            // NO CHILD OUTLIVES ITS ORDER, whatever ended this method.
            if (!child.HasExited)
            {
                child.Kill();
                await child.WaitForExitAsync(CancellationToken.None);
            }
        }
    }

    /// <summary>Whether <paramref name="account"/> is past its last day
    /// (shadow(5), field 8, in days since 1970). An account of a directory
    /// service stands in no local file, and that service answers for
    /// it.</summary>
    private static bool Expired(string account)
    {
        try
        {
            return Expired(account, File.ReadLines("/etc/shadow"), DateTimeOffset.UtcNow);
        }
        catch (FileNotFoundException)
        {
            return false;
        }
        catch (Exception unread) when (unread is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    /// <summary>The same, over the lines of that file.</summary>
    internal static bool Expired(string account, IEnumerable<string> shadow, DateTimeOffset now) =>
        shadow.Select(line => line.Split(':')).FirstOrDefault(fields => fields[0] == account)
            is { Length: > 7 } found
        && found[7].Length > 0
        && (!long.TryParse(found[7], NumberStyles.None, CultureInfo.InvariantCulture, out var day)
            || now.ToUnixTimeSeconds() / 86400 >= day);

    private static FileChildEnd None(FileChildOutcome outcome) => new(outcome, []);

    private static FileChildEnd Failed(string step) => new(FileChildOutcome.Failed, []) { Step = step };

    // A child that ended before it read its order closes the pipe. Its exit
    // states the failure, so the write states none.
    private static async Task WriteAsync(Process child, FileChildInput input, CancellationToken cancellationToken)
    {
        try
        {
            await using var order = child.StandardInput.BaseStream;
            await JsonSerializer.SerializeAsync(order, input, FileChildJson.Default.FileChildInput, cancellationToken);
        }
        catch (IOException)
        {
        }
    }

    /// <summary>The whole answer, or null where it is over the
    /// limit.</summary>
    private static async Task<byte[]?> ReadAsync(Stream output, CancellationToken cancellationToken)
    {
        using var answer = new MemoryStream();
        var part = new byte[16 * 1024];
        int read;
        while ((read = await output.ReadAsync(part, cancellationToken)) > 0)
        {
            if (answer.Length + read > AnswerLimit)
            {
                return null;
            }
            answer.Write(part, 0, read);
        }
        return answer.ToArray();
    }
}
