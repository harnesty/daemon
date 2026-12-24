using System.Text.Json;
using System.Text.Json.Serialization;

namespace Harnesty.Daemon;

// THE CHILD'S OWN SIDE. It starts twice under one process id. The first start
// sets the umask, the limits and the bar against new rights, and then replaces
// itself with the same program. Linux keeps that bar for one thread, and the
// runtime holds several before the first line of ours runs. Removal of the
// second start results in threads that can still gain root through a setuid
// program. The first start reads nothing from the pipe, so the order waits there
// for the second.

/// <summary>What one child gets over its pipe.</summary>
/// <param name="Folder">The shared folder, from the computer's own state and
/// never from the order.</param>
/// <param name="Mark">The mark of that folder when it was shared, see
/// <see cref="FileState.Mark"/>.</param>
/// <param name="Root">The word that stands for the folder in every path of an
/// order.</param>
/// <param name="Write">Whether the person gave the right to write.</param>
/// <param name="Key">The key of the versions of the files, from the same
/// state. It travels over this pipe alone: an argument, the environment and a
/// log line all show it to another process.</param>
/// <param name="Order">The order, as it arrived.</param>
internal sealed record FileChildInput(
    string Folder, string Mark, string Root, bool Write, byte[] Key, byte[] Order);

/// <summary>The JSON of the pipe, generated because Native AOT compiles no
/// reflection.</summary>
[JsonSerializable(typeof(FileChildInput))]
internal sealed partial class FileChildJson : JsonSerializerContext;

/// <summary>The entry points of the child.</summary>
internal static class FileChildEntry
{
    /// <summary>The verb of the first start.</summary>
    internal const string EnterVerb = "file-child";

    /// <summary>The verb of the second start.</summary>
    internal const string ServeVerb = "file-child-serve";

    /// <summary>The exit code of a child that did not get, or could not prove,
    /// the bounds it needs.</summary>
    internal const int Refused = 77;

    /// <summary>The most bytes of the child's managed heap, a limit of the
    /// runtime's own. An order past it throws, and the child ends.</summary>
    internal const ulong HeapLimit = 128UL * 1024 * 1024;

    /// <summary>The most memory the whole child may write to, in bytes, a limit
    /// of the kernel. It is RLIMIT_DATA and never RLIMIT_AS, because the runtime
    /// reserves far more address space than it writes to, and a limit on that
    /// results in a child that never starts.</summary>
    internal const ulong MemoryLimit = 512UL * 1024 * 1024;

    private static readonly string[] Capabilities = ["CapInh", "CapPrm", "CapEff", "CapAmb"];

    /// <summary>The first start. It returns only where it failed.</summary>
    internal static int Enter()
    {
        if (OperatingSystem.IsLinux())
        {
            FileChildNative.StartAgainBounded(ServeVerb, HeapLimit, MemoryLimit);
        }
        return Refused;
    }

    /// <summary>The second start: one order in, one answer out.</summary>
    /// <param name="work">The work of the order, which answers the bytes for
    /// the daemon.</param>
    internal static int Serve(Func<FileChildInput, byte[]> work)
    {
        // THE CHECK STANDS BEFORE THE READ, so a child with a root right never
        // sees an order. No other process of the person reads its memory.
        if (!OperatingSystem.IsLinux() || !FileChildNative.HideMemory()
            || !HoldsNoRoot(File.ReadAllLines("/proc/self/status")))
        {
            return Refused;
        }
        using var order = Console.OpenStandardInput();
        if (JsonSerializer.Deserialize(order, FileChildJson.Default.FileChildInput) is not { } input)
        {
            return Refused;
        }
        var answer = work(input);
        using var output = Console.OpenStandardOutput();
        output.Write(answer);
        return 0;
    }

    /// <summary>Whether a process with this <c>/proc/self/status</c> is not
    /// root in any of its ids, holds no capability and can gain none
    /// (proc_pid_status(5), capabilities(7)).</summary>
    internal static bool HoldsNoRoot(IReadOnlyList<string> status)
    {
        string[] Values(string name) =>
            status.FirstOrDefault(line => line.StartsWith(name + ":", StringComparison.Ordinal))
                ?[(name.Length + 1)..].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries) ?? [];

        // The real, the effective, the saved and the file system id.
        bool One(string[] ids) => ids is [var first, ..] && ids.Length == 4 && ids.All(id => id == first);

        var users = Values("Uid");
        return One(users) && users[0] != "0" && One(Values("Gid")) && Values("NoNewPrivs") is ["1"]
            && Capabilities.All(set => Values(set) is [var bits] && bits.All(bit => bit == '0'));
    }
}
