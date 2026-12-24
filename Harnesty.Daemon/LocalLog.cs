using System.Globalization;
using System.Text;

namespace Harnesty.Daemon;

// The daemon's local log (spec 0090, the daemon runtime, §2). Each line is
// one event: the UTC instant, the event name and, where the event has one,
// a typed code, an identity or a path (LogPath). A line never carries the enrolment code or
// key material (invariant 11). The renewal of spec 0628 (the supervisor
// renews its credential) §2.3 writes its stop code here too.
//
// A LOG THAT TAKES NO LINE NEVER FAILS ITS CALLER. The line goes to standard
// error, which the service manager keeps. Removal of this results in a full
// disk that ends the supervisor.

// ONE PROCESS WRITES THE FILE, the supervisor. An append of .NET writes at the
// offset it read at its open, so two processes that append at once overwrite
// each other. The payload hands each line to the supervisor over PayloadPipe.

/// <summary>The local log of one daemon.</summary>
/// <param name="write">Takes the name and the value of each line.</param>
internal sealed class LocalLog(Action<string, string?> write)
{
    /// <summary>The log over its file, which <see cref="DaemonPaths.Log"/>
    /// names.</summary>
    internal LocalLog(string path)
        : this(ToFile(path))
    {
    }

    /// <summary>Appends one event, with its typed code or identity where it
    /// has one.</summary>
    internal void Write(string name, string? value = null) => write(name, value);

    private static Action<string, string?> ToFile(string path)
    {
        var gate = new Lock();
        return (name, value) => Append(gate, path, name, value);
    }

    private static void Append(Lock gate, string path, string name, string? value)
    {
        var line = string.Create(CultureInfo.InvariantCulture,
            $"{DateTimeOffset.UtcNow:yyyy-MM-ddTHH:mm:ss.fffZ} {name}{(value is null ? "" : " " + LogPath.Show(name, value))}\n");
        lock (gate)
        {
            try
            {
                OwnerOnlyFile.Append(path, Encoding.UTF8.GetBytes(line));
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                Console.Error.Write(line);
            }
        }
    }
}
