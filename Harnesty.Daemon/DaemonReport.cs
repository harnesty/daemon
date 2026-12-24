using System.Globalization;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE DAEMON'S OWN LOGS AND METRICS (spec 1698, the daemon tunnel, §2;
// ADR-0172, the daemon is a governed platform, decision 6). A record is a
// name of a closed set with an instant or a count, so it has no place for a
// path, an account, a code or any value a person typed. The host refuses a
// frame with a name it does not hold, so a new name joins
// `DaemonTelemetry` of Harnesty.Core before a daemon sends it.
//
// A REPORT IS A BEST EFFORT. What the host did not take is lost, because a
// queue on the disk results in a second log of the customer's computer.

/// <summary>Collects what the supervisor reports, and writes each telemetry
/// frame.</summary>
/// <param name="clock">The clock.</param>
internal sealed class DaemonReport(TimeProvider clock)
{
    /// <summary>The supervisor started.</summary>
    internal const string SupervisorStarted = "supervisor-started";

    /// <summary>This computer enrolled.</summary>
    internal const string MachineEnrolled = "machine-enrolled";

    /// <summary>A tunnel opened.</summary>
    internal const string TunnelOpened = "tunnel-opened";

    /// <summary>The Workspace refused an open or a grant.</summary>
    internal const string TunnelRefused = "tunnel-refused";

    /// <summary>A tunnel ended with no close of the host.</summary>
    internal const string TunnelLost = "tunnel-lost";

    /// <summary>The host closed a tunnel.</summary>
    internal const string TunnelClosed = "tunnel-closed";

    /// <summary>The seconds the supervisor ran.</summary>
    internal const string UptimeSeconds = "uptime-seconds";

    /// <summary>The opens the supervisor tried.</summary>
    internal const string TunnelAttempts = "tunnel-attempts";

    /// <summary>The tunnels that ended with no close of the host, and the
    /// opens no host answered.</summary>
    internal const string TunnelLosses = "tunnel-losses";

    /// <summary>The most log records of one frame, the bound of the
    /// host.</summary>
    internal const int MostRecords = 20;

    private readonly Lock _gate = new();

    private readonly Queue<(DateTimeOffset At, string Event)> _events = new();

    private readonly Dictionary<string, long> _counts = new(StringComparer.Ordinal);

    private DateTimeOffset _reported = clock.GetUtcNow();

    /// <summary>Records one event. The oldest record goes where the report
    /// holds <see cref="MostRecords"/>, so a long outage holds no
    /// memory.</summary>
    internal void Event(string name)
    {
        lock (_gate)
        {
            if (_events.Count == MostRecords)
            {
                _events.Dequeue();
            }
            _events.Enqueue((clock.GetUtcNow(), name));
        }
    }

    /// <summary>Adds one to a counter.</summary>
    internal void Count(string name)
    {
        lock (_gate)
        {
            _counts[name] = _counts.GetValueOrDefault(name) + 1;
        }
    }

    /// <summary>The next telemetry frame, which takes every record the report
    /// holds.</summary>
    internal byte[] Take()
    {
        lock (_gate)
        {
            var now = clock.GetUtcNow();
            using var text = new MemoryStream();
            using (var writer = new Utf8JsonWriter(text))
            {
                writer.WriteStartObject();
                writer.WriteString("kind", "telemetry");
                writer.WriteStartArray("logs");
                foreach (var (at, name) in _events)
                {
                    writer.WriteStartObject();
                    writer.WriteString("at", at.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture));
                    writer.WriteString("event", name);
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();
                writer.WriteStartArray("metrics");
                // A CLOCK THAT STEPPED BACK reports no negative count, and one
                // that jumped reports the largest count the host takes.
                Metric(writer, UptimeSeconds, Math.Clamp((long)(now - _reported).TotalSeconds, 0, 1_000_000));
                foreach (var (name, count) in _counts)
                {
                    Metric(writer, name, Math.Min(count, 1_000_000));
                }
                writer.WriteEndArray();
                writer.WriteEndObject();
            }
            _events.Clear();
            _counts.Clear();
            _reported = now;
            return text.ToArray();
        }
    }

    private static void Metric(Utf8JsonWriter writer, string name, long increase)
    {
        writer.WriteStartObject();
        writer.WriteString("name", name);
        writer.WriteNumber("increase", increase);
        writer.WriteEndObject();
    }
}
