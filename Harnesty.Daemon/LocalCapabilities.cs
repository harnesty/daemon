using System.Collections.Concurrent;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE CAPABILITIES THIS BUILD HOLDS (spec 0621, the daemon capability registry
// and the two-sided enable, §1). The spec that builds a capability adds it
// here and in `DaemonCapabilityRegistry` of Harnesty.Core, under one key.

/// <summary>One capability of this computer.</summary>
/// <param name="Key">Its registry key.</param>
/// <param name="Precondition">Reads the state of what it needs here, a
/// constant of <see cref="LocalCapabilities"/>.</param>
/// <param name="TakeDown">Ends what the capability started in this process,
/// <b>and nothing that another process of the daemon started</b>, because an
/// update runs two payloads side by side for a moment. A repeat ends nothing
/// more. It runs at the stop of the payload too, and the next use then starts
/// the capability again.</param>
internal sealed record LocalCapability(
    string Key, Func<CancellationToken, Task<string>> Precondition, Func<CancellationToken, Task> TakeDown)
{
    /// <summary>What it does for each order of the Workspace, by the name of
    /// the order, which no other capability takes.</summary>
    internal IReadOnlyDictionary<string, LocalOrder> Orders { get; init; } =
        new Dictionary<string, LocalOrder>(StringComparer.Ordinal);

    /// <summary>Tells the Workspace what a person chose here, at each open and
    /// after each confirmation, or null where there is nothing to tell. It runs
    /// only where this computer serves the capability.</summary>
    internal Func<ITunnelAsk, CancellationToken, Task>? Announce { get; init; }
}

/// <summary>Serves one order.</summary>
/// <param name="body">The body of the order.</param>
/// <param name="tunnel">The tunnel that brought it, which takes its
/// answer.</param>
/// <param name="ended">Fires at the end of that tunnel, and at a teardown of
/// the capability.</param>
internal delegate Task LocalOrder(JsonElement body, ITunnelAsk tunnel, CancellationToken ended);

/// <summary>The capabilities of one daemon.</summary>
/// <param name="capabilities">Each capability.</param>
internal sealed class LocalCapabilities(params IReadOnlyList<LocalCapability> capabilities)
{
    /// <summary>The computer does not hold the precondition.</summary>
    internal const string Declared = "declared";

    /// <summary>The computer holds it, and it does not work yet.</summary>
    internal const string Detected = "detected";

    /// <summary>It works.</summary>
    internal const string Satisfied = "satisfied";

    /// <summary>The longest key.</summary>
    internal const int KeyLimit = 64;

    // ONE CHANGE OF A CAPABILITY AT A TIME. Each confirmation's own report
    // orders the teardown of what stood before it. Removal of this results in
    // a teardown that still runs when the record of the new enable is written:
    // the Workspace shows the capability on, and it is down here.
    private readonly Dictionary<string, SemaphoreSlim> _gates =
        capabilities.ToDictionary(each => each.Key, _ => new SemaphoreSlim(1, 1), StringComparer.Ordinal);

    // THE USES THAT RUN NOW. Each one joins before it reads the lock of this
    // computer, and a teardown removes the record before it ends them. Removal
    // of that order results in a use that starts beside a teardown and
    // outlives it.
    private readonly ConcurrentDictionary<CancellationTokenSource, string> _uses = new();

    /// <summary>The product's capabilities.</summary>
    /// <param name="paths">The daemon's paths.</param>
    /// <param name="log">The local log.</param>
    internal static LocalCapabilities Product(DaemonPaths paths, LocalLog log) => new(
        new FileCapability(new LocalShares(paths, log), log, TimeProvider.System, FileCapability.Child).Capability);

    /// <summary>Each capability.</summary>
    internal IReadOnlyList<LocalCapability> All => capabilities;

    /// <summary>The capability under <paramref name="key"/>, or null.</summary>
    internal LocalCapability? Find(string key) => capabilities.FirstOrDefault(each => each.Key == key);

    /// <summary>
    /// The capability under <paramref name="key"/> where this computer serves
    /// it, or null. <b>Every use of a capability here asks this one</b>, an
    /// order through <see cref="UseAsync"/>, and an order or a row of the
    /// Workspace never stands in for it.
    /// </summary>
    internal LocalCapability? FindServed(string key, LocalConfirmations confirmations) =>
        Find(key) is { } capability && confirmations.Holds(key) ? capability : null;

    /// <summary>Runs <paramref name="use"/> where this computer serves
    /// <paramref name="capability"/>, and answers whether it did. A teardown
    /// ends the use.</summary>
    internal async Task<bool> UseAsync(
        LocalCapability capability, LocalConfirmations confirmations, Func<CancellationToken, Task> use,
        CancellationToken cancellationToken)
    {
        using var ended = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _uses[ended] = capability.Key;
        try
        {
            if (FindServed(capability.Key, confirmations) is null)
            {
                return false;
            }
            await use(ended.Token);
            return true;
        }
        finally
        {
            _uses.TryRemove(ended, out _);
        }
    }

    /// <summary>Ends what <paramref name="capability"/> runs, and keeps its
    /// record.</summary>
    internal async Task StopAsync(LocalCapability capability, CancellationToken cancellationToken)
    {
        foreach (var (use, key) in _uses)
        {
            if (key != capability.Key)
            {
                continue;
            }
            try
            {
                await use.CancelAsync();
            }
            catch (ObjectDisposedException)
            {
                // The use ended by itself.
            }
        }
        await capability.TakeDown(cancellationToken);
    }

    /// <summary>
    /// Ends <paramref name="key"/>, as the Workspace's order
    /// <c>capability.disable</c> or a <c>forget</c> asks, and answers whether
    /// it is down. <b>The record goes first</b>, so a teardown that fails
    /// leaves a capability that is no longer served. Where another process holds
    /// the record, the capability ends first and the removal waits. A key this build does not hold still loses its
    /// record.
    /// <para>
    /// <b>An order never ends an enable later than the instant it names</b>,
    /// because it can arrive after the confirmation of a new one. One that
    /// names no readable instant ends every enable.
    /// </para>
    /// </summary>
    /// <param name="key">The capability key.</param>
    /// <param name="through">The last enable that is over, or null for every
    /// one.</param>
    /// <param name="confirmations">What a person confirmed here.</param>
    /// <param name="cancellationToken">Ends the teardown.</param>
    /// <exception cref="IOException">The teardown ran, and the record could
    /// not be removed.</exception>
    internal async Task<bool> TakeDownAsync(
        string key, DateTimeOffset? through, LocalConfirmations confirmations, CancellationToken cancellationToken)
    {
        var capability = Find(key);
        var gate = _gates.GetValueOrDefault(key);
        if (gate is not null)
        {
            await gate.WaitAsync(cancellationToken);
        }
        try
        {
            var removal = confirmations.Forget(key, through, capability is not null, TimeSpan.Zero);
            var ended = false;
            if (removal == LocalRemoval.Failed)
            {
                // THE CAPABILITY ENDS BEFORE THE WAIT for the record. A record
                // that `Holds` still answers is of a later enable.
                try
                {
                    if (capability is not null && !confirmations.Holds(key))
                    {
                        ended = true;
                        await StopAsync(capability, cancellationToken);
                    }
                }
                finally
                {
                    removal = confirmations.Forget(key, through, capability is not null);
                }
            }
            if (removal == LocalRemoval.LaterStands)
            {
                return false;
            }
            if (capability is not null && !ended)
            {
                await StopAsync(capability, cancellationToken);
            }
            if (removal == LocalRemoval.Failed)
            {
                throw new IOException("The record of a confirmation could not be removed.");
            }
            return true;
        }
        finally
        {
            gate?.Release();
        }
    }

    /// <summary>Records a confirmation after the teardown of
    /// <paramref name="key"/> that runs, and answers whether the record
    /// stands. A teardown that outlasts <paramref name="wait"/> leaves
    /// none.</summary>
    internal async Task<bool> RecordAsync(
        string key, string machine, DateTimeOffset enable, LocalConfirmations confirmations, TimeSpan wait,
        CancellationToken cancellationToken)
    {
        if (!_gates.TryGetValue(key, out var gate) || !await gate.WaitAsync(wait, cancellationToken))
        {
            return false;
        }
        try
        {
            return confirmations.Record(key, machine, enable);
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>The instant under <paramref name="member"/>, or
    /// null.</summary>
    internal static DateTimeOffset? Instant(JsonElement root, string member) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty(member, out var value)
            && value.ValueKind == JsonValueKind.String && value.TryGetDateTimeOffset(out var instant)
            ? instant
            : null;

    /// <summary>Whether <paramref name="key"/> has the form of a key: lower
    /// case words and digits, joined by hyphens, with a letter
    /// first.</summary>
    internal static bool IsKey(string? key) =>
        key is { Length: > 0 and <= KeyLimit } && char.IsAsciiLetterLower(key[0])
        && key.Split('-').All(part => part.Length > 0
            && part.All(letter => char.IsAsciiLetterLower(letter) || char.IsAsciiDigit(letter)));
}
