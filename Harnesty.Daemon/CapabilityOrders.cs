using System.Collections.Concurrent;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE CAPABILITIES ON THE TUNNEL (spec 0621, the daemon capability registry
// and the two-sided enable, §2.3 and §2.5): the report at each open, the order
// that takes a capability down, and the orders each capability serves. A
// capability states its own orders in `LocalCapability.Orders`, so a new one
// changes nothing here.
//
// NO ORDER HOLDS THE READ LOOP. Each one runs beside it. Removal of this
// results in a file read of 20 seconds that stops the answer to a renewed
// credential, and the tunnel then ends at the expiry.
//
// A TEARDOWN OUTLIVES ITS TUNNEL, and every other order ends with it.

/// <summary>Takes what the host orders on the tunnel.</summary>
internal interface ITunnelOrders
{
    /// <summary>Runs once for each tunnel that opened. It ends no
    /// tunnel.</summary>
    /// <param name="tunnel">The tunnel that opened.</param>
    /// <param name="ended">Fires at the end of that tunnel.</param>
    Task OpenedAsync(ITunnelAsk tunnel, CancellationToken ended);

    /// <summary>Starts <paramref name="order"/> and answers at once.</summary>
    /// <param name="order">The name of the order.</param>
    /// <param name="body">Its body, which the spec of the order
    /// states.</param>
    /// <param name="tunnel">The tunnel that brought it.</param>
    /// <param name="ended">Fires at the end of that tunnel.</param>
    void Take(string order, JsonElement body, ITunnelAsk tunnel, CancellationToken ended);
}

/// <summary>Serves the capabilities of one daemon.</summary>
/// <param name="capabilities">The capabilities of this computer.</param>
/// <param name="confirmations">What a person confirmed here.</param>
/// <param name="log">The local log.</param>
/// <param name="clock">The clock.</param>
internal sealed class CapabilityOrders(
    LocalCapabilities capabilities, LocalConfirmations confirmations, LocalLog log, TimeProvider clock) : ITunnelOrders
{
    /// <summary>The order that takes a capability down. Its body names the
    /// <c>capability</c> and the last enable it ends, <c>through</c>.</summary>
    internal const string Disable = "capability.disable";

    /// <summary>The most orders that run at a time. A teardown takes no
    /// place.</summary>
    internal const int AtOnce = 16;

    /// <summary>The longest teardown.</summary>
    private static readonly TimeSpan TeardownWait = TimeSpan.FromSeconds(30);

    /// <summary>The longest wait for every teardown at the stop of the payload,
    /// which with the end of the tunnel stays below
    /// <see cref="PayloadWaits.Stop"/>.</summary>
    private static readonly TimeSpan StopWait = TimeSpan.FromSeconds(5);

    private readonly ConcurrentDictionary<Task, bool> _running = new();

    private int _orders;

    /// <summary>The orders that run now, without a teardown.</summary>
    internal int Running => Volatile.Read(ref _orders);

    /// <summary>Reports the precondition of each capability, so the Workspace
    /// orders again each teardown that this computer missed. A report that
    /// fails waits for the next open.</summary>
    public async Task OpenedAsync(ITunnelAsk tunnel, CancellationToken ended)
    {
        foreach (var capability in capabilities.All)
        {
            try
            {
                var state = await capability.Precondition(ended).WaitAsync(LocalConfirm.ReadWait, clock, ended);
                var answer = await tunnel.AskAsync(LocalConfirm.ReportFrame(capability.Key, state), ended);
                if (CredentialRenewal.Refusal(answer) is { } refused)
                {
                    log.Write("capability-report-refused", capability.Key + " " + refused);
                }
                else if (capability.Announce is { } announce && capabilities.FindServed(capability.Key, confirmations) is not null)
                {
                    await announce(tunnel, ended);
                }
            }
            catch (OperationCanceledException) when (ended.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception failure)
            {
                log.Write("capability-report-failed", capability.Key + " " + failure.GetType().Name);
            }
        }
    }

    /// <inheritdoc/>
    public void Take(string order, JsonElement body, ITunnelAsk tunnel, CancellationToken ended)
    {
        if (order == Disable)
        {
            if (Enrolment.Word(body, "capability") is { } key && LocalCapabilities.IsKey(key))
            {
                Start(() => TakeDownAsync(key, LocalCapabilities.Instant(body, "through"), CancellationToken.None));
            }
            return;
        }
        if (capabilities.All.FirstOrDefault(each => each.Orders.ContainsKey(order)) is not { } capability)
        {
            log.Write("tunnel-order-unknown", order);
            return;
        }
        if (Interlocked.Increment(ref _orders) > AtOnce)
        {
            Interlocked.Decrement(ref _orders);
            log.Write("tunnel-order-busy", order);
            return;
        }
        Start(async () =>
        {
            try
            {
                if (!await capabilities.UseAsync(
                    capability, confirmations, token => capability.Orders[order](body, tunnel, token), ended))
                {
                    log.Write("tunnel-order-unserved", order);
                }
            }
            catch (Exception failure)
            {
                // THE TYPE NAME ALONE, because a message can carry a path.
                log.Write("tunnel-order-failed", order + " " + failure.GetType().Name);
            }
            finally
            {
                Interlocked.Decrement(ref _orders);
            }
        });
    }

    /// <summary>Ends every capability and every record of one, for a computer
    /// that forgets its Machine. A teardown that fails or lasts too long is
    /// logged, and holds nothing back.</summary>
    internal async Task ForgetAsync(CancellationToken cancellationToken)
    {
        foreach (var capability in capabilities.All)
        {
            await TakeDownAsync(capability.Key, null, cancellationToken);
        }
    }

    /// <summary>Ends what every capability runs, at the stop of the
    /// payload. <b>Each record stays</b>, because the person took nothing
    /// back, so the capability is served again after the next start.</summary>
    internal async Task StopAsync()
    {
        using var bound = new CancellationTokenSource(StopWait, clock);
        var all = Task.WhenAll([
            .. capabilities.All.Select(each => LoggedAsync(each.Key, () => capabilities.StopAsync(each, bound.Token))), .. _running.Keys]);
        await Task.WhenAny(all, Task.Delay(StopWait, clock, CancellationToken.None));
    }

    /// <summary>Ends <paramref name="key"/> up to <paramref name="through"/>,
    /// or whole where it is null.</summary>
    private Task TakeDownAsync(string key, DateTimeOffset? through, CancellationToken cancellationToken) => LoggedAsync(key, async () =>
    {
        using var bound = new CancellationTokenSource(TeardownWait, clock);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(bound.Token, cancellationToken);
        if (await capabilities.TakeDownAsync(key, through, confirmations, either.Token).WaitAsync(either.Token))
        {
            log.Write("capability-taken-down", key);
        }
    });

    private async Task LoggedAsync(string key, Func<Task> teardown)
    {
        try
        {
            await teardown();
        }
        catch (Exception failure)
        {
            log.Write("capability-teardown-failed", key + " " + failure.GetType().Name);
        }
    }

    /// <summary>Runs <paramref name="order"/> beside the caller.</summary>
    private void Start(Func<Task> order)
    {
        var running = Task.Run(order);
        _running[running] = true;
        _ = running.ContinueWith(
            ended => _running.TryRemove(ended, out _), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }
}
