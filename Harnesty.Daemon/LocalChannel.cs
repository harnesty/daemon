using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Harnesty.Daemon;

// THE LOCAL CHANNEL (ADR-0172, the daemon is a governed platform, decision
// 2). A local command reaches the supervisor over a Unix domain socket in
// the runtime directory, which only the service account opens, and never
// over a network port. So the supervisor listens on no TCP or UDP socket,
// and spec 0090 (the daemon runtime) criterion 23 holds that. Removal of
// this results in a supervisor that a network peer reaches.

/// <summary>A request of a local command.</summary>
/// <param name="Verb">The command, such as <c>enrol</c>.</param>
/// <param name="Code">The enrolment code.</param>
/// <param name="WorkspaceHost">The host of the Workspace to enrol in.</param>
/// <param name="WorkspaceEnvironment">The one Workspace Environment the
/// Machine's credentials name.</param>
/// <param name="Region">The host region, an ISO 3166-1 alpha-2 code.</param>
/// <param name="ConsoleAccount">The local account a console session runs
/// as, where the person names one.</param>
/// <param name="Capability">The capability to confirm.</param>
/// <param name="SudoAccount">The account that ran the command under sudo, as
/// the command states it.</param>
/// <param name="Folder">The folder to share.</param>
/// <param name="Account">The local account the file work runs as.</param>
/// <param name="Write">Whether Agents may write in that folder.</param>
internal sealed record ChannelRequest(
    string Verb, string? Code, string? WorkspaceHost, string? WorkspaceEnvironment, string? Region, string? ConsoleAccount,
    string? Capability = null, string? SudoAccount = null, string? Folder = null, string? Account = null, bool? Write = null);

/// <summary>The supervisor's reply, which the command prints as it
/// is.</summary>
/// <param name="Machine">The enrolled Machine.</param>
/// <param name="Code">The typed code of a refusal.</param>
/// <param name="KeyStore">The name of the store of the Machine's key.</param>
/// <param name="Capability">The capability the Workspace enabled.</param>
/// <param name="State">The state of the Machine's credential, a word of
/// <see cref="CredentialState"/>, or what a command did.</param>
/// <param name="Reason">The code of the last failed grant, where the
/// state has one. It is no refusal of the command.</param>
/// <param name="Expires">The expiry of the Machine's last credential.</param>
/// <param name="KeptKey">The code of a key store that kept a forgotten
/// Machine's key, or null.</param>
/// <param name="Version">The version of the payload that answered
/// <c>status</c>, which in a trial is one of two.</param>
/// <param name="Tunnel">The state of the tunnel, where the credential is
/// good: one of <see cref="DaemonTunnel"/>'s three.</param>
/// <param name="TunnelReason">The code of the tunnel's last end, or
/// null.</param>
/// <param name="Host">The Workspace host of the stored Machine, or of the one
/// that <c>forget</c> removed. Removal of this results in a person who looks
/// for the Machine in another Workspace.</param>
/// <param name="Root">The word for the shared folder.</param>
/// <param name="Folder">The shared folder.</param>
/// <param name="Write">Whether Agents may write in it.</param>
/// <param name="Account">The folder's account, or the one in use that refuses
/// another.</param>
internal sealed record ChannelReply(
    string? Machine, string? Code, string? KeyStore = null, string? Capability = null, string? State = null,
    string? Reason = null, DateTimeOffset? Expires = null, string? KeptKey = null, string? Version = null,
    string? Tunnel = null, string? TunnelReason = null, string? Host = null,
    string? Root = null, string? Folder = null, bool? Write = null, string? Account = null);

/// <summary>The JSON forms of the daemon, generated at build time for
/// Native AOT.</summary>
[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ChannelRequest))]
[JsonSerializable(typeof(ChannelReply))]
[JsonSerializable(typeof(RedeemRequest))]
[JsonSerializable(typeof(StoredMachine))]
[JsonSerializable(typeof(StoredConfirmations))]
[JsonSerializable(typeof(StoredShare))]
[JsonSerializable(typeof(CredentialState))]
[JsonSerializable(typeof(RenewalBounds))]
[JsonSerializable(typeof(Dictionary<string, string>), TypeInfoPropertyName = "Words")]
[JsonSerializable(typeof(PipeMessage))]
[JsonSerializable(typeof(PayloadCommand))]
[JsonSerializable(typeof(UpdateBounds))]
[JsonSerializable(typeof(ManifestBody))]
[JsonSerializable(typeof(ManifestAnswer))]
[JsonSerializable(typeof(UpdateReport))]
[JsonSerializable(typeof(SlotState))]
internal sealed partial class DaemonJson : JsonSerializerContext
{
}

/// <summary>
/// The two ends of the local channel. One exchange is one request and one
/// reply, each a JSON object. The client writes the request and ends its half,
/// and the supervisor writes the reply and closes. A request carries the
/// enrolment code, so the supervisor never logs one. A request whose handler
/// fails gets the reply <see cref="RequestFailed"/>.
/// </summary>
internal static class LocalChannel
{
    /// <summary>The largest request or reply, in bytes.</summary>
    private const int MessageLimit = 64 * 1024;

    /// <summary>The longest exchange, the redemption's call included.</summary>
    internal static readonly TimeSpan ExchangeLimit = TimeSpan.FromMinutes(3);

    /// <summary>The code of a request whose handler failed.</summary>
    internal const string RequestFailed = "daemon-request-failed";

    /// <summary>True where a supervisor answers at <paramref name="path"/>,
    /// so a second supervisor never removes the channel of one that
    /// already answers.</summary>
    internal static async Task<bool> AnswersAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            using var probe = await ConnectAsync(path, cancellationToken);
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    // THE CONNECT SETS THE SOCKET NON-BLOCKING FIRST, as TcpConnect in
    // Harnesty.Core does, because the daemon references no project. On Unix a
    // .NET 11 ConnectAsync sets a blocking socket back to blocking on a
    // thread-pool thread, and a dispose in that step ends the process.
    // TcpConnectSeamTests and OutboundSocketTests name this file as the one
    // home of the local channel's socket, a Unix domain socket alone.
    private static async Task<Socket> ConnectAsync(string path, CancellationToken cancellationToken)
    {
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            socket.Blocking = false;
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), cancellationToken);
            socket.Blocking = true;
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>Connects the Unix domain socket at <paramref name="path"/> as
    /// the command channel of a TPM (spec 3331, the platform key stores,
    /// §2.2), and answers its write, its read and its close.</summary>
    /// <param name="path">The path of the socket.</param>
    /// <param name="limit">The longest wait for one write or one
    /// read, so a TPM that never answers cannot hold the supervisor.</param>
    internal static (Action<byte[]> Send, Func<byte[], int, int> Receive, IDisposable Owner) OpenTpm(string path, TimeSpan limit)
    {
        var socket = ConnectAsync(path, CancellationToken.None).GetAwaiter().GetResult();
        socket.SendTimeout = (int)limit.TotalMilliseconds;
        socket.ReceiveTimeout = (int)limit.TotalMilliseconds;
        return (
            message =>
            {
                var sent = 0;
                while (sent < message.Length)
                {
                    sent += socket.Send(message.AsSpan(sent));
                }
            },
            (buffer, offset) => socket.Receive(buffer.AsSpan(offset)),
            socket);
    }

    /// <summary>Opens the channel at <paramref name="path"/>. A socket file
    /// that a stopped supervisor left is removed first, so the caller asks
    /// <see cref="AnswersAsync"/> before.</summary>
    internal static Socket Listen(string path)
    {
        File.Delete(path);
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            socket.Bind(new UnixDomainSocketEndPoint(path));
            OwnerOnlyFile.Restrict(path);
            socket.Listen();
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>Answers each request with <paramref name="handle"/>, one at
    /// a time, until <paramref name="stop"/> fires. A failed exchange ends
    /// that exchange alone.</summary>
    internal static async Task ServeAsync(
        Socket listener, Func<ChannelRequest, LocalPeer, CancellationToken, Task<ChannelReply>> handle, LocalLog log, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            Socket peer;
            try
            {
                peer = await listener.AcceptAsync(stop);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            // ONE EXCHANGE HAS A BOUND, so a client that never ends its
            // request cannot hold the supervisor.
            using (peer)
            using (var bound = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                bound.CancelAfter(ExchangeLimit);
                try
                {
                    var caller = LocalPeer.Of(peer);
                    var request = JsonSerializer.Deserialize(await ReadAsync(peer, bound.Token), DaemonJson.Default.ChannelRequest)
                        ?? throw new JsonException("The request is null.");
                    ChannelReply reply;
                    try
                    {
                        reply = await handle(request, caller, bound.Token);
                    }
                    // NO FAILURE OF ONE REQUEST ENDS THE SUPERVISOR, and the
                    // log line names the kind of each.
                    catch (Exception failure) when (failure is not OperationCanceledException)
                    {
                        log.Write("channel-request-failed", failure.GetType().Name);
                        reply = new ChannelReply(null, RequestFailed);
                    }
                    await WriteAsync(peer, JsonSerializer.SerializeToUtf8Bytes(reply, DaemonJson.Default.ChannelReply), bound.Token);
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception failure)
                {
                    log.Write("channel-exchange-failed", failure.GetType().Name);
                }
            }
        }
    }

    /// <summary>Sends <paramref name="request"/> to the supervisor at
    /// <paramref name="path"/> and answers its reply, or null where the
    /// supervisor took the connection and no reply came. A supervisor that
    /// takes no connection throws the connect's own failure. The two differ:
    /// after a connection the supervisor may have acted on the
    /// request.</summary>
    internal static async Task<ChannelReply?> SendAsync(string path, ChannelRequest request, CancellationToken cancellationToken)
    {
        using var socket = await ConnectAsync(path, cancellationToken);
        try
        {
            await WriteAsync(socket, JsonSerializer.SerializeToUtf8Bytes(request, DaemonJson.Default.ChannelRequest), cancellationToken);
            socket.Shutdown(SocketShutdown.Send);
            return JsonSerializer.Deserialize(await ReadAsync(socket, cancellationToken), DaemonJson.Default.ChannelReply);
        }
        catch (Exception failure) when (failure is SocketException or IOException or JsonException or InvalidDataException
                                            or OperationCanceledException)
        {
            return null;
        }
    }

    private static async Task WriteAsync(Socket socket, byte[] message, CancellationToken cancellationToken)
    {
        var sent = 0;
        while (sent < message.Length)
        {
            sent += await socket.SendAsync(message.AsMemory(sent), SocketFlags.None, cancellationToken);
        }
    }

    private static async Task<byte[]> ReadAsync(Socket socket, CancellationToken cancellationToken)
    {
        using var message = new MemoryStream();
        var buffer = new byte[4096];
        while (true)
        {
            var read = await socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken);
            if (read == 0)
            {
                return message.ToArray();
            }
            if (message.Length + read > MessageLimit)
            {
                throw new InvalidDataException($"A message of the local channel is at most {MessageLimit} bytes.");
            }
            message.Write(buffer, 0, read);
        }
    }
}
