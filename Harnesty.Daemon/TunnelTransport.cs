using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Headers;
using System.Threading.Channels;

namespace Harnesty.Daemon;

// THE TRANSPORT SEAM OF THE TUNNEL (spec 1698, the daemon tunnel, §1;
// invariant 6). This file alone knows how a message travels: the framing of
// gRPC over one full-duplex HTTP/2 request (spec 0971, the session edge,
// §2.2). No other file of the daemon names either, so another transport
// replaces this one here.
//
// HTTP/2 IS PINNED, because the host serves the tunnel over HTTP/2 alone, and
// an answer over another version has no bound on a dead peer.
//
// THE HOST'S CERTIFICATE IS CHECKED IN THE ORDINARY WAY, against the trust
// store of the operating system. This file sets no validation callback, and
// no option, variable or file of the daemon turns the check off.

/// <summary>Opens tunnels.</summary>
internal interface ITunnelTransport
{
    /// <summary>Opens the tunnel at <paramref name="workspaceHost"/> with
    /// <paramref name="credential"/>. The host's first message says whether it
    /// opened.</summary>
    Task<ITunnelConnection> OpenAsync(string workspaceHost, TunnelCredential credential, CancellationToken cancellationToken);
}

/// <summary>One tunnel. Its disposal ends the daemon's half, which the host
/// reads as the daemon's own end.</summary>
internal interface ITunnelConnection : IAsyncDisposable
{
    /// <summary>Sends one message.</summary>
    Task SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken);

    /// <summary>The next message of the host, or null at the end of the
    /// tunnel.</summary>
    Task<byte[]?> ReceiveAsync(CancellationToken cancellationToken);
}

/// <summary>The one transport.</summary>
/// <param name="http">The client <see cref="CreateClient"/> built.</param>
/// <param name="version">The version each open states, or null where it states
/// none.</param>
internal sealed class TunnelTransport(HttpClient http, string? version = null) : ITunnelTransport
{
    /// <summary>The route of the host's tunnel edge.</summary>
    internal const string TunnelPath = "/api/daemon/tunnel";

    /// <summary>The route of a release payload, before its digest.</summary>
    internal const string ReleasePath = "/_daemon/releases/";

    /// <summary>The header of the open that states the version of the payload
    /// that holds the tunnel. The host reads it as this computer's own word: it
    /// chooses a message form, and it grants nothing.</summary>
    internal const string VersionHeader = "Harnesty-Daemon-Version";

    /// <summary>The longest silence inside a download.</summary>
    private static readonly TimeSpan FetchStall = TimeSpan.FromMinutes(1);

    /// <summary>The content type of each half.</summary>
    internal const string ContentType = "application/grpc+json";

    /// <summary>A compressed-flag byte and a four-byte length.</summary>
    private const int HeaderBytes = 5;

    /// <summary>The largest message the daemon reads. A header that claims
    /// more ends the tunnel, and never allocates it.</summary>
    private const int MessageLimit = 1024 * 1024;

    /// <summary>The longest wait for the host's own end of a tunnel the daemon
    /// ends. The service manager waits longer than this for the stop.</summary>
    private static readonly TimeSpan EndWait = TimeSpan.FromSeconds(2);

    /// <summary>
    /// The client of the grant and of the tunnel. It follows no redirect,
    /// because a redirect sends an assertion or a credential to a host the
    /// person did not name. It sends a ping on a silent connection, so a host
    /// that vanished ends the tunnel here too.
    /// </summary>
    internal static HttpClient CreateClient() => new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        ConnectTimeout = TimeSpan.FromSeconds(30),
        KeepAlivePingDelay = TimeSpan.FromSeconds(30),
        KeepAlivePingTimeout = TimeSpan.FromSeconds(20),
        KeepAlivePingPolicy = HttpKeepAlivePingPolicy.WithActiveRequests,
    })
    {
        // IT BOUNDS THE CALL TO ITS RESPONSE HEAD. The body of the tunnel is
        // read after that, and the ping bounds it.
        Timeout = TimeSpan.FromMinutes(1),
        MaxResponseContentBufferSize = 64 * 1024,
    };

    /// <inheritdoc/>
    public async Task<ITunnelConnection> OpenAsync(
        string workspaceHost, TunnelCredential credential, CancellationToken cancellationToken)
    {
        var body = new Outbound();
        var request = new HttpRequestMessage(HttpMethod.Post, new Uri("https://" + workspaceHost + TunnelPath))
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = body,
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credential.Value);
        // EACH OPEN STATES IT ANEW, because an update or a revert changes the
        // payload between two tunnels of one computer.
        if (version is not null)
        {
            request.Headers.TryAddWithoutValidation(VersionHeader, version);
        }
        request.Headers.TE.Add(new TransferCodingWithQualityHeaderValue("trailers"));
        HttpResponseMessage? response = null;
        try
        {
            response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentType?.MediaType != ContentType)
            {
                throw new TunnelEndedException(
                    StatusWord + ((int)response.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            return new Connection(request, body, response, await response.Content.ReadAsStreamAsync(cancellationToken));
        }
        catch
        {
            body.Complete();
            response?.Dispose();
            request.Dispose();
            throw;
        }
    }

    /// <summary>Starts the word of a request that the host answered with a
    /// status and nothing else.</summary>
    internal const string StatusWord = "http-";

    /// <summary>
    /// Downloads one release payload of <paramref name="size"/> bytes to
    /// <paramref name="to"/>, as a request of its own on the tunnel's
    /// connection, so it starves no message (spec 0622, the health-promoted
    /// update, §2.5). It carries no credential, because a release is public,
    /// and the caller checks the digest.
    /// </summary>
    internal async Task FetchAsync(
        string workspaceHost, string sha256, long size, Stream to, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("https://" + workspaceHost + ReleasePath + sha256))
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            throw new TunnelEndedException(
                StatusWord + ((int)response.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        await using var body = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var stalled = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var part = new byte[80 * 1024];
        var left = size;
        while (true)
        {
            stalled.CancelAfter(FetchStall);
            var read = await body.ReadAsync(part, stalled.Token);
            if (read == 0)
            {
                break;
            }
            // A BODY PAST ITS SIZE STOPS HERE, so no answer fills the disk.
            left -= read;
            if (left < 0)
            {
                throw new InvalidDataException("The release payload is longer than its manifest states.");
            }
            await to.WriteAsync(part.AsMemory(0, read), cancellationToken);
        }
        if (left != 0)
        {
            throw new IOException("The release payload ended before its size.");
        }
    }

    /// <summary>The daemon's half: each message goes out as it is sent, and
    /// the half ends at <see cref="Complete"/>.</summary>
    private sealed class Outbound : HttpContent
    {
        private readonly Channel<(byte[] Frame, TaskCompletionSource Sent)> _frames =
            Channel.CreateUnbounded<(byte[], TaskCompletionSource)>(new UnboundedChannelOptions { SingleReader = true });

        internal Outbound() => Headers.ContentType = new MediaTypeHeaderValue(ContentType);

        internal Task SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
        {
            var frame = new byte[HeaderBytes + message.Length];
            BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(1), (uint)message.Length);
            message.CopyTo(frame.AsMemory(HeaderBytes));
            var sent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            return _frames.Writer.TryWrite((frame, sent))
                ? sent.Task.WaitAsync(cancellationToken)
                : throw new IOException("The daemon's half of the tunnel ended.");
        }

        internal void Complete() => _frames.Writer.TryComplete();

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override async Task SerializeToStreamAsync(
            Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            // THE HEAD GOES OUT NOW, before any message, because the host
            // answers the open first.
            try
            {
                await stream.FlushAsync(cancellationToken);
                await foreach (var (frame, sent) in _frames.Reader.ReadAllAsync(cancellationToken))
                {
                    try
                    {
                        await stream.WriteAsync(frame, cancellationToken);
                        await stream.FlushAsync(cancellationToken);
                        sent.SetResult();
                    }
                    catch (Exception failure)
                    {
                        sent.SetException(failure);
                        throw;
                    }
                }
            }
            finally
            {
                // A WRITE THAT NOBODY SENDS FAILS, so no sender waits for a
                // half that ended.
                _frames.Writer.TryComplete();
                while (_frames.Reader.TryRead(out var unsent))
                {
                    unsent.Sent.TrySetException(new IOException("The daemon's half of the tunnel ended."));
                }
            }
        }
    }

    private sealed class Connection(HttpRequestMessage request, Outbound body, HttpResponseMessage response, Stream inbound)
        : ITunnelConnection
    {
        public Task SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken) =>
            body.SendAsync(message, cancellationToken);

        public async Task<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
        {
            var header = new byte[HeaderBytes];
            var read = await inbound.ReadAtLeastAsync(header, HeaderBytes, throwOnEndOfStream: false, cancellationToken);
            if (read == 0)
            {
                return null;
            }
            if (read < HeaderBytes)
            {
                throw new IOException("The tunnel ended inside a message.");
            }
            var length = BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(1));
            if (header[0] != 0 || length > MessageLimit)
            {
                throw new IOException("The host sent a message the daemon does not read.");
            }
            var message = new byte[length];
            await inbound.ReadExactlyAsync(message, cancellationToken);
            return message;
        }

        public async ValueTask DisposeAsync()
        {
            // THE END OF THE HALF GOES FIRST, and the host then ends its own,
            // so it reads the daemon's end and not a reset. A host that does
            // not answer is left after the bound. THE REST IS READ AS BYTES,
            // because a stop can end a read between the header of a message
            // and its body. Removal of this results in a body read as a
            // header, and in a reset in place of the end.
            body.Complete();
            using var bound = new CancellationTokenSource(EndWait);
            try
            {
                var rest = new byte[4096];
                while (await inbound.ReadAsync(rest, bound.Token) > 0)
                {
                }
            }
            catch (Exception ended) when (ended is IOException or HttpRequestException or OperationCanceledException)
            {
                // The connection is gone, or the host did not answer.
            }
            response.Dispose();
            request.Dispose();
        }
    }
}
