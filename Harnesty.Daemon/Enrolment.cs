using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE ENROLMENT (spec 0090, the daemon runtime, §2). The supervisor creates
// the key pair in its key store and calls `daemon.enroll.redeem@v1` of spec
// 0598 (the Machine enrolment) §2.8 with the public key, on the Workspace
// host. The redemption returns no credential, so the supervisor stores the
// Machine id, its client id and the Workspace host.
//
// A REFUSAL IS ITS TYPED CODE (ADR-0060, codes, not prose). The adapter
// answers a refusal as an RFC 9457 problem whose `type` is the code. The
// supervisor logs that code and replies with it, and it removes the key it
// created, which no Machine holds.
//
// A SERVER FAULT IS NO REFUSAL. The adapter answers a fault as the same
// problem form, whose `type` is a URI of RFC 9110, and it can come after the
// Machine is registered. So a refusal is a 4xx answer whose `type` has the
// form of a code. Removal of this results in a deleted key whose Machine
// stands, and in a person nobody tells to revoke it.

/// <summary>The input of <c>daemon.enroll.redeem@v1</c>, in the member names
/// of the generated OpenAPI document. <c>KeyStore</c> declares the store that
/// holds the key (spec 3333, the declared key store, §2.7).</summary>
internal sealed record RedeemRequest(
    string Code, string PublicKey, RedeemHost Host, string WorkspaceEnvironment, string KeyStore);

/// <summary>The computer the daemon runs on, as the redemption takes
/// it.</summary>
internal sealed record RedeemHost(string Hostname, string OperatingSystem, string Region);

/// <summary>The stored Machine, which <see cref="DaemonPaths.Machine"/>
/// holds. A Machine enrolled before spec 3331 (the platform key stores) names
/// no key store, and its key is the owner-only file.</summary>
internal sealed record StoredMachine(
    string Machine, string ClientId, string WorkspaceHost, string WorkspaceEnvironment, string? ConsoleAccount, string? KeyStore)
{
    /// <summary>The Machine this computer holds.</summary>
    /// <exception cref="JsonException">The file holds no Machine.</exception>
    internal static StoredMachine Read(DaemonPaths paths) =>
        JsonSerializer.Deserialize(File.ReadAllBytes(paths.Machine), DaemonJson.Default.StoredMachine)
        ?? throw new JsonException("The stored Machine is null.");
}

/// <summary>The supervisor's half of the enrol command.</summary>
/// <param name="paths">The daemon's paths.</param>
/// <param name="log">The local log.</param>
/// <param name="http">The client of the redemption's call.</param>
/// <param name="open">Opens the key store of this host. The enrolment opens
/// it at its own request, never at the supervisor's start, because a Windows
/// service that opens a key storage provider from its start routine can
/// deadlock (spec 3331, the platform key stores, §2.3).</param>
internal sealed class Enrolment(DaemonPaths paths, LocalLog log, HttpClient http, Func<IMachineKeyStore> open)
{
    /// <summary>The route of <c>daemon.enroll.redeem@v1</c>, which the
    /// component suite reads against the generated OpenAPI document.</summary>
    internal const string RedeemPath = "/api/v1/daemon/enroll/redeem";

    /// <summary>An input is absent or malformed.</summary>
    internal const string InputInvalid = "daemon-enrol-input-invalid";

    /// <summary>This computer holds an enrolled Machine.</summary>
    internal const string MachineEnrolled = "daemon-machine-enrolled";

    /// <summary>No typed answer came from the Workspace host.</summary>
    internal const string WorkspaceUnreachable = "daemon-workspace-unreachable";

    /// <summary>The key store this host offers refused the key, and no store
    /// holds one.</summary>
    internal const string KeyStoreRefused = "daemon-key-store-refused";

    /// <summary>The code never left this computer, so it stays
    /// usable.</summary>
    internal const string WorkspaceNotReached = "daemon-workspace-not-reached";

    /// <summary>The disk did not take the new key, and no call was
    /// made.</summary>
    internal const string KeyUnsaved = "daemon-key-unsaved";

    /// <summary>The Workspace registered the Machine, and the disk did not
    /// take it.</summary>
    internal const string MachineUnsaved = "daemon-machine-unsaved";

    /// <summary>Enrols this computer, or answers the typed code of the
    /// refusal.</summary>
    internal async Task<ChannelReply> EnrolAsync(ChannelRequest request, CancellationToken cancellationToken)
    {
        if (Redemption(request) is not { } redemption)
        {
            return Refuse(InputInvalid);
        }
        if (File.Exists(paths.Machine))
        {
            return Refuse(MachineEnrolled);
        }

        // THE LOG NAMES THE STORE BEFORE IT TAKES THE KEY, so a refusal
        // stands beside the store that gave it. A host whose TPM gives no
        // settled answer has no chosen store, and the person can try again.
        IMachineKeyStore keys;
        string publicKey;
        try
        {
            keys = open();
            log.Write("key-store-chosen", keys.Name);
            publicKey = keys.Create();
        }
        catch (KeyStoreFailedException refused)
        {
            log.Write("key-store-refused", refused.Status);
            return Refuse(KeyStoreRefused);
        }
        // A FULL DISK ANSWERS HERE, before the code goes out. Removal of this
        // results in a person who repeats a command that never names the disk.
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            log.Write("key-unsaved", failure.GetType().Name);
            return Refuse(KeyUnsaved);
        }

        // Redemption above proved each required input present.
        var body = new RedeemRequest(
            request.Code!, publicKey,
            new RedeemHost(Environment.MachineName, System.Runtime.InteropServices.RuntimeInformation.OSDescription, request.Region!),
            request.WorkspaceEnvironment!, keys.Name);
        var (machine, clientId, refusal) = await RedeemAsync(redemption, body, cancellationToken);
        if (refusal is not null)
        {
            // THE REDEMPTION'S CODE IS THE ANSWER, whatever the store says
            // to the removal, and the log names a key that stays.
            try
            {
                keys.Delete();
            }
            catch (KeyStoreFailedException refused)
            {
                log.Write("key-store-kept-key", refused.Status);
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                log.Write("key-store-kept-key", failure.GetType().Name);
            }
            return Refuse(refusal);
        }
        // AN ANSWER THAT IS NO REFUSAL KEEPS THE KEY, and so does a stop
        // during the call, which throws past this line. A timeout, a dropped
        // connection and an untyped answer reply
        // `daemon-workspace-unreachable`, and the Workspace may hold the key.
        // The dispatcher refuses an Idempotency-Key on this anonymous action
        // and a code works once, so no retry is safe: the person revokes that
        // Machine and mints a new code.
        if (machine is null)
        {
            return Refuse(WorkspaceUnreachable);
        }

        // THE LOG NAMES THE MACHINE BEFORE THE FILE HOLDS IT, so a disk that
        // fails the write leaves the identity the person revokes.
        log.Write("machine-registered", machine);
        var stored = new StoredMachine(machine, clientId!, request.WorkspaceHost!, request.WorkspaceEnvironment!, request.ConsoleAccount, keys.Name);
        try
        {
            OwnerOnlyFile.Replace(
                paths.MachineWriting, paths.Machine, JsonSerializer.SerializeToUtf8Bytes(stored, DaemonJson.Default.StoredMachine));
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            // THE MACHINE STANDS, so the code is one that sends the
            // person to it, never the code of a request that did nothing.
            log.Write("machine-store-failed", failure.GetType().Name);
            return Refuse(MachineUnsaved);
        }
        if (keys.Name != MachineKeyStore.File)
        {
            RemoveKeyFile();
        }
        log.Write("machine-enrolled", machine);
        return new ChannelReply(machine, null, keys.Name);
    }

    /// <summary>Removes the key file of an earlier enrolment whose outcome was
    /// unknown, once the stored Machine names another store. Removal of this
    /// results in a readable private key that the Workspace may hold and no
    /// Machine here uses. A file that stays fails no enrolment, and the log
    /// names it.</summary>
    private void RemoveKeyFile()
    {
        try
        {
            new OwnerOnlyFileKeyStore(paths).Delete();
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            log.Write("key-file-kept", failure.GetType().Name);
        }
    }

    /// <summary>The redemption's address for <paramref name="request"/>, or
    /// null where an input is absent or malformed: the code, the Workspace
    /// Environment and the region are not empty, the host is valid, and a
    /// console account, where one is named, is not empty. The enrol command
    /// and the supervisor both judge a request here.</summary>
    internal static Uri? Redemption(ChannelRequest request) =>
        request is { Code.Length: > 0, WorkspaceEnvironment.Length: > 0, Region.Length: > 0 }
        && request.ConsoleAccount is not { Length: 0 }
            ? Redemption(request.WorkspaceHost)
            : null;

    /// <summary>The redemption's address on <paramref name="host"/>, a host
    /// name with an optional port, or null where it is not one.</summary>
    private static Uri? Redemption(string? host)
    {
        if (string.IsNullOrEmpty(host)
            || !Uri.TryCreate("https://" + host + RedeemPath, UriKind.Absolute, out var address)
            || address.UserInfo.Length > 0
            // `Authority` omits the default port, which a person may name.
            || !(string.Equals(address.Authority, host, StringComparison.OrdinalIgnoreCase)
                 || (address.IsDefaultPort && string.Equals(address.Authority + ":443", host, StringComparison.OrdinalIgnoreCase)))
            || !string.Equals(address.AbsolutePath, RedeemPath, StringComparison.Ordinal)
            || address.Query.Length > 0 || address.Fragment.Length > 0)
        {
            return null;
        }
        return address;
    }

    private ChannelReply Refuse(string code)
    {
        log.Write("enrolment-refused", code);
        return new ChannelReply(null, code);
    }

    /// <summary>The enrolled Machine, or the typed code of a refusal, or
    /// neither where the outcome is unknown.</summary>
    private async Task<(string? Machine, string? ClientId, string? Refusal)> RedeemAsync(
        Uri redemption, RedeemRequest body, CancellationToken cancellationToken)
    {
        using var content = new CodeContent(JsonSerializer.SerializeToUtf8Bytes(body, DaemonJson.Default.RedeemRequest));
        try
        {
            content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            using var answer = await http.PostAsync(redemption, content, cancellationToken);
            using var document = JsonDocument.Parse(await answer.Content.ReadAsByteArrayAsync(cancellationToken));
            var root = document.RootElement;
            if (answer.IsSuccessStatusCode
                && Word(root, "machine") is { } machine && Word(root, "clientId") is { } clientId)
            {
                return (machine, clientId, null);
            }
            if ((int)answer.StatusCode is >= 400 and < 500
                && answer.Content.Headers.ContentType?.MediaType == "application/problem+json"
                && Word(root, "type") is { } code)
            {
                return (null, null, code);
            }
            log.Write("workspace-answer-untyped", ((int)answer.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            log.Write("enrolment-interrupted");
            throw;
        }
        // `GetString` throws InvalidOperationException on a string that is not
        // valid Unicode, which a remote host can send.
        catch (Exception failure) when (failure is HttpRequestException or JsonException or IOException or SocketException
                                            or InvalidOperationException or OperationCanceledException)
        {
            log.Write("workspace-call-failed", failure.GetType().Name);
        }
        return (null, null, content.Left ? null : WorkspaceNotReached);
    }

    /// <summary>The body that carries the enrolment code. The client asks for
    /// it only once a connection stands, its TLS handshake included, so a body
    /// nobody asked for is a code that never left this computer: no name, no
    /// route, a refused connection, an untrusted certificate or a connection
    /// that timed out. No kind of failure tells the same, because a timeout
    /// before the body and one after it throw the same type.</summary>
    private sealed class CodeContent(byte[] body) : ByteArrayContent(body)
    {
        /// <summary>Whether a byte of the body can have left.</summary>
        internal bool Left { get; private set; }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            Left = true;
            return base.SerializeToStreamAsync(stream, context);
        }
    }

    /// <summary>The longest code or identity the daemon takes from an
    /// answer.</summary>
    internal const int WordLimit = 200;

    /// <summary>The code or identity at <paramref name="member"/>, or null
    /// where the value is not one: ASCII letters, digits, <c>.</c>, <c>-</c>
    /// and <c>_</c>. The form refuses a URI, a line break that forges a log
    /// line, and a value the local channel cannot carry.</summary>
    internal static string? Word(JsonElement root, string member) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty(member, out var value)
            && value.ValueKind == JsonValueKind.String && value.GetString() is { } text && IsWord(text)
            ? text
            : null;

    /// <summary>Whether <paramref name="text"/> has the form of
    /// <see cref="Word"/>.</summary>
    internal static bool IsWord(string? text) =>
        text is { Length: > 0 and <= WordLimit }
        && text.All(letter => char.IsAsciiLetterOrDigit(letter) || letter is '.' or '-' or '_');
}
