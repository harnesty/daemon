using System.Buffers.Text;
using System.Text;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE CLIENT-CREDENTIALS GRANT of the Machine (spec 1698, the daemon tunnel,
// §1; spec 3001, the token endpoint and the client-credentials grant). Before
// each open the payload signs one assertion with the key the redemption
// registered, and the issuer answers a short credential.
//
// THE WORKSPACE HOST NAMES ITS ISSUER. The daemon reads the host's
// protected-resource document (RFC 9728) and then the issuer's discovery
// document, so the person who enrolled types one host alone. Each document
// must name the address it was read from, and each address is https. Removal
// of either check results in an assertion that a document of another host
// sends somewhere else.
//
// NO KEY, ASSERTION OR CREDENTIAL REACHES A LOG LINE OR A MESSAGE (invariant
// 11). A refusal carries a typed word, and a fault its type name.

/// <summary>The credential one grant issued. It prints no value.</summary>
/// <param name="value">The access token.</param>
/// <param name="life">Its life, from the instant the daemon asked.</param>
/// <param name="expires">The end of that life on the wall clock.</param>
/// <param name="obtained">The timestamp at which the daemon asked.</param>
internal sealed class TunnelCredential(string value, TimeSpan life = default, DateTimeOffset expires = default, long obtained = 0)
{
    /// <summary>The life, from the instant the daemon asked.</summary>
    internal TimeSpan Life { get; } = life;

    /// <summary>The expiry on this computer's wall clock.</summary>
    internal DateTimeOffset Expires { get; } = expires;

    /// <summary>The timestamp at which the daemon asked.</summary>
    internal long Obtained { get; } = obtained;

    /// <summary>The access token, which the transport alone reads.</summary>
    internal string Value { get; } = value;

    /// <inheritdoc/>
    public override string ToString() => nameof(TunnelCredential);
}

/// <summary>The Workspace host or its issuer refused, under a typed
/// word.</summary>
/// <param name="code">The word.</param>
internal sealed class TunnelEndedException(string code) : Exception("The Workspace refused: " + code)
{
    /// <summary>The word, which the local log takes.</summary>
    internal string Code { get; } = code;
}

/// <summary>Obtains the Machine's credential.</summary>
/// <param name="http">The client of the tunnel, which follows no
/// redirect.</param>
/// <param name="open">Opens the key store that signs, at each grant, because
/// the enrolment can choose it while this object stands.</param>
/// <param name="clock">The clock of the assertion.</param>
internal sealed class WorkspaceGrant(HttpClient http, Func<IMachineKeyStore> open, TimeProvider clock)
{
    /// <summary>The path of the resource the credential is for, which is the
    /// audience of every credential of the Workspace.</summary>
    internal const string ResourcePath = "/api/mcp";

    /// <summary>The path of the resource's metadata document (RFC 9728
    /// §3.1).</summary>
    internal const string ResourceMetadataPath = "/.well-known/oauth-protected-resource" + ResourcePath;

    /// <summary>The path of the issuer's discovery document.</summary>
    internal const string DiscoveryPath = "/.well-known/openid-configuration";

    /// <summary>The one bound the credential asks for: the acts that ask at
    /// the Workspace. A credential with no bound reaches no act of the
    /// tunnel.</summary>
    internal const string Scope = "harnesty:workspace";

    /// <summary>A document or an answer is not the form the grant
    /// reads.</summary>
    internal const string AnswerUnread = "daemon-grant-answer-unread";

    /// <summary>A document names another host than the one that served
    /// it.</summary>
    internal const string IssuerMismatch = "daemon-grant-issuer-mismatch";

    /// <summary>The life of one assertion. It covers the call and a small
    /// clock difference.</summary>
    private static readonly TimeSpan AssertionLife = TimeSpan.FromMinutes(5);

    /// <summary>The longest credential the daemon takes.</summary>
    private const int CredentialLimit = 16 * 1024;

    /// <summary>A credential for <paramref name="machine"/>.</summary>
    /// <exception cref="TunnelEndedException">The host or the issuer
    /// refused, or answered another form.</exception>
    internal async Task<TunnelCredential> ObtainAsync(StoredMachine machine, CancellationToken cancellationToken)
    {
        var resource = new Uri("https://" + machine.WorkspaceHost + ResourcePath);
        var (issuer, token) = await IssuerAsync(resource, cancellationToken);
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = machine.ClientId,
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = Assertion(machine.ClientId, issuer),
            ["resource"] = resource.AbsoluteUri,
            ["scope"] = Scope,
        });
        // THE LIFE COUNTS FROM THE REQUEST, so a slow answer never makes the
        // daemon believe that a credential lives longer than it does.
        var (asked, at) = (clock.GetTimestamp(), clock.GetUtcNow());
        using var answer = await http.PostAsync(token, content, cancellationToken);
        var body = await answer.Content.ReadAsByteArrayAsync(cancellationToken);
        if (!answer.IsSuccessStatusCode)
        {
            throw Refusal(answer, body);
        }
        using var document = Parse(body);
        var root = document.RootElement;
        return Text(root, "access_token") is { Length: <= CredentialLimit } value
            && string.Equals(Text(root, "token_type"), "Bearer", StringComparison.OrdinalIgnoreCase)
            // A CREDENTIAL IS HEADER TEXT, so a line break in it never
            // reaches a header.
            && value.All(letter => letter is > ' ' and <= '~')
            && root.TryGetProperty("expires_in", out var life) && life.ValueKind == JsonValueKind.Number
            && life.TryGetInt32(out var seconds) && seconds > 0
            ? new TunnelCredential(value, TimeSpan.FromSeconds(seconds), at.AddSeconds(seconds), asked)
            : throw new TunnelEndedException(AnswerUnread);
    }

    /// <summary>The issuer that serves <paramref name="resource"/>, and its
    /// token endpoint.</summary>
    private async Task<(string Issuer, Uri Token)> IssuerAsync(Uri resource, CancellationToken cancellationToken)
    {
        string issuer;
        using (var document = await ReadAsync(new Uri(resource, ResourceMetadataPath), cancellationToken))
        {
            var root = document.RootElement;
            if (Https(Text(root, "resource")) is not { } named || named != resource)
            {
                throw new TunnelEndedException(IssuerMismatch);
            }
            if (!root.TryGetProperty("authorization_servers", out var servers) || servers.ValueKind != JsonValueKind.Array
                || servers.GetArrayLength() == 0 || servers[0].ValueKind != JsonValueKind.String
                || servers[0].GetString() is not { } first || Https(first) is not { Query: "" })
            {
                throw new TunnelEndedException(AnswerUnread);
            }
            issuer = first;
        }
        using (var document = await ReadAsync(new Uri(issuer.TrimEnd('/') + DiscoveryPath), cancellationToken))
        {
            var root = document.RootElement;
            // THE ISSUER'S OWN TOKEN ENDPOINT, at the issuer's own host, so
            // no document sends the assertion to a third one.
            if (!string.Equals(Text(root, "issuer"), issuer, StringComparison.Ordinal)
                || Https(Text(root, "token_endpoint")) is not { } token
                || !string.Equals(token.Authority, new Uri(issuer).Authority, StringComparison.OrdinalIgnoreCase))
            {
                throw new TunnelEndedException(IssuerMismatch);
            }
            return (issuer, token);
        }
    }

    private async Task<JsonDocument> ReadAsync(Uri address, CancellationToken cancellationToken)
    {
        using var answer = await http.GetAsync(address, cancellationToken);
        return answer.IsSuccessStatusCode
            ? Parse(await answer.Content.ReadAsByteArrayAsync(cancellationToken))
            : throw Refusal(answer, []);
    }

    /// <summary>The error answer of <paramref name="answer"/> (spec 0628, the
    /// supervisor renews its credential, §2.3). <b>It is a decision only where
    /// it is a 4xx and no <c>429</c>, carries our typed code and says
    /// <c>fault</c> false.</b> A proxy between the two answers no such
    /// body.
    /// <para>
    /// <b><see cref="AssertionExpired"/> is no decision here.</b> The one
    /// credential this request presents is the assertion the daemon signed a
    /// moment ago, so that code states that this computer's clock is behind.
    /// Removal of this results in a daemon that stops for good after its clock
    /// is right again.
    /// </para></summary>
    private GrantAnswerException Refusal(HttpResponseMessage answer, byte[] body)
    {
        var status = (int)answer.StatusCode;
        string? code = null;
        string? word = null;
        var decided = false;
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            code = Enrolment.Word(root, "error_description");
            word = Enrolment.Word(root, "error") ?? Enrolment.Word(root, "type");
            decided = root.ValueKind == JsonValueKind.Object && root.TryGetProperty("fault", out var fault)
                && fault.ValueKind == JsonValueKind.False;
        }
        // THE TEXT OF A REMOTE HOST never reaches the log: a body that does not
        // read gives its status alone.
        catch (Exception malformed) when (malformed is JsonException or InvalidOperationException)
        {
        }
        var decision = decided && code is not null && status is >= 400 and < 500 and not TooManyRequests;
        var late = decision && code == AssertionExpired;
        return new GrantAnswerException(
            code ?? word ?? "http-" + status.ToString(System.Globalization.CultureInfo.InvariantCulture),
            decision && !late,
            late ? LateWait : status == TooManyRequests ? RetryAfter(answer) : null);
    }

    /// <summary>The issuer's code for an assertion that is past its
    /// <c>exp</c>.</summary>
    internal const string AssertionExpired = "errors.credential.expired";

    /// <summary>The least wait after <see cref="AssertionExpired"/>, because
    /// the Workspace records each such refusal in its audit log.</summary>
    internal static readonly TimeSpan LateWait = TimeSpan.FromMinutes(5);

    private const int TooManyRequests = 429;

    /// <summary>The wait of the <c>Retry-After</c> field, in seconds or to a
    /// date (RFC 9110 §10.2.3), and <see cref="LongestWait"/> at most. Removal
    /// of the bound results in one answer that holds a daemon off for
    /// weeks.</summary>
    private TimeSpan? RetryAfter(HttpResponseMessage answer)
    {
        var field = answer.Headers.RetryAfter;
        var wait = field?.Delta ?? (field?.Date is { } date ? date - clock.GetUtcNow() : null);
        return wait > LongestWait ? LongestWait : wait;
    }

    /// <summary>The longest wait an answer can ask for.</summary>
    internal static readonly TimeSpan LongestWait = TimeSpan.FromHours(1);

    /// <summary>One signed assertion of <paramref name="clientId"/> for
    /// <paramref name="issuer"/> alone (RFC 7523 §3).</summary>
    private string Assertion(string clientId, string issuer)
    {
        var now = clock.GetUtcNow();
        var header = Encoded(static writer =>
        {
            writer.WriteString("alg", "ES256");
            writer.WriteString("typ", "JWT");
        });
        var claims = Encoded(writer =>
        {
            writer.WriteString("iss", clientId);
            writer.WriteString("sub", clientId);
            writer.WriteString("aud", issuer);
            writer.WriteNumber("iat", now.ToUnixTimeSeconds());
            writer.WriteNumber("exp", (now + AssertionLife).ToUnixTimeSeconds());
            writer.WriteString("jti", Guid.NewGuid().ToString("N"));
        });
        var signed = header + "." + claims;
        return signed + "." + Base64Url.EncodeToString(open().Sign(Encoding.ASCII.GetBytes(signed)));
    }

    private static string Encoded(Action<Utf8JsonWriter> members)
    {
        using var text = new MemoryStream();
        using (var writer = new Utf8JsonWriter(text))
        {
            writer.WriteStartObject();
            members(writer);
            writer.WriteEndObject();
        }
        return Base64Url.EncodeToString(text.ToArray());
    }

    private static JsonDocument Parse(byte[] answer)
    {
        try
        {
            var document = JsonDocument.Parse(answer);
            if (document.RootElement.ValueKind == JsonValueKind.Object)
            {
                return document;
            }
            document.Dispose();
        }
        catch (JsonException)
        {
            // The answer is no JSON: the refusal below names it, and the text
            // of a remote host never reaches the log.
        }
        throw new TunnelEndedException(AnswerUnread);
    }

    /// <summary>The string at <paramref name="member"/>, or null.</summary>
    private static string? Text(JsonElement root, string member) =>
        root.TryGetProperty(member, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static Uri? Https(string? address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0
            && uri.Fragment.Length == 0
            ? uri
            : null;
}
