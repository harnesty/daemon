using System.Text.Json;
using System.Xml;

namespace Harnesty.Daemon;

/// <summary>The members of <c>devops/config/daemon-tunnel.json</c> that the
/// daemon reads. The other members are the host's.</summary>
internal sealed record RenewalBounds(string? RenewalLeadTime, string? RenewalBackoffCeiling);

/// <summary>The bounds of the renewal (spec 0628, the supervisor renews its
/// credential, §2.3), which the build embeds from
/// <c>devops/config/daemon-tunnel.json</c>.</summary>
/// <param name="Lead">How long before its expiry a credential is
/// renewed.</param>
/// <param name="Ceiling">The longest wait between two failed grants, where no
/// answer asks for a longer one.</param>
/// <param name="First">The wait after the first failed grant.</param>
internal sealed record RenewalSettings(TimeSpan Lead, TimeSpan Ceiling, TimeSpan First)
{
    private const string Resource = "Harnesty.Daemon.daemon-tunnel.json";

    /// <summary>The bounds this build embeds.</summary>
    /// <exception cref="InvalidOperationException">The file states no usable
    /// bound.</exception>
    internal static RenewalSettings Embedded()
    {
        using var file = typeof(RenewalSettings).Assembly.GetManifestResourceStream(Resource)
            ?? throw new InvalidOperationException($"This build embeds no {Resource}.");
        using var text = new MemoryStream();
        file.CopyTo(text);
        return Parse(text.ToArray())
            ?? throw new InvalidOperationException($"{Resource} states no positive renewalLeadTime and renewalBackoffCeiling.");
    }

    /// <summary>The bounds of <paramref name="document"/>, or null where a key
    /// is absent or its value is no positive ISO 8601 duration.</summary>
    internal static RenewalSettings? Parse(ReadOnlySpan<byte> document)
    {
        try
        {
            return JsonSerializer.Deserialize(document, DaemonJson.Default.RenewalBounds) is { } bounds
                && Positive(bounds.RenewalLeadTime) is { } lead && Positive(bounds.RenewalBackoffCeiling) is { } ceiling
                ? new RenewalSettings(lead, ceiling, TimeSpan.FromSeconds(1))
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static TimeSpan? Positive(string? value)
    {
        try
        {
            return value is not null && XmlConvert.ToTimeSpan(value) is var duration && duration > TimeSpan.Zero ? duration : null;
        }
        catch (Exception malformed) when (malformed is FormatException or OverflowException)
        {
            return null;
        }
    }
}
