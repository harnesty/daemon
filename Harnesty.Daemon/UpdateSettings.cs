using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Xml;

namespace Harnesty.Daemon;

// WHAT THE BUILD PINS FOR THE UPDATE (spec 0622, the health-promoted update,
// §2.4 and §2.7): the bounds of devops/config/daemon-update.json, the public
// half of the release key, and the version of this build. Each compiles in,
// and no file, variable or message replaces one at run time.

/// <summary>The members of the embedded file, as it writes them.</summary>
internal sealed record UpdateBounds(
    string ProbationWindow, string ManifestCheckInterval, string LiveWorkLimit, string RetryAfterRevert);

/// <summary>The bounds of the update.</summary>
/// <param name="Probation">How long a new payload holds health before it is
/// promoted.</param>
/// <param name="Check">The pause between two manifest checks.</param>
/// <param name="LiveWork">The longest wait for open data streams to end before
/// a replacement goes ahead.</param>
/// <param name="Retry">The pause before a payload that failed is tried
/// again.</param>
internal sealed record UpdateSettings(TimeSpan Probation, TimeSpan Check, TimeSpan LiveWork, TimeSpan Retry)
{
    private const string BoundsResource = "Harnesty.Daemon.daemon-update.json";

    private const string KeyResource = "Harnesty.Daemon.release-signing-key.pem";

    /// <summary>The bounds this build embeds.</summary>
    internal static UpdateSettings Embedded()
    {
        using var file = Open(BoundsResource)
            ?? throw new InvalidOperationException($"This build embeds no {BoundsResource}.");
        var bounds = JsonSerializer.Deserialize(file, DaemonJson.Default.UpdateBounds)
            ?? throw new InvalidOperationException($"{BoundsResource} is empty.");
        return new UpdateSettings(
            XmlConvert.ToTimeSpan(bounds.ProbationWindow), XmlConvert.ToTimeSpan(bounds.ManifestCheckInterval),
            XmlConvert.ToTimeSpan(bounds.LiveWorkLimit), XmlConvert.ToTimeSpan(bounds.RetryAfterRevert));
    }

    /// <summary>The key this build pins, or null where the build had none. A
    /// daemon with no key takes no update.</summary>
    internal static ECDsa? PinnedKey()
    {
        using var file = Open(KeyResource);
        if (file is null)
        {
            return null;
        }
        using var text = new StreamReader(file);
        var key = ECDsa.Create();
        key.ImportFromPem(text.ReadToEnd());
        return key;
    }

    /// <summary>The version of this build, with no commit behind it.</summary>
    internal static string Version =>
        typeof(UpdateSettings).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion.Split('+')[0]
        ?? "0.0.0";

    private static Stream? Open(string name) => typeof(UpdateSettings).Assembly.GetManifestResourceStream(name);
}
