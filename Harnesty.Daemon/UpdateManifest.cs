using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE SIGNED MANIFEST (spec 0622, the health-promoted update, §2.3; ADR-0181,
// one release key). THE SIGNATURE IS CHECKED OVER THE EXACT BYTES BEFORE ONE
// MEMBER IS READ. Removal of that order results in a parser that reads what
// anybody on the path wrote.
//
// The signature is the 64 bytes R and S, the form that the vault's ES256 sign
// answers and devops/scripts/release-sign.sh writes.

/// <summary>The manifest's members, as the file writes them.</summary>
internal sealed record ManifestBody(string? Version, string? Channel, IReadOnlyList<ManifestPayload?>? Payloads);

/// <summary>One payload of a manifest.</summary>
/// <param name="Os"><c>linux</c>, <c>macos</c> or <c>windows</c>.</param>
/// <param name="Arch"><c>x64</c> or <c>arm64</c>.</param>
/// <param name="Sha256">The digest of the executable, in lowercase hex.</param>
/// <param name="Size">Its size in bytes.</param>
internal sealed record ManifestPayload(string? Os, string? Arch, string? Sha256, long Size);

/// <summary>The host's answer of a manifest check. JSON carries each byte
/// array in base64.</summary>
/// <param name="Code">The code of a refusal, or null.</param>
/// <param name="Manifest">The manifest's exact bytes.</param>
/// <param name="Signature">The signature over them.</param>
/// <param name="Pinned">True where a member holds this Machine at the version.
/// <b>No signature covers it</b>, and an answer without it is no pin.</param>
internal sealed record ManifestAnswer(string? Code, byte[]? Manifest, byte[]? Signature, bool Pinned);

/// <summary>The one payload a verified manifest names for this
/// computer.</summary>
/// <param name="Version">Its version.</param>
/// <param name="Sha256">The digest of the executable, in lowercase hex.</param>
/// <param name="Size">Its size in bytes.</param>
internal sealed record UpdatePayload(string Version, string Sha256, long Size)
{
    /// <summary>The largest payload, 256 MiB.</summary>
    internal const long SizeLimit = 256 * 1024 * 1024;

    /// <summary>The largest manifest, 4 KiB, which the host serves no larger
    /// than.</summary>
    internal const int ManifestLimit = 4 * 1024;

    /// <summary>The payload of <paramref name="manifest"/> for this computer,
    /// or the word of the check it failed.</summary>
    internal static (UpdatePayload? Payload, string? Refusal) Read(ECDsa key, byte[]? manifest, byte[]? signature)
    {
        if (manifest is null or { Length: > ManifestLimit } || signature is null
            || !key.VerifyData(manifest, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        {
            return (null, "manifest-signature");
        }
        ManifestBody? body;
        try
        {
            body = JsonSerializer.Deserialize(manifest, DaemonJson.Default.ManifestBody);
        }
        catch (JsonException)
        {
            return (null, "manifest-unread");
        }
        if (body?.Payloads is null || Numbers(body.Version) is null)
        {
            return (null, "manifest-unread");
        }
        var mine = body.Payloads.FirstOrDefault(payload => payload is not null && payload.Os == Os && payload.Arch == Arch);
        return mine switch
        {
            null => (null, "manifest-platform-absent"),
            { Sha256: { Length: 64 } digest, Size: > 0 and <= SizeLimit } when digest.All(char.IsAsciiHexDigitLower) =>
                (new UpdatePayload(body.Version!, digest, mine.Size), null),
            _ => (null, "manifest-unread"),
        };
    }

    /// <summary>The numbers of a MAJOR.MINOR.PATCH <paramref name="version"/>,
    /// or null where it has another form. The host refuses a report of any
    /// other form, so a payload of one would run with no record. <b>Two
    /// versions compare as numbers</b>: as text, 0.10.0 is below
    /// 0.9.0.</summary>
    internal static (ulong Major, ulong Minor, ulong Patch)? Numbers(string? version) =>
        version is { Length: <= 32 } && version.Split('.') is { Length: 3 } parts
        && Number(parts[0]) is { } major && Number(parts[1]) is { } minor && Number(parts[2]) is { } patch
            ? (major, minor, patch)
            : null;

    // THE DIGITS ARE CHECKED TOO, because the parse takes trailing NUL characters.
    private static ulong? Number(string part) =>
        part.All(char.IsAsciiDigit) && ulong.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : null;

    /// <summary>The manifest's word for this operating system.</summary>
    internal static string Os => OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "macos" : "linux";

    /// <summary>The manifest's word for this processor.</summary>
    internal static string Arch => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.X64 => "x64",
        Architecture.Arm64 => "arm64",
        var other => other.ToString(),
    };
}
