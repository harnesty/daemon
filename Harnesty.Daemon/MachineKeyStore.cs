using System.Buffers.Text;
using System.Formats.Asn1;
using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE KEY-STORE SEAM of the Machine's key pair (ADR-0172, the daemon is a
// governed platform, decision 4; spec 3331, the platform key stores, §2.1).
// The pair is a P-256 key, an EC key that spec 0644 (the client registration)
// §2.1 registers. The redemption takes the public JSON Web Key alone, the
// grant of spec 0628 asks the store to sign, and no log line, output or other
// file carries the private key (invariant 11).
//
// The enrolment and the supervisor read the store only through this seam, so
// a store is added here and nowhere else.
//
// NO STORE FALLS BACK TO A WEAKER ONE. Where the chosen store refuses the
// key, the enrolment ends with `daemon-key-store-refused`. Removal of this
// results in a Machine on TPM hardware whose key sits in a file because the
// TPM answered an error once.

/// <summary>Holds the Machine's key pair.</summary>
internal interface IMachineKeyStore
{
    /// <summary>The store's name, a constant of
    /// <see cref="MachineKeyStore"/>.</summary>
    string Name { get; }

    /// <summary>Creates a new key pair in the store, replaces any key it
    /// held, and answers the public half as JSON Web Key text. A failure
    /// leaves no part of the new key.</summary>
    /// <exception cref="KeyStoreFailedException">The platform store refused
    /// the key.</exception>
    string Create();

    /// <summary>Signs data with the private key as ES256 and answers the
    /// signature in the IEEE P1363 form a JSON Web Signature carries.</summary>
    /// <exception cref="MachineKeyMissingException">The store holds no
    /// key.</exception>
    byte[] Sign(ReadOnlySpan<byte> data);

    /// <summary>Removes the key, so a refused redemption leaves no key that
    /// no Machine registered.</summary>
    void Delete();
}

/// <summary>The one failure every store throws when it holds no key, so a
/// caller reads the same type whatever the store.</summary>
internal sealed class MachineKeyMissingException(Exception? inner = null)
    : Exception("The key store holds no Machine key.", inner);

/// <summary>A platform key store refused an act on the key.</summary>
/// <param name="status">The store's own status, one word with no key
/// material, which the local log takes.</param>
/// <param name="inner">The cause, where one was thrown.</param>
internal sealed class KeyStoreFailedException(string status, Exception? inner = null)
    : Exception($"The key store refused: {status}.", inner)
{
    /// <summary>The store's own status.</summary>
    internal string Status { get; } = status;
}

/// <summary>The operating systems a daemon runs on.</summary>
internal enum HostSystem
{
    Linux,
    Windows,
    MacOS,
}

/// <summary>Chooses and opens the key store of this host.</summary>
internal static class MachineKeyStore
{
    /// <summary>A TPM 2.0 on Linux.</summary>
    internal const string Tpm = "tpm";

    /// <summary>CNG, the TPM provider, on Windows.</summary>
    internal const string CngTpm = "cng-tpm";

    /// <summary>CNG, the software provider, on Windows.</summary>
    internal const string CngSoftware = "cng-software";

    /// <summary>The System keychain on macOS.</summary>
    internal const string Keychain = "keychain";

    /// <summary>The owner-only file.</summary>
    internal const string File = "file";

    /// <summary>
    /// The name of the store that holds the key (spec 3331 §2.1). <b>A Machine
    /// keeps the store that created its key</b>, so the stored Machine answers
    /// before the host facts, and one that names no store keeps the owner-only
    /// file. Removal of this results in a supervisor that looks for its key in
    /// a store that never held it.
    /// </summary>
    /// <param name="system">The operating system.</param>
    /// <param name="tpm">Whether the host offers a TPM key store: the
    /// resource-manager device on Linux, and a TPM provider that takes P-256
    /// on Windows.</param>
    /// <param name="stored">The stored Machine, or null before an
    /// enrolment.</param>
    internal static string Choose(HostSystem system, bool tpm, StoredMachine? stored) => stored switch
    {
        { KeyStore: null } => File,
        { KeyStore: Tpm or CngTpm or CngSoftware or Keychain or File } => stored.KeyStore,
        not null => throw new InvalidDataException("The stored Machine names a key store this build does not know."),
        null => (system, tpm) switch
        {
            (HostSystem.Linux, true) => Tpm,
            (HostSystem.Linux, false) => File,
            (HostSystem.Windows, true) => CngTpm,
            (HostSystem.Windows, false) => CngSoftware,
            (HostSystem.MacOS, _) => Keychain,
            _ => throw new ArgumentOutOfRangeException(nameof(system)),
        },
    };

    /// <summary>The store of the stored Machine, or, before an enrolment, the
    /// store this host offers. On Windows it can open a key storage provider,
    /// so no caller reaches it before the service reports that it runs (spec
    /// 3331 §2.3).</summary>
    /// <param name="paths">The daemon's paths.</param>
    /// <param name="log">Takes the TPM's status on Windows where it is not
    /// success, or null.</param>
    /// <exception cref="KeyStoreFailedException">The host gave no settled
    /// answer on its TPM.</exception>
    internal static IMachineKeyStore ForThisHost(DaemonPaths paths, LocalLog? log = null)
    {
        var stored = System.IO.File.Exists(paths.Machine)
            ? JsonSerializer.Deserialize(System.IO.File.ReadAllBytes(paths.Machine), DaemonJson.Default.StoredMachine)
                ?? throw new InvalidDataException("The stored Machine is null.")
            : null;
        return Choose(ThisSystem, stored is null && OffersTpm(paths, log), stored) switch
        {
            Tpm => new TpmKeyStore(paths),
            Keychain when OperatingSystem.IsMacOS() => new KeychainKeyStore(),
            CngTpm when OperatingSystem.IsWindows() => new CngKeyStore(CngTpm),
            CngSoftware when OperatingSystem.IsWindows() => new CngKeyStore(CngSoftware),
            File => new OwnerOnlyFileKeyStore(paths),
            var foreign => throw new PlatformNotSupportedException($"This system has no key store {foreign}."),
        };
    }

    /// <summary>TBS_E_TPM_NOT_FOUND: "A compatible Trusted Platform Module
    /// (TPM) Security Device cannot be found on this computer"
    /// (learn.microsoft.com, Tbsi_GetDeviceInfo, read 2026-12-22).</summary>
    internal const uint TpmNotFound = 0x8028400F;

    /// <summary>NTE_NOT_SUPPORTED: "The provider does not support the
    /// specified algorithm" (learn.microsoft.com, NCryptIsAlgSupported, read
    /// 2026-12-22).</summary>
    internal const uint NotSupported = 0x80090029;

    /// <summary>TPM_VERSION_12 and TPM_VERSION_20 of tbs.h
    /// (github.com/microsoft/win32metadata, read 2026-12-22).</summary>
    internal const uint TpmVersion12 = 1;

    internal const uint TpmVersion20 = 2;

    /// <summary>The answer of the version question: success for a TPM 2.0,
    /// <see cref="TpmVersion12"/> for a TPM 1.2, which is no TPM 2.0 at any
    /// later try, and an unsettled status for each other value.</summary>
    internal static uint VersionAnswer(uint version) => version switch
    {
        TpmVersion20 => 0,
        TpmVersion12 => TpmVersion12,
        _ => uint.MaxValue,
    };

    /// <summary>
    /// Whether a Windows host offers a TPM key store. The first of
    /// <paramref name="questions"/> that does not succeed decides. <b>Only
    /// <see cref="TpmNotFound"/>, <see cref="TpmVersion12"/> and
    /// <see cref="NotSupported"/> mean that the host offers none.</b> Each other one
    /// can pass, such as a TPM service that is not running yet, so it refuses
    /// the enrolment. Removal of this results in a Machine on TPM hardware
    /// whose key stays in software for good, because the TPM was not ready
    /// once.
    /// </summary>
    /// <param name="questions">Each question's name and its call.</param>
    /// <param name="note">Takes the status that decided.</param>
    /// <exception cref="KeyStoreFailedException">The status is not
    /// settled.</exception>
    internal static bool WindowsOffersTpm(IEnumerable<(string Name, Func<uint> Ask)> questions, Action<string> note)
    {
        foreach (var (name, ask) in questions)
        {
            var answer = ask();
            if (answer == 0)
            {
                continue;
            }
            var status = string.Create(CultureInfo.InvariantCulture, $"{name}-0x{answer:x8}");
            note(status);
            return (answer is TpmNotFound or TpmVersion12 or NotSupported) ? false : throw new KeyStoreFailedException(status);
        }
        return true;
    }

    private static HostSystem ThisSystem =>
        OperatingSystem.IsWindows() ? HostSystem.Windows : OperatingSystem.IsMacOS() ? HostSystem.MacOS : HostSystem.Linux;

    private static bool OffersTpm(DaemonPaths paths, LocalLog? log) =>
        OperatingSystem.IsWindows()
            ? WindowsOffersTpm(CngKeyStore.TpmQuestions(), status => log?.Write("key-store-tpm-status", status))
        : !OperatingSystem.IsMacOS() && TpmChannel.Exists(paths.Tpm);

    /// <summary>The public JSON Web Key of the P-256 point
    /// (<paramref name="x"/>, <paramref name="y"/>), each coordinate 32
    /// bytes.</summary>
    internal static string Jwk(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y)
    {
        using var text = new MemoryStream();
        using (var writer = new Utf8JsonWriter(text))
        {
            writer.WriteStartObject();
            writer.WriteString("kty", "EC");
            writer.WriteString("crv", "P-256");
            writer.WriteString("x", Base64Url.EncodeToString(x));
            writer.WriteString("y", Base64Url.EncodeToString(y));
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(text.ToArray());
    }

    /// <summary>The IEEE P1363 form of a P-256 signature that a store answers
    /// as a DER sequence of two integers.</summary>
    internal static byte[] P1363(ReadOnlyMemory<byte> der)
    {
        var sequence = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        var signature = new byte[64];
        Pad(sequence.ReadInteger(), signature.AsSpan(0, 32));
        Pad(sequence.ReadInteger(), signature.AsSpan(32, 32));
        sequence.ThrowIfNotEmpty();
        return signature;

        static void Pad(BigInteger value, Span<byte> field) =>
            value.ToByteArray(isUnsigned: true, isBigEndian: true).CopyTo(field[^value.GetByteCount(isUnsigned: true)..]);
    }
}
