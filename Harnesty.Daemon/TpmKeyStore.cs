using System.Security.Cryptography;

namespace Harnesty.Daemon;

// THE LINUX TPM 2.0 STORE (spec 3331, the platform key stores, §2.2). The TPM
// creates the private part of the key and never exports it. A storage primary
// key under the owner hierarchy wraps that part, and the TPM derives the same
// primary key from its own seed at each use, so nothing of the store persists
// inside the TPM. The key store directory holds the public area and the
// wrapped private part, which only this TPM loads.
//
// EACH OBJECT IS FLUSHED ON EVERY PATH. Removal of this results in a TPM whose
// few object slots fill after some refusals, and then refuse every key.

/// <summary>The key store whose private key a TPM 2.0 holds.</summary>
/// <param name="paths">The paths of the key store and of the TPM.</param>
internal sealed class TpmKeyStore(DaemonPaths paths) : IMachineKeyStore
{
    internal const uint FixedTpm = 0x2;
    internal const uint FixedParent = 0x10;
    internal const uint SensitiveDataOrigin = 0x20;

    private const uint UserWithAuth = 0x40;
    private const uint NoDictionaryAttackLock = 0x400;
    private const uint Restricted = 0x10000;
    private const uint Decrypt = 0x20000;
    private const uint SignAttribute = 0x40000;

    private const uint CreatePrimaryCommand = 0x131;
    private const uint CreateCommand = 0x153;
    private const uint LoadCommand = 0x157;
    private const uint SignCommand = 0x15d;
    private const uint FlushCommand = 0x165;

    private const ushort Ecc = 0x23;
    private const ushort Sha256 = 0xb;
    private const ushort AlgorithmAes = 0x6;
    private const ushort Cfb = 0x43;
    private const ushort Null = 0x10;
    private const ushort Ecdsa = 0x18;
    private const ushort P256 = 0x3;
    private const ushort HashCheckTicket = 0x8024;
    private const uint NullHierarchy = 0x40000007;

    private const int Coordinate = 32;

    /// <summary>What the created key carries. The key has no password, so a
    /// lock against password guesses would only let another program's failed
    /// guesses stop its signatures.</summary>
    private const uint KeyAttributes =
        FixedTpm | FixedParent | SensitiveDataOrigin | UserWithAuth | NoDictionaryAttackLock | SignAttribute;

    public string Name => MachineKeyStore.Tpm;

    public string Create()
    {
        ReadOnlyMemory<byte> wrapped;
        ReadOnlyMemory<byte> publicArea;
        using (var tpm = TpmChannel.Open(paths.Tpm))
        {
            var parent = CreateParent(tpm);
            try
            {
                var answer = tpm.Execute(CreateCommand, [parent], authorized: true, Creation(KeyTemplate()));
                answer.UInt32();
                wrapped = answer.Sized();
                publicArea = answer.Sized();
            }
            finally
            {
                Flush(tpm, parent);
            }
        }
        var (x, y) = Point(publicArea);
        OwnerOnlyFile.Replace(
            paths.MachineTpmKeyWriting, paths.MachineTpmKey,
            new TpmWriter().Sized(publicArea.Span).Sized(wrapped.Span).ToArray());
        return MachineKeyStore.Jwk(x, y);
    }

    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        byte[] kept;
        try
        {
            kept = File.ReadAllBytes(paths.MachineTpmKey);
        }
        catch (Exception missing) when (missing is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new MachineKeyMissingException(missing);
        }
        using var tpm = TpmChannel.Open(paths.Tpm);
        var key = Load(tpm, kept);
        try
        {
            var signed = tpm.Execute(SignCommand, [key], authorized: true, new TpmWriter()
                .Sized(SHA256.HashData(data))
                .UInt16(Ecdsa).UInt16(Sha256)
                // The ticket of a digest this process made, which an
                // unrestricted key takes.
                .UInt16(HashCheckTicket).UInt32(NullHierarchy).UInt16(0)
                .ToArray());
            signed.UInt32();
            if (signed.UInt16() != Ecdsa || signed.UInt16() != Sha256)
            {
                throw new KeyStoreFailedException("tpm-signature-unexpected");
            }
            return [.. Padded(signed.Sized()), .. Padded(signed.Sized())];
        }
        finally
        {
            Flush(tpm, key);
        }
    }

    public void Delete()
    {
        File.Delete(paths.MachineTpmKeyWriting);
        File.Delete(paths.MachineTpmKey);
    }

    /// <summary>Loads the key that <paramref name="kept"/> holds, as
    /// <see cref="Create"/> wrote it, and answers its handle, which the caller
    /// flushes.</summary>
    internal static uint Load(TpmChannel tpm, byte[] kept)
    {
        var file = new TpmReader(kept);
        var publicArea = file.Sized();
        var wrapped = file.Sized();
        var parent = CreateParent(tpm);
        try
        {
            return tpm.Execute(LoadCommand, [parent], authorized: true,
                new TpmWriter().Sized(wrapped.Span).Sized(publicArea.Span).ToArray()).UInt32();
        }
        finally
        {
            Flush(tpm, parent);
        }
    }

    internal static void Flush(TpmChannel tpm, uint handle) =>
        tpm.Execute(FlushCommand, [], authorized: false, new TpmWriter().UInt32(handle).ToArray());

    /// <summary>Creates the storage primary key and answers its handle. The
    /// TPM derives the same key from the same template each time.</summary>
    internal static uint CreateParent(TpmChannel tpm) =>
        tpm.Execute(CreatePrimaryCommand, [TpmChannel.OwnerHierarchy], authorized: true, Creation(new TpmWriter()
            .UInt16(Ecc).UInt16(Sha256)
            .UInt32(FixedTpm | FixedParent | SensitiveDataOrigin | UserWithAuth | NoDictionaryAttackLock | Restricted | Decrypt)
            .UInt16(0)
            .UInt16(AlgorithmAes).UInt16(128).UInt16(Cfb)
            .UInt16(Null).UInt16(P256).UInt16(Null)
            .UInt16(0).UInt16(0)
            .ToArray())).UInt32();

    /// <summary>The public area the created key asks for, with an empty
    /// point that the TPM fills.</summary>
    private static byte[] KeyTemplate() => KeyHead().UInt16(0).UInt16(0).ToArray();

    /// <summary>The key's public area up to its point: a P-256 key that signs
    /// ECDSA over SHA-256 alone.</summary>
    private static TpmWriter KeyHead() => new TpmWriter()
        .UInt16(Ecc).UInt16(Sha256).UInt32(KeyAttributes).UInt16(0)
        .UInt16(Null).UInt16(Ecdsa).UInt16(Sha256).UInt16(P256).UInt16(Null);

    /// <summary>The parameters both creation commands take: no password and no
    /// caller's data, the template, no outside data and no platform
    /// state.</summary>
    private static byte[] Creation(byte[] template) =>
        new TpmWriter().UInt16(4).UInt16(0).UInt16(0).Sized(template).UInt16(0).UInt32(0).ToArray();

    /// <summary>The point of the created key. An area that differs from the
    /// one the store asked for is a refusal, so no key without its attributes
    /// is ever kept.</summary>
    private static (byte[] X, byte[] Y) Point(ReadOnlyMemory<byte> publicArea)
    {
        var area = new TpmReader(publicArea);
        var head = KeyHead().ToArray();
        if (!area.Bytes(head.Length).Span.SequenceEqual(head))
        {
            throw new KeyStoreFailedException("tpm-public-area-unexpected");
        }
        return (Padded(area.Sized()), Padded(area.Sized()));
    }

    /// <summary>A coordinate at its fixed length. A TPM can leave out leading
    /// zero bytes.</summary>
    private static byte[] Padded(ReadOnlyMemory<byte> value)
    {
        if (value.Length > Coordinate)
        {
            throw new KeyStoreFailedException("tpm-coordinate-unexpected");
        }
        var padded = new byte[Coordinate];
        value.Span.CopyTo(padded.AsSpan(Coordinate - value.Length));
        return padded;
    }
}
