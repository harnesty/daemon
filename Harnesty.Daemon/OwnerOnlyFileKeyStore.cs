using System.Security.Cryptography;

namespace Harnesty.Daemon;

/// <summary>The key store whose private key is a PKCS #8 file that its owner
/// alone reads, at <see cref="DaemonPaths.MachineKey"/>.</summary>
/// <param name="paths">The paths of the key store.</param>
internal sealed class OwnerOnlyFileKeyStore(DaemonPaths paths) : IMachineKeyStore
{
    public string Name => MachineKeyStore.File;

    public string Create()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var secret = key.ExportPkcs8PrivateKey();
        try
        {
            OwnerOnlyFile.Replace(paths.MachineKeyWriting, paths.MachineKey, secret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
        var point = key.ExportParameters(includePrivateParameters: false).Q;
        return MachineKeyStore.Jwk(point.X, point.Y);
    }

    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        byte[] secret;
        try
        {
            secret = File.ReadAllBytes(paths.MachineKey);
        }
        catch (Exception missing) when (missing is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new MachineKeyMissingException(missing);
        }
        try
        {
            using var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(secret, out _);
            return key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    public void Delete()
    {
        File.Delete(paths.MachineKeyWriting);
        File.Delete(paths.MachineKey);
    }
}
