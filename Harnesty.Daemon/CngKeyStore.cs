using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Harnesty.Daemon;

// THE WINDOWS STORE (spec 3331, the platform key stores, §2.3): one persisted
// CNG key under a fixed name, in the TPM key storage provider where it takes
// P-256, and otherwise in the software provider. The key belongs to the
// service's own account and carries no export policy, so no program reads its
// private part through CNG.
//
// NO CALLER REACHES THIS FILE BEFORE THE SERVICE REPORTS THAT IT RUNS.
// Microsoft states that a service which calls NCryptIsAlgSupported from its
// start routine can deadlock (learn.microsoft.com, NCryptIsAlgSupported, read
// 2026-12-22).

/// <summary>The key store whose private key a CNG key storage provider
/// holds.</summary>
/// <param name="name"><see cref="MachineKeyStore.CngTpm"/> or
/// <see cref="MachineKeyStore.CngSoftware"/>.</param>
[SupportedOSPlatform("windows")]
internal sealed class CngKeyStore(string name) : IMachineKeyStore
{
    /// <summary>The name of the persisted key.</summary>
    internal const string KeyName = "Harnesty.Daemon.Machine";

    private readonly CngProvider _provider = name == MachineKeyStore.CngTpm
        ? CngProvider.MicrosoftPlatformCryptoProvider
        : CngProvider.MicrosoftSoftwareKeyStorageProvider;

    public string Name { get; } = name;

    /// <summary>What decides whether this host offers a TPM key store: that a
    /// TPM stands, that it is a TPM 2.0, that its provider opens, and that the
    /// provider takes P-256. The first two questions exist because no Microsoft page states what the
    /// others answer on a computer with no TPM.</summary>
    internal static IEnumerable<(string Name, Func<uint> Ask)> TpmQuestions()
    {
        // The page of TPM_DEVICE_INFO: structVersion "must be set to
        // TPM_VERSION_20", which tbs.h defines as 2 (learn.microsoft.com,
        // TPM_DEVICE_INFO and Tbsi_GetDeviceInfo, read 2026-12-22).
        var device = new DeviceInfo { StructVersion = MachineKeyStore.TpmVersion20 };
        yield return ("tbs-device", () => GetDeviceInfo((uint)Marshal.SizeOf<DeviceInfo>(), ref device));
        yield return ("tbs-version", () => MachineKeyStore.VersionAnswer(device.TpmVersion));
        nint provider = 0;
        try
        {
            yield return ("cng-provider",
                () => (uint)OpenProvider(out provider, CngProvider.MicrosoftPlatformCryptoProvider.Provider, 0));
            yield return ("cng-algorithm",
                () => (uint)IsAlgorithmSupported(provider, CngAlgorithm.ECDsaP256.Algorithm, 0));
        }
        finally
        {
            if (provider != 0)
            {
                _ = FreeObject(provider);
            }
        }
    }

    public string Create()
    {
        try
        {
            using var key = CngKey.Create(CngAlgorithm.ECDsaP256, KeyName, new CngKeyCreationParameters
            {
                Provider = _provider,
                ExportPolicy = CngExportPolicies.None,
                KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey,
            });
            try
            {
                using var signer = new ECDsaCng(key);
                var point = signer.ExportParameters(includePrivateParameters: false).Q;
                return MachineKeyStore.Jwk(point.X, point.Y);
            }
            catch
            {
                key.Delete();
                throw;
            }
        }
        catch (Exception failure) when (failure is CryptographicException or PlatformNotSupportedException)
        {
            throw Refused(failure);
        }
    }

    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        try
        {
            if (!CngKey.Exists(KeyName, _provider))
            {
                throw new MachineKeyMissingException();
            }
            using var key = CngKey.Open(KeyName, _provider);
            using var signer = new ECDsaCng(key);
            return signer.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException failure)
        {
            throw Refused(failure);
        }
    }

    public void Delete()
    {
        try
        {
            if (CngKey.Exists(KeyName, _provider))
            {
                using var key = CngKey.Open(KeyName, _provider);
                key.Delete();
            }
        }
        catch (CryptographicException failure)
        {
            throw Refused(failure);
        }
    }

    private static KeyStoreFailedException Refused(Exception failure) =>
        new(string.Create(CultureInfo.InvariantCulture, $"cng-0x{failure.HResult:x8}"), failure);

    /// <summary>TPM_DEVICE_INFO of tbs.h.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceInfo
    {
        public uint StructVersion;
        public uint TpmVersion;
        public uint InterfaceType;
        public uint Revision;
    }

    [DllImport("tbs.dll", EntryPoint = "Tbsi_GetDeviceInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetDeviceInfo(uint size, ref DeviceInfo info);

    [DllImport("ncrypt.dll", EntryPoint = "NCryptOpenStorageProvider", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int OpenProvider(out nint provider, string name, uint flags);

    [DllImport("ncrypt.dll", EntryPoint = "NCryptIsAlgSupported", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int IsAlgorithmSupported(nint provider, string algorithm, uint flags);

    [DllImport("ncrypt.dll", EntryPoint = "NCryptFreeObject")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int FreeObject(nint handle);
}
