using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Harnesty.Daemon;

// THE MACOS STORE (spec 3331, the platform key stores, §2.4): one P-256 key in
// the System keychain, which the store names at each act. The default keychain
// is the System one in the system context alone (developer.apple.com, TN3137,
// read 2026-12-22), so a supervisor under sudo that names none writes to
// another keychain and still declares this one. The store sets neither kSecUseDataProtectionKeychain nor kSecAttrSynchronizable,
// because a launchd daemon cannot use the data protection keychain (same
// page). The key is marked as not extractable, and no hardware holds it.

/// <summary>The key store whose private key a macOS keychain holds.</summary>
[SupportedOSPlatform("macos")]
internal sealed class KeychainKeyStore : IMachineKeyStore
{
    /// <summary>The application tag that finds the key again.</summary>
    internal const string Tag = "com.harnesty.daemon.machine";

    private const string Security = "/System/Library/Frameworks/Security.framework/Security";
    private const string CoreFoundation = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";

    /// <summary>The file of the System keychain.</summary>
    private const string SystemKeychain = "/Library/Keychains/System.keychain";

    private const int ItemNotFound = -25300;
    private const nint NumberInt32 = 3;
    private const int PointLength = 65;

    public string Name => MachineKeyStore.Keychain;

    public string Create()
    {
        // The delete is the replacement: a keychain holds two keys of one tag.
        Delete();
        using var held = new Held();
        var keychain = Open(held);
        var lasting = held.Dictionary(
            (Constant(Security, "kSecAttrIsPermanent"), Constant(CoreFoundation, "kCFBooleanTrue")),
            (Constant(Security, "kSecAttrApplicationTag"), held.Data(Encoding.UTF8.GetBytes(Tag))),
            (Constant(Security, "kSecAttrIsExtractable"), Constant(CoreFoundation, "kCFBooleanFalse")));
        var attributes = held.Dictionary(
            (Constant(Security, "kSecAttrKeyType"), Constant(Security, "kSecAttrKeyTypeECSECPrimeRandom")),
            (Constant(Security, "kSecAttrKeySizeInBits"), held.Number(256)),
            (Constant(Security, "kSecUseKeychain"), keychain),
            (Constant(Security, "kSecPrivateKeyAttrs"), lasting));
        var key = held.Take(CreateRandomKey(attributes, out var error), error);
        try
        {
            var point = PublicPoint(held, key);
            // THE KEYCHAIN MUST ANSWER THE KEY AGAIN, because a key that only
            // this process holds signs nothing after a restart.
            if (Find(held, keychain) is not { } kept || !PublicPoint(held, kept).AsSpan().SequenceEqual(point))
            {
                throw new KeyStoreFailedException("keychain-key-not-kept");
            }
            return MachineKeyStore.Jwk(point.AsSpan(1, 32), point.AsSpan(33, 32));
        }
        catch
        {
            _ = DeleteItems(Query(held, keychain));
            throw;
        }
    }

    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        using var held = new Held();
        var key = Find(held, Open(held)) ?? throw new MachineKeyMissingException();
        var signature = held.Take(
            CreateSignature(
                key, Constant(Security, "kSecKeyAlgorithmECDSASignatureMessageX962SHA256"), held.Data(data.ToArray()),
                out var error),
            error);
        return MachineKeyStore.P1363(Bytes(signature));
    }

    public void Delete()
    {
        using var held = new Held();
        var status = DeleteItems(Query(held, Open(held)));
        if (status is not (0 or ItemNotFound))
        {
            throw Refused(status);
        }
    }

    /// <summary>The System keychain. SecKeychainOpen is deprecated since macOS
    /// 10.10 with no successor for the file-based keychain, the only one a
    /// launchd daemon reaches (developer.apple.com, SecKeychainOpen and TN3137,
    /// read 2026-12-22).</summary>
    private static nint Open(Held held)
    {
        var status = OpenKeychain(SystemKeychain, out var keychain);
        return status == 0 ? held.Take(keychain, 0) : throw Refused(status);
    }

    /// <summary>The private key of this store in
    /// <paramref name="keychain"/>, or null where it holds none.</summary>
    private static nint? Find(Held held, nint keychain)
    {
        var status = CopyMatching(
            held.Dictionary(
                (Constant(Security, "kSecClass"), Constant(Security, "kSecClassKey")),
                (Constant(Security, "kSecAttrKeyClass"), Constant(Security, "kSecAttrKeyClassPrivate")),
                (Constant(Security, "kSecAttrApplicationTag"), held.Data(Encoding.UTF8.GetBytes(Tag))),
                (Constant(Security, "kSecMatchSearchList"), held.Array(keychain)),
                (Constant(Security, "kSecReturnRef"), Constant(CoreFoundation, "kCFBooleanTrue"))),
            out var found);
        return status switch
        {
            0 => held.Take(found, 0),
            ItemNotFound => null,
            _ => throw Refused(status),
        };
    }

    /// <summary>The uncompressed point of <paramref name="key"/>'s public
    /// half.</summary>
    private static byte[] PublicPoint(Held held, nint key)
    {
        var publicKey = held.Take(CopyPublicKey(key), 0);
        var point = Bytes(held.Take(CopyExternalRepresentation(publicKey, out var error), error));
        return point.Length == PointLength && point[0] == 4
            ? point
            : throw new KeyStoreFailedException("keychain-public-key-unexpected");
    }

    /// <summary>The query of every key item of this store. The file-based
    /// keychain deletes one match where the query names no limit
    /// (SecItemCopyMatching_osx in SecItem.cpp,
    /// github.com/apple-oss-distributions/Security, read 2026-12-22).</summary>
    private static nint Query(Held held, nint keychain) => held.Dictionary(
        (Constant(Security, "kSecClass"), Constant(Security, "kSecClassKey")),
        (Constant(Security, "kSecMatchSearchList"), held.Array(keychain)),
        (Constant(Security, "kSecMatchLimit"), Constant(Security, "kSecMatchLimitAll")),
        (Constant(Security, "kSecAttrApplicationTag"), held.Data(Encoding.UTF8.GetBytes(Tag))));

    private static KeyStoreFailedException Refused(nint status) =>
        new(string.Create(CultureInfo.InvariantCulture, $"keychain{status}"));

    /// <summary>The object that the framework's exported constant
    /// <paramref name="name"/> points to.</summary>
    private static nint Constant(string framework, string name) => Marshal.ReadIntPtr(Export(framework, name));

    private static nint Export(string framework, string name) =>
        NativeLibrary.GetExport(NativeLibrary.Load(framework), name);

    private static byte[] Bytes(nint data)
    {
        var bytes = new byte[(int)DataLength(data)];
        Marshal.Copy(DataPointer(data), bytes, 0, bytes.Length);
        return bytes;
    }

    /// <summary>The Core Foundation objects one call created, which it
    /// releases at its end.</summary>
    private sealed class Held : IDisposable
    {
        private readonly List<nint> _objects = [];

        /// <summary>Holds <paramref name="value"/>, or throws the refusal that
        /// <paramref name="error"/> names where it is null.</summary>
        internal nint Take(nint value, nint error)
        {
            if (error != 0)
            {
                _objects.Add(error);
            }
            if (value == 0)
            {
                throw Refused(error == 0 ? 0 : ErrorCode(error));
            }
            _objects.Add(value);
            return value;
        }

        internal nint Data(byte[] bytes) => Take(CreateData(0, bytes, bytes.Length), 0);

        /// <summary>An array of the one object
        /// <paramref name="value"/>.</summary>
        internal nint Array(nint value) =>
            Take(CreateArray(0, [value], 1, Export(CoreFoundation, "kCFTypeArrayCallBacks")), 0);

        internal nint Number(int value) => Take(CreateNumber(0, NumberInt32, ref value), 0);

        internal nint Dictionary(params ReadOnlySpan<(nint Key, nint Value)> entries)
        {
            var dictionary = Take(
                CreateDictionary(
                    0, 0, Export(CoreFoundation, "kCFTypeDictionaryKeyCallBacks"),
                    Export(CoreFoundation, "kCFTypeDictionaryValueCallBacks")),
                0);
            foreach (var (key, value) in entries)
            {
                SetValue(dictionary, key, value);
            }
            return dictionary;
        }

        public void Dispose()
        {
            foreach (var value in _objects)
            {
                Release(value);
            }
        }
    }

    [DllImport(CoreFoundation, EntryPoint = "CFRelease")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void Release(nint value);

    [DllImport(CoreFoundation, EntryPoint = "CFDataCreate")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint CreateData(nint allocator, byte[] bytes, nint length);

    [DllImport(CoreFoundation, EntryPoint = "CFDataGetLength")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint DataLength(nint data);

    [DllImport(CoreFoundation, EntryPoint = "CFDataGetBytePtr")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint DataPointer(nint data);

    [DllImport(CoreFoundation, EntryPoint = "CFArrayCreate")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint CreateArray(nint allocator, nint[] values, nint count, nint callbacks);

    [DllImport(CoreFoundation, EntryPoint = "CFNumberCreate")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint CreateNumber(nint allocator, nint type, ref int value);

    [DllImport(CoreFoundation, EntryPoint = "CFDictionaryCreateMutable")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint CreateDictionary(nint allocator, nint capacity, nint keyCallbacks, nint valueCallbacks);

    [DllImport(CoreFoundation, EntryPoint = "CFDictionarySetValue")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void SetValue(nint dictionary, nint key, nint value);

    [DllImport(CoreFoundation, EntryPoint = "CFErrorGetCode")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint ErrorCode(nint error);

    [DllImport(Security, EntryPoint = "SecKeychainOpen")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenKeychain([MarshalAs(UnmanagedType.LPUTF8Str)] string path, out nint keychain);

    [DllImport(Security, EntryPoint = "SecKeyCreateRandomKey")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint CreateRandomKey(nint attributes, out nint error);

    [DllImport(Security, EntryPoint = "SecKeyCopyPublicKey")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint CopyPublicKey(nint key);

    [DllImport(Security, EntryPoint = "SecKeyCopyExternalRepresentation")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint CopyExternalRepresentation(nint key, out nint error);

    [DllImport(Security, EntryPoint = "SecKeyCreateSignature")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint CreateSignature(nint key, nint algorithm, nint data, out nint error);

    [DllImport(Security, EntryPoint = "SecItemCopyMatching")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int CopyMatching(nint query, out nint result);

    [DllImport(Security, EntryPoint = "SecItemDelete")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int DeleteItems(nint query);
}
