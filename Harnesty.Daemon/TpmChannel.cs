using System.Buffers.Binary;
using System.Globalization;
using System.Net.Sockets;

namespace Harnesty.Daemon;

// THE COMMAND CHANNEL OF A TPM 2.0 (spec 3331, the platform key stores,
// §2.2). One command buffer goes out, and one answer comes back. The structure
// of each and every constant below follow the TPM 2.0 Library, by the values
// of tss2_tpm2_types.h (github.com/tpm2-software/tpm2-tss 4.1.3, read
// 2026-12-22). The daemon loads no TPM library, so it takes no package.
//
// THE RESOURCE MANAGER IS THE KERNEL'S. /dev/tpmrm0 takes one whole command in
// one write, and it removes the objects of a caller that closes it. A channel
// that is no such device keeps them, so each command that loads an object is
// paired with a flush.

/// <summary>One open command channel.</summary>
internal sealed class TpmChannel : IDisposable
{
    /// <summary>The prefix of an address that is a Unix domain socket rather
    /// than a device.</summary>
    internal const string SocketPrefix = "unix:";

    internal const uint OwnerHierarchy = 0x40000001;

    private const ushort NoSessions = 0x8001;
    private const ushort Sessions = 0x8002;
    private const uint PasswordSession = 0x40000009;
    private const int HeaderLength = 10;

    /// <summary>The largest answer a caller here can get: above any key area,
    /// and above the 4096 bytes of the kernel's own buffer.</summary>
    private const int AnswerLimit = 8192;

    /// <summary>Above the slowest key creation, and two waits stay below the
    /// limit of one exchange on the local channel.</summary>
    private static readonly TimeSpan AnswerWait = TimeSpan.FromSeconds(60);

    private readonly Action<byte[]> _send;
    private readonly Func<byte[], int, int> _receive;
    private readonly IDisposable _owner;

    private TpmChannel(Action<byte[]> send, Func<byte[], int, int> receive, IDisposable owner)
    {
        _send = send;
        _receive = receive;
        _owner = owner;
    }

    /// <summary>Whether a channel stands at <paramref name="address"/>.</summary>
    internal static bool Exists(string address) =>
        File.Exists(address.StartsWith(SocketPrefix, StringComparison.Ordinal) ? address[SocketPrefix.Length..] : address);

    /// <summary>Opens the channel at <paramref name="address"/>.</summary>
    /// <param name="address">The address.</param>
    /// <param name="limit">The longest wait for an answer on a socket, or
    /// null for the one the store takes. The kernel's driver bounds a command
    /// on the device itself.</param>
    /// <exception cref="KeyStoreFailedException">The channel does not
    /// open.</exception>
    internal static TpmChannel Open(string address, TimeSpan? limit = null)
    {
        try
        {
            if (address.StartsWith(SocketPrefix, StringComparison.Ordinal))
            {
                var (send, receive, owner) = LocalChannel.OpenTpm(address[SocketPrefix.Length..], limit ?? AnswerWait);
                return new TpmChannel(send, receive, owner);
            }
            // NO BUFFER AND NO LOCK: the device takes one command in one write.
            var device = new FileStream(address, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.ReadWrite,
                Share = FileShare.ReadWrite,
                BufferSize = 0,
            });
            return new TpmChannel(
                message => device.Write(message), (buffer, offset) => device.Read(buffer.AsSpan(offset)), device);
        }
        catch (Exception failure) when (IsChannelFailure(failure))
        {
            throw Unreachable(failure);
        }
    }

    /// <summary>Runs one command and answers a reader over what follows the
    /// answer's header.</summary>
    /// <param name="command">The command code.</param>
    /// <param name="handles">The handles of the command.</param>
    /// <param name="authorized">Whether the one handle takes an authorization,
    /// which is the empty password here.</param>
    /// <param name="parameters">The marshalled parameters.</param>
    /// <exception cref="KeyStoreFailedException">The TPM refused the command,
    /// or gave no whole answer.</exception>
    internal TpmReader Execute(uint command, ReadOnlySpan<uint> handles, bool authorized, byte[] parameters)
    {
        var body = new TpmWriter();
        foreach (var handle in handles)
        {
            body.UInt32(handle);
        }
        if (authorized)
        {
            // The authorization area: its size, the password session, an empty
            // nonce, no attribute, and the empty password.
            body.UInt32(9).UInt32(PasswordSession).UInt16(0).Byte(0).UInt16(0);
        }
        body.Bytes(parameters);
        var whole = body.ToArray();
        var message = new TpmWriter()
            .UInt16(authorized ? Sessions : NoSessions)
            .UInt32((uint)(HeaderLength + whole.Length))
            .UInt32(command)
            .Bytes(whole)
            .ToArray();
        byte[] answer;
        try
        {
            _send(message);
            answer = Receive();
        }
        catch (Exception failure) when (IsChannelFailure(failure))
        {
            throw Unreachable(failure);
        }
        var status = BinaryPrimitives.ReadUInt32BigEndian(answer.AsSpan(6));
        return status == 0
            ? new TpmReader(answer.AsMemory(HeaderLength))
            : throw new KeyStoreFailedException(string.Create(CultureInfo.InvariantCulture, $"tpm-rc-0x{status:x8}"));
    }

    public void Dispose() => _owner.Dispose();

    private byte[] Receive()
    {
        var buffer = new byte[AnswerLimit];
        var read = 0;
        var length = HeaderLength;
        while (read < length)
        {
            var count = _receive(buffer, read);
            if (count == 0)
            {
                throw new KeyStoreFailedException("tpm-answer-short");
            }
            read += count;
            if (read >= HeaderLength)
            {
                length = (int)Math.Min(BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(2)), int.MaxValue);
                if (length is < HeaderLength or > AnswerLimit)
                {
                    throw new KeyStoreFailedException("tpm-answer-malformed");
                }
            }
        }
        return buffer[..length];
    }

    private static bool IsChannelFailure(Exception failure) =>
        failure is IOException or UnauthorizedAccessException or SocketException;

    private static KeyStoreFailedException Unreachable(Exception failure) =>
        new("tpm-unreachable-" + failure.GetType().Name, failure);
}

/// <summary>Writes the big-endian forms a TPM command holds.</summary>
internal sealed class TpmWriter
{
    private readonly List<byte> _bytes = [];

    internal TpmWriter Byte(byte value)
    {
        _bytes.Add(value);
        return this;
    }

    internal TpmWriter UInt16(ushort value) => Byte((byte)(value >> 8)).Byte((byte)value);

    internal TpmWriter UInt32(uint value) => UInt16((ushort)(value >> 16)).UInt16((ushort)value);

    internal TpmWriter Bytes(ReadOnlySpan<byte> value)
    {
        _bytes.AddRange(value);
        return this;
    }

    /// <summary>A structure behind its 16-bit size, the TPM2B form.</summary>
    internal TpmWriter Sized(ReadOnlySpan<byte> value) => UInt16(checked((ushort)value.Length)).Bytes(value);

    internal byte[] ToArray() => [.. _bytes];
}

/// <summary>Reads the big-endian forms a TPM answer holds. A read past the end
/// is a refusal of the store, never another failure.</summary>
/// <param name="bytes">What the reader has not read.</param>
internal sealed class TpmReader(ReadOnlyMemory<byte> bytes)
{
    private ReadOnlyMemory<byte> _rest = bytes;

    internal bool AtEnd => _rest.IsEmpty;

    internal ushort UInt16() => BinaryPrimitives.ReadUInt16BigEndian(Bytes(2).Span);

    internal uint UInt32() => BinaryPrimitives.ReadUInt32BigEndian(Bytes(4).Span);

    internal ReadOnlyMemory<byte> Bytes(int count)
    {
        if (count > _rest.Length)
        {
            throw new KeyStoreFailedException("tpm-answer-malformed");
        }
        var taken = _rest[..count];
        _rest = _rest[count..];
        return taken;
    }

    /// <summary>A structure behind its 16-bit size, without the size.</summary>
    internal ReadOnlyMemory<byte> Sized() => Bytes(UInt16());
}
