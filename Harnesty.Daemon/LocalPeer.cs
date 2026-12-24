using System.Buffers.Binary;
using System.Globalization;
using System.Net.Sockets;

namespace Harnesty.Daemon;

// WHO RUNS A LOCAL COMMAND, as the kernel states it (spec 0621, the daemon
// capability registry and the two-sided enable, §2.3). The kernel stamps the
// user id of the process that connected to the local channel, so no word of a
// request chooses it. Removal of this results in a request that names itself
// an administrator.
//
// ROOT ALONE IS A LOCAL ADMINISTRATOR ON LINUX AND MACOS, and a command under
// sudo runs as root. Membership of a `sudo` or `wheel` group is no proof: sudo
// asks that person for a password, and a program that runs in the person's
// name does not have it.
//
// ON WINDOWS THIS BUILD REFUSES EVERY ACCOUNT. A Unix domain socket there
// answers a process id and no account, and no Windows computer has proven a
// read of its token. So the answer is a refusal, and never a guess.

/// <summary>The process at the other end of the local channel.</summary>
/// <param name="UserId">Its effective user id, or null where the system
/// states none.</param>
internal sealed record LocalPeer(uint? UserId)
{
    /// <summary>The longest account name the Workspace takes.</summary>
    internal const int AccountLimit = 256;

    /// <summary>The account of a peer whose user id the system does not
    /// state.</summary>
    internal const string UnknownAccount = "unknown";

    /// <summary>Whether the peer is a local administrator.</summary>
    internal bool Administrator => UserId == 0;

    /// <summary>The peer of <paramref name="connected"/>. It never throws: a
    /// peer the system does not state is no administrator.</summary>
    internal static LocalPeer Of(Socket connected)
    {
        try
        {
            return new LocalPeer(
                OperatingSystem.IsLinux() ? Linux(connected) : OperatingSystem.IsMacOS() ? MacOS(connected) : null);
        }
        catch (Exception unread) when (unread is SocketException or ObjectDisposedException)
        {
            return new LocalPeer((uint?)null);
        }
    }

    /// <summary>The name of the account that ran the command. A command under
    /// sudo states the person's own account, and only root is believed there,
    /// because root can run as any account.</summary>
    /// <param name="sudoAccount">The account the command states.</param>
    /// <param name="passwd">The text of the system's account file.</param>
    internal string Account(string? sudoAccount, string passwd)
    {
        if (UserId is not { } user)
        {
            return UnknownAccount;
        }
        if (Administrator && IsAccount(sudoAccount))
        {
            return sudoAccount!;
        }
        // AN ACCOUNT OF A DIRECTORY SERVICE stands in no local file, and its
        // number still names it.
        var number = user.ToString(CultureInfo.InvariantCulture);
        return passwd.Split('\n').Select(line => line.Split(':'))
            .FirstOrDefault(fields => fields.Length > 2 && fields[2] == number && IsAccount(fields[0]))?[0]
            ?? "uid-" + number;
    }

    /// <summary>Whether the Workspace takes <paramref name="name"/> as an
    /// account. It ends the tunnel of a daemon that sends another
    /// one.</summary>
    internal static bool IsAccount(string? name) =>
        name is { Length: > 0 and <= AccountLimit } && !string.IsNullOrWhiteSpace(name)
        && !name.Any(letter => char.IsControl(letter) || char.IsSurrogate(letter));

    // SOL_SOCKET 1, SO_PEERCRED 17 and struct ucred { pid, uid, gid }, each
    // four bytes (unix(7); asm-generic/socket.h, read 2026-12-22).
    private static uint? Linux(Socket connected)
    {
        Span<byte> credentials = stackalloc byte[12];
        return connected.GetRawSocketOption(1, 17, credentials) == credentials.Length
            ? BitConverter.ToUInt32(credentials[4..8])
            : null;
    }

    // SOL_LOCAL 0, LOCAL_PEERCRED 1 and struct xucred { cr_version, cr_uid,
    // … }, whose version is 0 (sys/un.h and sys/ucred.h of macOS). No Mac has
    // run this read, so a wrong length or version answers no account.
    private static uint? MacOS(Socket connected)
    {
        Span<byte> credentials = stackalloc byte[76];
        return connected.GetRawSocketOption(0, 1, credentials) == credentials.Length
            && BinaryPrimitives.ReadUInt32LittleEndian(credentials) == 0
            ? BinaryPrimitives.ReadUInt32LittleEndian(credentials[4..])
            : null;
    }
}
