using System.Text;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE COMMANDS `share` AND `unshare`, on the payload's side. Root alone runs
// them, because the kernel's word about the caller decides and not a word of
// the request.
//
// THE FOLDER GOES TO THE WORKSPACE BEFORE THE CONFIRMATION. A computer that was
// enrolled before it could share files confirms with success and is refused the
// folder. Removal of this order results in a capability that is on and has no
// folder, which leaves the person stuck.
//
// EACH SHARE CONFIRMS, and the Workspace alone knows whether one is owed. It
// refuses a second one for a capability that is on, which is no failure while
// this computer still holds the first. Removal of the question results in a
// person who turned Files off and on, reads a success here, and waits on the
// page. So `unshare` keeps the confirmation: with no folder it opens nothing,
// and only root shares again.

/// <summary>Shares one folder, and takes it back.</summary>
/// <param name="paths">The daemon's paths.</param>
/// <param name="shares">The folder a person shared here.</param>
/// <param name="capabilities">The capabilities of this computer.</param>
/// <param name="confirmations">What a person confirmed here.</param>
/// <param name="confirm">The confirmation.</param>
/// <param name="tunnel">The tunnel.</param>
/// <param name="run">Runs a child.</param>
/// <param name="log">The local log.</param>
/// <param name="find">Finds an account of this computer.</param>
internal sealed class LocalShare(
    DaemonPaths paths, LocalShares shares, LocalCapabilities capabilities, LocalConfirmations confirmations,
    LocalConfirm confirm, ITunnelAsk tunnel, RunFileChild run, LocalLog log,
    Func<string, LocalAccount?> find)
{
    /// <summary>The verb that shares a folder.</summary>
    internal const string ShareVerb = "share";

    /// <summary>The verb that takes it back.</summary>
    internal const string UnshareVerb = "unshare";

    /// <summary>The state of a reply after a share.</summary>
    internal const string Shared = "shared";

    /// <summary>The state of a reply after an <c>unshare</c>.</summary>
    internal const string Unshared = "unshared";

    /// <summary>Only Linux shares a folder in this release.</summary>
    internal const string Unsupported = "daemon-share-unsupported";

    /// <summary>This computer is no Machine.</summary>
    internal const string NotEnrolled = "daemon-share-not-enrolled";

    /// <summary>The path is not a whole path, or it holds a name with a dot in
    /// front.</summary>
    internal const string FolderForm = "daemon-share-folder-form";

    /// <summary>No folder has that path, or a link stands in it.</summary>
    internal const string FolderMissing = "daemon-share-folder-missing";

    /// <summary>A home folder, a system folder, or one that holds
    /// either.</summary>
    internal const string FolderTooWide = "daemon-share-folder-too-wide";

    /// <summary>The account does not own the folder.</summary>
    internal const string FolderNotOwned = "daemon-share-folder-not-owned";

    /// <summary>The account is no person's.</summary>
    internal const string AccountRefused = "daemon-share-account-refused";

    /// <summary>A folder of another account is shared here, see
    /// <see cref="LocalShares.OtherAccount"/>.</summary>
    internal const string AccountInUse = "daemon-share-account-in-use";

    /// <summary>The account cannot open the folder, or the system lacks what
    /// the file work needs.</summary>
    internal const string FolderUnread = "daemon-share-folder-unread";

    /// <summary>This Machine was enrolled before it could share
    /// files.</summary>
    internal const string MachineTooOld = "daemon-share-machine-too-old";

    /// <summary>The Workspace did not take the folder.</summary>
    internal const string Refused = "daemon-share-refused";

    /// <summary>The code of the Workspace for a Machine that holds no right to
    /// tell a folder.</summary>
    private const string NoAuthority = "policy-no-authority";

    /// <summary>The code of the Workspace for a capability that waits for no
    /// confirmation.</summary>
    private const string NotPending = "errors.daemon.capability-not-pending";

    private static readonly TimeSpan LookWait = TimeSpan.FromSeconds(20);

    /// <summary>The folders of the system, refused with everything in
    /// them.</summary>
    private static readonly string[] SystemFolders =
        ["bin", "boot", "dev", "etc", "lib", "lib32", "lib64", "libx32", "proc", "root", "run", "sbin", "sys", "usr"];

    /// <summary>The folders in which others lie. Each is refused by
    /// itself.</summary>
    private static readonly string[] Common = ["home", "media", "mnt", "opt", "srv", "tmp", "var"];

    /// <summary>Shares the folder of <paramref name="request"/>.</summary>
    internal async Task<ChannelReply> ShareAsync(ChannelRequest request, LocalPeer peer, CancellationToken cancellationToken)
    {
        var confirmation = request with { Verb = LocalConfirm.Verb, Capability = FileCapability.Key };
        if (!peer.Administrator)
        {
            // THE CONFIRMATION REFUSES THE ACCOUNT, and the Workspace records
            // it.
            return await confirm.ConfirmAsync(confirmation, peer, cancellationToken);
        }
        if (!OperatingSystem.IsLinux())
        {
            return Refuse(Unsupported);
        }
        if (!File.Exists(paths.Machine))
        {
            return Refuse(NotEnrolled);
        }
        var (folder, name, write) = (request.Folder ?? "", request.Account ?? "", request.Write == true);
        var person = LocalPeer.IsAccount(name) ? find(name) : null;
        if (Judge(folder, person, Passwd()) is { } fault)
        {
            return Refuse(fault);
        }
        // THE QUICK ANSWER. The share itself asks again under its lock.
        var before = shares.Read();
        var user = person!.User;
        if (LocalShares.OtherAccount(before, user) is { } standing)
        {
            return Refuse(AccountInUse) with { Account = standing };
        }
        string mark;
        try
        {
            using var open = FileSystemCalls.OpenFolder(folder);
            var state = FileSystemCalls.State(open);
            if (state.User != user)
            {
                return Refuse(FolderNotOwned);
            }
            mark = state.Mark;
        }
        catch (FileCallException failed)
        {
            return Refuse(failed.Error == FileSystemCalls.NoCall ? FolderUnread : FolderMissing);
        }

        var (made, other) = shares.Share(StoredMachine.Read(paths).Machine, folder, mark, name, user, write);
        if (other is not null)
        {
            return Refuse(AccountInUse) with { Account = other };
        }
        if (made is not { } share)
        {
            return Refuse(LocalChannel.RequestFailed);
        }
        // EVERY END BUT A SUCCESS TAKES THE SHARE BACK, a cancelled command
        // and a failure included.
        var stands = false;
        try
        {
            if (!await OpensAsync(share, cancellationToken))
            {
                return Refuse(FolderUnread);
            }
            string? refused;
            try
            {
                refused = await FileCapability.TellAsync(tunnel, share, cancellationToken);
            }
            catch (Exception untold) when (untold is IOException or TimeoutException or TunnelEndedException)
            {
                return Refuse(LocalConfirm.TunnelClosed);
            }
            if (refused is not null)
            {
                log.Write("share-refused", refused);
                return new ChannelReply(null, refused == NoAuthority ? MachineTooOld : Refused, Reason: refused);
            }
            if (await confirm.ConfirmAsync(confirmation, peer, cancellationToken) is { Code: not null } unconfirmed
                && !(unconfirmed.Code == NotPending && confirmations.Holds(FileCapability.Key)))
            {
                return unconfirmed;
            }
            stands = true;
            log.Write("shared", LogPath.Word(share.Root) + (write ? " write" : " read"));
            return new ChannelReply(share.Machine, null, State: Shared, Root: share.Root, Folder: folder, Write: write, Account: name);
        }
        finally
        {
            if (!stands)
            {
                if (!shares.TakeBack(share, before))
                {
                    log.Write("share-not-taken-back", LogPath.Word(share.Root));
                }
                await TellAgainAsync();
            }
        }
    }

    /// <summary>Takes the folder back. It changes nothing where none is
    /// shared, and answers the same.</summary>
    internal async Task<ChannelReply> UnshareAsync(LocalPeer peer, CancellationToken cancellationToken)
    {
        if (!peer.Administrator)
        {
            return Refuse(MachineCommand.NotAllowed);
        }
        // THE RECORD GOES FIRST, so an order that arrives now finds no folder.
        if (!shares.Forget())
        {
            return Refuse(LocalChannel.RequestFailed);
        }
        if (capabilities.Find(FileCapability.Key) is { } capability)
        {
            await capabilities.StopAsync(capability, cancellationToken);
        }
        log.Write("unshared");
        await TellAgainAsync();
        return new ChannelReply(null, null, State: Unshared);
    }

    /// <summary>Why <paramref name="folder"/> or <paramref name="person"/> is
    /// refused before anything opens, or null.</summary>
    /// <param name="folder">The folder.</param>
    /// <param name="person">The account, or null where there is none.</param>
    /// <param name="passwd">The text of the system's account file.</param>
    internal static string? Judge(string folder, LocalAccount? person, string passwd)
    {
        var names = folder.StartsWith('/') ? folder[1..].Split('/') : [];
        if (folder == "/")
        {
            return FolderTooWide;
        }
        if (names.Length == 0 || Encoding.UTF8.GetByteCount(folder) > 4095
            || !names.All(name => FileOrder.IsName(name) && name[0] != '.'))
        {
            return FolderForm;
        }
        if (SystemFolders.Contains(names[0]) || (names.Length == 1 && Common.Contains(names[0])))
        {
            return FolderTooWide;
        }
        if (person is not { IsPerson: true })
        {
            return AccountRefused;
        }
        // A HOME FOLDER, OR ONE THAT HOLDS A HOME FOLDER: the person's own,
        // and that of each account of this computer. A home of `/` is a
        // service's, and it would refuse every folder. The person's own home
        // counts under its real path too. Only that one is resolved: the look
        // at every home can hang on a network drive, and the check of the owner
        // stops the home of another person.
        var homes = passwd.Split('\n').Select(line => line.Split(':')).Where(fields => fields.Length > 5)
            .Select(fields => fields[5]).Append(person.Home).Append(person.RealHome() ?? "").Select(home => home.TrimEnd('/'));
        return homes.Any(home => home.Length > 0 && (home + "/").StartsWith(folder + "/", StringComparison.Ordinal))
            ? FolderTooWide
            : null;
    }

    /// <summary>Whether a child under the account lists the folder now, so a
    /// person learns here, and not from their AI tool, that it does not
    /// open.</summary>
    private async Task<bool> OpensAsync(StoredShare share, CancellationToken cancellationToken)
    {
        var order = Convert.ToHexStringLower(Guid.NewGuid().ToByteArray());
        var body = Encoding.UTF8.GetBytes($$"""{"order":"{{order}}","op":"list","path":"{{share.Root}}","seconds":15}""");
        var end = await run(
            share.Account, new FileChildInput(share.Folder, share.Mark, share.Root, false, share.Key, body), LookWait, cancellationToken);
        if (end.Outcome != FileChildOutcome.Answered)
        {
            log.Write("share-look-failed", end.Step ?? end.Outcome.ToString());
            return false;
        }
        using var answer = JsonDocument.Parse(end.Answer);
        if (Enrolment.Word(answer.RootElement, "code") is { } code)
        {
            log.Write("share-look-failed", code);
            return false;
        }
        return true;
    }

    /// <summary>Tells the Workspace what stands now. A report that fails waits
    /// for the next open of the tunnel.</summary>
    private async Task TellAgainAsync()
    {
        try
        {
            if (await FileCapability.TellAsync(tunnel, shares.Read(), CancellationToken.None) is { } refused)
            {
                log.Write("share-report-refused", refused);
            }
        }
        catch (Exception untold) when (untold is IOException or TimeoutException or TunnelEndedException)
        {
            log.Write("share-report-failed", untold.GetType().Name);
        }
    }

    private ChannelReply Refuse(string code)
    {
        log.Write("share-refused", code);
        return new ChannelReply(null, code);
    }

    private static string Passwd()
    {
        try
        {
            return File.ReadAllText("/etc/passwd");
        }
        catch (Exception unread) when (unread is IOException or UnauthorizedAccessException)
        {
            return "";
        }
    }
}
