using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Harnesty.Daemon;

// A DIRECTORY THAT STOOD BEFORE THE FIRST START IS JUDGED, NEVER ADOPTED
// (spec 3331, the platform key stores, §2.7). Every local account of a Windows
// computer can create a folder under the common application data folder. An
// account that creates the daemon's folders first stays their owner, keeps the
// entries it set on the files inside, and can point a link elsewhere. Removal
// of this results in a daemon that writes its key, and takes its enrolment
// code, where that account reads both.
//
// The judgement and the order of the acts are pure functions over what the
// file system answered, so a Linux test decides each case, and only the reads
// and the writes of the access lists need Windows.

/// <summary>What a directory fails. The value is the exit code of the start
/// it ended, because the Windows service control manager keeps that code and
/// drops standard error.</summary>
internal enum DirectoryFault
{
    /// <summary>A link, a junction or a file stands at its path.</summary>
    Link = 10,

    /// <summary>An account the daemon does not trust owns it.</summary>
    Owner = 11,

    /// <summary>Its protected list is another service account's.</summary>
    Held = 12,

    /// <summary>A link stands inside it.</summary>
    ChildLink = 13,

    /// <summary>An account the daemon does not trust owns a file
    /// inside it.</summary>
    ChildOwner = 14,

    /// <summary>A file inside it grants such an account a right of its
    /// own.</summary>
    ChildGrant = 15,

    /// <summary>It holds the local channel, and its list is not
    /// protected.</summary>
    Open = 16,

    /// <summary>This account cannot read, create or change it.</summary>
    Unreadable = 17,

    /// <summary>It holds the local channel, and it does not stand.</summary>
    Absent = 18,
}

/// <summary>One of the daemon's directories is not the daemon's
/// alone.</summary>
/// <param name="fault">What the directory failed.</param>
/// <param name="path">The directory.</param>
/// <param name="inner">The cause, where one was thrown.</param>
internal sealed class DirectoryUntrustedException(DirectoryFault fault, string path, Exception? inner = null)
    : Exception($"{DirectoryTrust.Refused} {fault} {path}", inner)
{
    /// <summary>What the directory failed.</summary>
    internal DirectoryFault Fault { get; } = fault;
}

/// <summary>What stands inside a directory.</summary>
/// <param name="Link">Whether it is a symbolic link or a junction.</param>
/// <param name="Owner">The owner's security identifier.</param>
/// <param name="Granted">Each identifier an entry of its own grants a right,
/// the inherited entries left out.</param>
internal sealed record ChildFacts(bool Link, string Owner, IReadOnlyList<string> Granted);

/// <summary>What stands at a directory's path.</summary>
/// <param name="Link">Whether it is a reparse point, or a file.</param>
/// <param name="Owner">The owner's security identifier.</param>
/// <param name="Protected">Whether its access list inherits nothing.</param>
/// <param name="Granted">Each identifier its access list grants a
/// right.</param>
/// <param name="Children">What stands inside it, the local channel's socket
/// left out.</param>
internal sealed record DirectoryFacts(
    bool Link, string Owner, bool Protected, IReadOnlyList<string> Granted, IReadOnlyList<ChildFacts> Children);

/// <summary>The reads and the writes of one directory.</summary>
/// <param name="Read">What stands at its path, or null where nothing
/// does.</param>
/// <param name="Create">Creates it with the protected list in one act. It
/// does nothing where a directory stands.</param>
/// <param name="Protect">Sets the protected list on it.</param>
/// <param name="Remove">Removes the local channel's socket and the directory,
/// and fails where anything else stands inside.</param>
internal sealed record DirectoryActs(Func<DirectoryFacts?> Read, Action Create, Action Protect, Action Remove);

/// <summary>Judges and secures the daemon's directories on Windows.</summary>
internal static class DirectoryTrust
{
    /// <summary>The code of an enrol command that a directory ended, and the
    /// first word of a start that one ended.</summary>
    internal const string Refused = "daemon-directory-refused";

    /// <summary>The identifiers of the system and of the administrators
    /// group (learn.microsoft.com, Well-known SIDs, read 2026-12-22). Each can
    /// take any file of the computer, so neither gains by a planted
    /// one.</summary>
    internal const string SystemAccount = "S-1-5-18";

    internal const string Administrators = "S-1-5-32-544";

    /// <summary>What <paramref name="directory"/> fails for a process of
    /// <paramref name="account"/>, or null where it fails nothing.</summary>
    internal static DirectoryFault? Judge(DirectoryFacts directory, string account)
    {
        bool Trusted(string identifier) =>
            identifier == account || identifier is SystemAccount or Administrators;
        if (directory.Link)
        {
            return DirectoryFault.Link;
        }
        if (!Trusted(directory.Owner))
        {
            return DirectoryFault.Owner;
        }
        // A PROTECTED LIST IS ONE A DAEMON OR ITS INSTALLER SET. One that
        // leaves this account out, or names another one, belongs to a service
        // of another account, and a supervisor run by hand never takes it.
        if (directory.Protected && !(directory.Granted.Contains(account) && directory.Granted.All(Trusted)))
        {
            return DirectoryFault.Held;
        }
        return directory.Children.Any(child => child.Link) ? DirectoryFault.ChildLink
            : directory.Children.Any(child => !Trusted(child.Owner)) ? DirectoryFault.ChildOwner
            : directory.Children.Any(child => !child.Granted.All(Trusted)) ? DirectoryFault.ChildGrant
            : null;
    }

    /// <summary>
    /// What stops a process of <paramref name="account"/> from trusting what
    /// answers on the local channel below <paramref name="directory"/>, or
    /// null where nothing does. <b>A directory that inherits its rights holds
    /// no trusted channel, whoever owns it</b>, because every local account
    /// can create a file there. Removal of this results in an enrolment code
    /// that a standard user's own socket reads while the service is stopped.
    /// </summary>
    /// <param name="directory">What stands at the path, or null where nothing
    /// does.</param>
    /// <param name="account">The process's account.</param>
    internal static DirectoryFault? JudgeChannel(DirectoryFacts? directory, string account) =>
        directory is null ? DirectoryFault.Absent
        : Judge(directory, account) ?? (directory.Protected ? (DirectoryFault?)null : DirectoryFault.Open);

    /// <summary>
    /// Makes one directory the daemon's alone, or throws. Each act is followed
    /// by a judgement of what now stands. So a directory or a link that
    /// another account puts there between two acts is refused before the list
    /// is set on it.
    /// <para>
    /// <b>The channel's directory is made anew where it was open.</b> A socket
    /// that another account opened there would else stand, and answer, in the
    /// protected directory until this supervisor removes it.
    /// </para>
    /// </summary>
    /// <param name="path">The directory.</param>
    /// <param name="account">The process's account.</param>
    /// <param name="holdsChannel">Whether the local channel stands in
    /// it.</param>
    /// <param name="acts">The acts on the file system.</param>
    /// <exception cref="DirectoryUntrustedException">The directory is
    /// refused.</exception>
    internal static void Take(string path, string account, bool holdsChannel, DirectoryActs acts)
    {
        DirectoryFacts? Judged()
        {
            var facts = acts.Read();
            return facts is not null && Judge(facts, account) is { } fault
                ? throw new DirectoryUntrustedException(fault, path)
                : facts;
        }

        var standing = Judged();
        if (holdsChannel && standing is { Protected: false })
        {
            acts.Remove();
            standing = Judged();
        }
        if (standing is null)
        {
            acts.Create();
            standing = Judged() ?? throw new DirectoryUntrustedException(DirectoryFault.Unreadable, path);
        }
        if (holdsChannel && !standing.Protected)
        {
            throw new DirectoryUntrustedException(DirectoryFault.Open, path);
        }
        acts.Protect();
        Judged();
    }

    /// <summary>Throws where a directory of <paramref name="paths"/> stands
    /// and <see cref="Judge"/> refuses it. It changes nothing.</summary>
    /// <param name="paths">The directories, each parent before its
    /// child.</param>
    /// <param name="channel">The local channel's socket, which is a reparse
    /// point of its own kind, and which <see cref="JudgeChannel"/>
    /// covers.</param>
    /// <exception cref="DirectoryUntrustedException">A directory is
    /// refused.</exception>
    [SupportedOSPlatform("windows")]
    internal static void Check(IEnumerable<string> paths, string channel)
    {
        var account = Account().Value;
        foreach (var path in paths)
        {
            Guarded(path, () =>
            {
                if (Read(path, channel) is { } facts && Judge(facts, account) is { } fault)
                {
                    throw new DirectoryUntrustedException(fault, path);
                }
            });
        }
    }

    /// <summary>What stops this process from trusting the local channel, or
    /// null where nothing does: the first fault of
    /// <see cref="JudgeChannel"/>.</summary>
    /// <param name="paths">The channel's directory behind its
    /// parents.</param>
    /// <param name="channel">The local channel's socket.</param>
    [SupportedOSPlatform("windows")]
    internal static DirectoryFault? CheckChannel(IEnumerable<string> paths, string channel)
    {
        var account = Account().Value;
        DirectoryFault? fault = null;
        foreach (var path in paths)
        {
            try
            {
                Guarded(path, () => fault = JudgeChannel(Read(path, channel), account));
            }
            catch (DirectoryUntrustedException refused)
            {
                fault = refused.Fault;
            }
            if (fault is not null)
            {
                break;
            }
        }
        return fault;
    }

    /// <summary>Gives each directory a protected access list that grants the
    /// system and this process's account alone and passes to every child. A
    /// parent is secured before its child is judged, so no other account can
    /// swap the child after that.</summary>
    /// <param name="paths">The directories, each parent before its
    /// child.</param>
    /// <param name="runtime">The directory of the local channel.</param>
    /// <param name="channel">The local channel's socket.</param>
    /// <exception cref="DirectoryUntrustedException">A directory is
    /// refused.</exception>
    [SupportedOSPlatform("windows")]
    internal static void Secure(IEnumerable<string> paths, string runtime, string channel)
    {
        var account = Account();
        DirectorySecurity List()
        {
            var access = new DirectorySecurity();
            access.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var reader in new[] { new SecurityIdentifier(SystemAccount), account })
            {
                access.AddAccessRule(new FileSystemAccessRule(
                    reader, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            }
            return access;
        }
        foreach (var path in paths)
        {
            Guarded(path, () => Take(
                path, account.Value, string.Equals(path, runtime, StringComparison.OrdinalIgnoreCase),
                new DirectoryActs(
                    () => Read(path, channel),
                    () => new DirectoryInfo(path).Create(List()),
                    () => new DirectoryInfo(path).SetAccessControl(List()),
                    () =>
                    {
                        File.Delete(channel);
                        Directory.Delete(path);
                    })));
        }
    }

    [SupportedOSPlatform("windows")]
    private static DirectoryFacts? Read(string path, string channel)
    {
        var link = new DirectoryFacts(true, "", false, [], []);
        var directory = new DirectoryInfo(path);
        if (!directory.Exists)
        {
            // A file, or a link whose target is absent, stands at the path and
            // reads as no directory.
            return File.Exists(path) || directory.LinkTarget is not null ? link : null;
        }
        // THE LINK IS JUDGED FIRST, because every read below follows one.
        if (directory.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            return link;
        }
        var security = directory.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        var children = new List<ChildFacts>();
        foreach (var child in directory.EnumerateFileSystemInfos())
        {
            if (string.Equals(child.FullName, channel, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            if (child.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                children.Add(new ChildFacts(true, "", []));
                continue;
            }
            FileSystemSecurity held = child is DirectoryInfo inner
                ? inner.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                : ((FileInfo)child).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            children.Add(new ChildFacts(false, Owner(held), Granted(held, inherited: false)));
        }
        return new DirectoryFacts(
            false, Owner(security), security.AreAccessRulesProtected, Granted(security, inherited: true), children);
    }

    // AN OBJECT WITH NO OWNER ANSWERS THE EMPTY WORD, which no judgement
    // trusts.
    [SupportedOSPlatform("windows")]
    private static string Owner(FileSystemSecurity security) =>
        security.GetOwner(typeof(SecurityIdentifier))?.Value ?? "";

    [SupportedOSPlatform("windows")]
    private static List<string> Granted(FileSystemSecurity security, bool inherited)
    {
        var granted = new List<string>();
        foreach (FileSystemAccessRule rule in security.GetAccessRules(
                     includeExplicit: true, includeInherited: inherited, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow)
            {
                granted.Add(rule.IdentityReference.Value);
            }
        }
        return granted;
    }

    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier Account()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User ?? throw new InvalidOperationException("The process has no account.");
    }

    /// <summary>Runs <paramref name="act"/>, and answers a refusal of the
    /// file system as a refusal of the directory: a directory this account
    /// cannot read or change is not its own.</summary>
    private static void Guarded(string path, Action act)
    {
        try
        {
            act();
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
        {
            throw new DirectoryUntrustedException(DirectoryFault.Unreadable, path, failure);
        }
    }
}
