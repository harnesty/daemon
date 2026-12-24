using System.Runtime.Versioning;

// Harnesty.Daemon: the daemon runtime (spec 0090, the daemon runtime and its
// local enrol command). `supervise` runs the supervisor that the service
// manager starts, `payload` runs the half that an update replaces, which the
// supervisor starts, and `check` proves that this build can supervise before it
// takes the place of the one that runs. `enrol` is the headless local enrol
// command. `status`, `resume` and `forget` are the local commands about the
// Machine (spec 0628, the supervisor renews its credential, §2.3), and
// `confirm` is the computer's side of an enable (spec 0621, the daemon
// capability registry, §2.3). The two `file-child` verbs serve one file order
// under a person's account, and the payload alone starts them. Every path a verb
// touches comes from DaemonPaths. The daemon runs on the three desktop and
// server systems of ADR-0175 decision 5 alone, which the platform analyzer reads
// from the attributes below.
//
// On Windows `supervise` answers the service control manager first (spec
// 3331, the platform key stores, §2.6). `Main` awaits nothing before that
// call, so it runs on the main thread, which the manager requires.
[assembly: SupportedOSPlatform("linux")]
[assembly: SupportedOSPlatform("macos")]
[assembly: SupportedOSPlatform("windows")]

namespace Harnesty.Daemon;

/// <summary>The entry point of the daemon.</summary>
internal static class Program
{
    internal static async Task<int> Main(string[] args)
    {
        var paths = DaemonPaths.FromEnvironment();
        switch (args)
        {
            case ["supervise"]:
                return OperatingSystem.IsWindows() ? WindowsService.Run(paths) : await Supervisor.RunAsync(paths);
            case [Supervisor.CheckVerb]:
                return Supervisor.Check(paths);
            // THE SUPERVISOR ALONE STARTS THE PAYLOAD, over a pipe. One that a
            // person starts at a terminal would hold a second tunnel.
            case [Payload.Verb, .. var rest] when Console.IsInputRedirected && Console.IsOutputRedirected:
                return await Payload.RunAsync(
                    paths, Console.OpenStandardInput(), Console.OpenStandardOutput(), trial: rest.Contains(Payload.Trial));
            case ["enrol", .. var rest]:
                return await EnrolCommand.RunAsync(
                    paths, rest, Console.IsInputRedirected ? Console.In : null, Console.Out, Console.Error,
                    CommandStreams.Process().Words, LocalWords.FromEnvironment());
            case [MachineCommand.Status or MachineCommand.Resume or MachineCommand.Forget, .. var rest]:
                return await MachineCommand.RunAsync(
                    paths, args[0], rest, CommandStreams.Process(), LocalWords.FromEnvironment());
            case [LocalShare.ShareVerb or LocalShare.UnshareVerb, .. var rest]:
                return await ShareCommand.RunAsync(
                    paths, args[0], rest, CommandStreams.Process(), LocalWords.FromEnvironment());
            case [LocalConfirm.Verb, .. var rest]:
                return await ConfirmCommand.RunAsync(paths, rest, Console.Out);
            case [FileChildEntry.EnterVerb]:
                return FileChildEntry.Enter();
            case [FileChildEntry.ServeVerb]:
                return FileChildEntry.Serve(FileWork.Serve);
            default:
                CommandStreams.Process().Words?.WriteLine(LocalWords.FromEnvironment().Of(Supervisor.VerbUnknown));
                return EnrolCommand.Print(Console.Out, new ChannelReply(null, Supervisor.VerbUnknown), EnrolCommand.Usage);
        }
    }
}
