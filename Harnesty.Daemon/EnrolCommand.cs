using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace Harnesty.Daemon;

// THE HEADLESS LOCAL ENROL COMMAND (spec 0090, the daemon runtime, §2).
// It reads the enrolment code from standard
// input and its other inputs on the command line, judges them
// before it calls the supervisor, sends them over the local channel, and
// prints the reply as one JSON object: `{"machine":"…","keyStore":"…"}` for an
// enrolled Machine and the store that holds its key, or `{"code":"…"}` for a
// refusal (ADR-0060, codes, not prose). The
// setup wizard of spec 0623 calls it and renders the label of each code. Where
// standard error is a terminal, it takes the same answer in words, as for the
// commands of MachineCommand. Neither holds the enrolment code.
//
// THE CODE NEVER TRAVELS IN THE COMMAND LINE. Any local account reads the
// command line of a process in /proc/<pid>/cmdline, and a shell keeps it in
// its history, so a code there results in an account that redeems it first
// with its own key.

/// <summary>The command a person, or the setup wizard, runs.</summary>
internal static class EnrolCommand
{
    /// <summary>No supervisor takes a connection on the channel, so nothing
    /// was sent.</summary>
    internal const string SupervisorUnreachable = "daemon-supervisor-unreachable";

    /// <summary>The command waits on a terminal for the pasted enrolment
    /// code. It goes to standard error.</summary>
    internal const string CodeAwaited = "daemon-enrol-code-awaited";

    /// <summary>The words of an enrolled Machine.</summary>
    internal const string DoneWords = "enrol.done";

    /// <summary>The words of a refusal whose code has none of its
    /// own.</summary>
    internal const string RefusedWords = "enrol.refused";

    /// <summary>The refusals of the Workspace that a person can act on, each
    /// with its own words.</summary>
    internal static readonly string[] WorkspaceCodes =
    [
        "errors.credential.workspace-environment-unheld", "errors.daemon.enrolment-code-invalid",
        "errors.daemon.host-region-outside-residency", "errors.daemon.host-region-unknown", "errors.tier.machine-limit",
    ];

    /// <summary>The exit code of an enrolled Machine.</summary>
    internal const int Enrolled = 0;

    /// <summary>The exit code of a refusal.</summary>
    internal const int Refused = 1;

    /// <summary>The exit code of a command line this command does not
    /// take.</summary>
    internal const int Usage = 64;

    /// <summary>The exit code of a supervisor that did not answer.</summary>
    internal const int Unavailable = 69;

    private static readonly string[] Options =
        ["--workspace-host", "--workspace-environment", "--region", "--console-account"];

    /// <summary>Runs the command over <paramref name="arguments"/>, the words
    /// after <c>enrol</c>, with the code as the first line of
    /// <paramref name="input"/>, and answers its exit code. A null
    /// <paramref name="input"/> is a terminal: the command writes
    /// <see cref="CodeAwaited"/> to <paramref name="error"/> and reads the
    /// code with no echo. <paramref name="terminal"/> takes each answer in
    /// <paramref name="words"/>, or is null where no person reads.
    /// <paramref name="send"/> is the local channel of a test.</summary>
    internal static async Task<int> RunAsync(
        DaemonPaths paths, IReadOnlyList<string> arguments, TextReader? input, TextWriter output, TextWriter error,
        TextWriter? terminal, LocalWords words,
        Func<string, ChannelRequest, CancellationToken, Task<ChannelReply?>>? send = null)
    {
        if (Read(arguments) is not { } values)
        {
            return End(new ChannelReply(null, Enrolment.InputInvalid), Usage);
        }
        var code = (input is null ? ReadAtTerminal(error, terminal, words) : input.ReadLine())?.Trim();
        var request = new ChannelRequest(
            Supervisor.EnrolVerb,
            code,
            values.GetValueOrDefault("--workspace-host"),
            values.GetValueOrDefault("--workspace-environment"),
            values.GetValueOrDefault("--region"),
            values.GetValueOrDefault("--console-account"));
        // BAD INPUT IS JUDGED HERE, so it exits 64 whether the supervisor
        // runs or not.
        if (Enrolment.Redemption(request) is null)
        {
            return End(new ChannelReply(null, Enrolment.InputInvalid), Usage);
        }

        // THE CODE GOES TO NO CHANNEL ANOTHER ACCOUNT CAN PLACE.
        if (Untrusted(paths.ChannelFault()) is { } untrusted)
        {
            return End(new ChannelReply(null, untrusted.Code), untrusted.Exit);
        }

        ChannelReply? reply;
        using (var bound = new CancellationTokenSource(LocalChannel.ExchangeLimit))
        {
            try
            {
                reply = await (send ?? LocalChannel.SendAsync)(paths.Channel, request, bound.Token);
            }
            catch (SocketException refused) when (refused.SocketErrorCode == SocketError.AccessDenied)
            {
                return End(new ChannelReply(null, MachineCommand.NotAllowed), Refused);
            }
            catch (Exception failure) when (failure is SocketException or OperationCanceledException)
            {
                return End(new ChannelReply(null, SupervisorUnreachable), Unavailable);
            }
        }
        // THE SUPERVISOR TOOK THE REQUEST AND GAVE NO REPLY, such as at a
        // stop during the redemption, so the Workspace may hold a Machine.
        // The code is the one that tells the person to look for it.
        reply ??= new ChannelReply(null, Enrolment.WorkspaceUnreachable);
        return End(reply, reply switch
        {
            { Machine: not null } => Enrolled,
            { Code: Enrolment.InputInvalid } => Usage,
            _ => Refused,
        });

        int End(ChannelReply answer, int exit)
        {
            terminal?.WriteLine(answer.Code is { } refusal
                ? words.Of(words.Holds(refusal) ? refusal : RefusedWords, ("reason", refusal))
                : words.Of(DoneWords, ("machine", answer.Machine)));
            return Print(output, answer, exit);
        }
    }

    /// <summary>The code and the exit code of a channel this command does not
    /// trust, or null where <paramref name="fault"/> is null. A channel whose
    /// directory does not stand has no supervisor.</summary>
    internal static (string Code, int Exit)? Untrusted(DirectoryFault? fault) => fault switch
    {
        null => null,
        DirectoryFault.Absent => (SupervisorUnreachable, Unavailable),
        _ => (DirectoryTrust.Refused, Refused),
    };

    // ON A TERMINAL THE CODE GETS NO ECHO. An echo puts the code on the
    // screen and in the scrollback of the terminal, where a person or a
    // screen recording reads it. A silent wait reads as a hung command, so
    // the command writes one line to standard error before it reads: the words
    // on a terminal, and else the code.
    // Automation redirects standard input from a file or a secret store, and
    // that path reads the first line and writes nothing more.

    /// <summary>Asks for the code on <paramref name="terminal"/>, or writes
    /// <see cref="CodeAwaited"/> to <paramref name="error"/> with none,
    /// reads the code with no echo, and ends the line.</summary>
    private static string ReadAtTerminal(TextWriter error, TextWriter? terminal, LocalWords words)
    {
        if (terminal is null)
        {
            _ = Print(error, new ChannelReply(null, CodeAwaited), Enrolled);
        }
        else
        {
            terminal.WriteLine(words.Of(CodeAwaited));
        }
        var code = ReadWithoutEcho();
        error.WriteLine();
        return code;
    }

    /// <summary>The keys up to Enter, less each key that Backspace
    /// removes.</summary>
    private static string ReadWithoutEcho()
    {
        var code = new StringBuilder();
        while (Console.ReadKey(intercept: true) is var key
            && key.Key != ConsoleKey.Enter && key.KeyChar is not ('\r' or '\n'))
        {
            if (key.Key == ConsoleKey.Backspace || key.KeyChar is '\b' or '\x7f')
            {
                code.Length = Math.Max(0, code.Length - 1);
            }
            else if (key.KeyChar != '\0')
            {
                code.Append(key.KeyChar);
            }
        }
        return code.ToString();
    }

    /// <summary>Each option and its value, or null where a word is not an
    /// option of <see cref="Options"/>, an option repeats, or a value is
    /// absent.</summary>
    private static Dictionary<string, string>? Read(IReadOnlyList<string> arguments)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var index = 0; index < arguments.Count; index += 2)
        {
            if (!Options.Contains(arguments[index], StringComparer.Ordinal)
                || index + 1 >= arguments.Count
                || !values.TryAdd(arguments[index], arguments[index + 1]))
            {
                return null;
            }
        }
        return values;
    }

    /// <summary>Prints <paramref name="reply"/> and answers
    /// <paramref name="exit"/>.</summary>
    internal static int Print(TextWriter output, ChannelReply reply, int exit)
    {
        output.WriteLine(JsonSerializer.Serialize(reply, DaemonJson.Default.ChannelReply));
        return exit;
    }
}
