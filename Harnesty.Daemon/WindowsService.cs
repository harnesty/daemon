using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Harnesty.Daemon;

// THE WINDOWS SERVICE HANDSHAKE (spec 3331, the platform key stores, §2.6).
// The main thread connects to the service control manager, which calls the
// service routine on a thread of its own. The routine reports that the service
// runs only after the local channel accepts, and it reports the stop once.
// Removal of this results in a service that the manager stops as unresponsive
// at each start.
//
// A PROGRAM A PERSON STARTS IS NO SERVICE. The connect then fails with
// ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, and the supervisor runs as a console
// program that stops at Ctrl+C and calls no service function
// (learn.microsoft.com, StartServiceCtrlDispatcherW, read 2026-12-22).

/// <summary>Runs the supervisor under the Windows service control
/// manager.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsService
{
    // The manager reads this name for a shared process alone.
    private const string ServiceName = "HarnestyDaemon";

    private const int NotStartedByTheManager = 1063;
    private const uint ServiceSpecificError = 1066;
    private const uint CallNotImplemented = 120;

    private const uint OwnProcess = 0x10;
    private const uint Stopped = 1;
    private const uint StartPending = 2;
    private const uint StopPending = 3;
    private const uint Running = 4;
    private const uint AcceptStopAndShutdown = 0x1 | 0x4;

    private const uint ControlStop = 1;
    private const uint ControlInterrogate = 4;
    private const uint ControlShutdown = 5;

    /// <summary>The time a pending state may take, in milliseconds, before
    /// the manager can judge the service as failed.</summary>
    private const uint PendingWait = 30_000;

    private delegate void ServiceRoutine(uint count, nint arguments);

    private delegate uint ControlHandler(uint control, uint eventType, nint eventData, nint context);

    // THE MANAGER HOLDS ONLY THE FUNCTION POINTERS, so these fields keep the
    // delegates alive for the process.
    private static readonly ServiceRoutine Routine = Serve;
    private static readonly ControlHandler Handler = Control;

    private static readonly CancellationTokenSource Stop = new();
    private static readonly Lock Gate = new();
    private static DaemonPaths? paths;
    private static nint status;
    private static uint state;
    private static int exit;

    /// <summary>Runs the supervisor to its stop and answers its exit
    /// code.</summary>
    internal static int Run(DaemonPaths daemon)
    {
        paths = daemon;
        // Two entries of a name and a routine, and the second one is empty.
        var table = Marshal.AllocHGlobal(4 * nint.Size);
        var name = Marshal.StringToHGlobalUni(ServiceName);
        Marshal.WriteIntPtr(table, 0, name);
        Marshal.WriteIntPtr(table, nint.Size, Marshal.GetFunctionPointerForDelegate(Routine));
        Marshal.WriteIntPtr(table, 2 * nint.Size, 0);
        Marshal.WriteIntPtr(table, 3 * nint.Size, 0);
        try
        {
            if (StartDispatcher(table))
            {
                return exit;
            }
            var error = Marshal.GetLastPInvokeError();
            if (error == NotStartedByTheManager)
            {
                return Supervisor.RunAsync(daemon).GetAwaiter().GetResult();
            }
            Note("service-connect-failed", error.ToString(CultureInfo.InvariantCulture));
            return 1;
        }
        finally
        {
            Marshal.FreeHGlobal(name);
            Marshal.FreeHGlobal(table);
        }
    }

    private static void Serve(uint count, nint arguments)
    {
        status = RegisterHandler(ServiceName, Marshal.GetFunctionPointerForDelegate(Handler), 0);
        if (status == 0)
        {
            exit = 1;
            Note(
                "service-handler-failed", Marshal.GetLastPInvokeError().ToString(CultureInfo.InvariantCulture));
            return;
        }
        Report(StartPending);
        try
        {
            exit = Supervisor.RunAsync(paths!, () => Report(Running), Stop.Token).GetAwaiter().GetResult();
        }
        // A FAILURE IS REPORTED, never thrown into the manager's thread. The
        // manager runs a recovery action after a stop reported with an error
        // only where the installer set one and set
        // fFailureActionsOnNonCrashFailures (learn.microsoft.com,
        // SERVICE_FAILURE_ACTIONS_FLAG, read 2026-12-22). Spec 0112 (the
        // daemon release row) owns the install packages.
        catch (Exception failure)
        {
            exit = 1;
            Note("supervisor-failed", failure.GetType().Name);
        }
        Report(Stopped);
    }

    /// <summary>Writes one line to the local log, or to standard error where
    /// the log's directory is not the daemon's alone.</summary>
    private static void Note(string name, string value)
    {
        try
        {
            paths!.CheckDirectories();
            new LocalLog(paths.Log).Write(name, value);
        }
        catch (DirectoryUntrustedException refused)
        {
            Console.Error.WriteLine($"{name} {value} {refused.Message}");
        }
    }

    private static uint Control(uint control, uint eventType, nint eventData, nint context)
    {
        switch (control)
        {
            case ControlStop or ControlShutdown:
                Report(StopPending);
                // The handler answers at once, and the service routine closes
                // the channel.
                _ = Stop.CancelAsync();
                return 0;
            case ControlInterrogate:
                return 0;
            default:
                return CallNotImplemented;
        }
    }

    /// <summary>Reports <paramref name="next"/>, unless the service already
    /// passed it: a start that ends after a stop request never reads as
    /// running, and nothing follows the one stopped report.</summary>
    private static void Report(uint next)
    {
        lock (Gate)
        {
            if (state == Stopped || (state == StopPending && next == Running))
            {
                return;
            }
            state = next;
            var failed = next == Stopped && exit != 0;
            var report = new ServiceStatus
            {
                Type = OwnProcess,
                State = next,
                Accepted = next == Running ? AcceptStopAndShutdown : 0,
                ExitCode = failed ? ServiceSpecificError : 0,
                SpecificExitCode = failed ? (uint)exit : 0,
                WaitHint = next is StartPending or StopPending ? PendingWait : 0,
            };
            _ = SetStatus(status, ref report);
        }
    }

    /// <summary>SERVICE_STATUS of winsvc.h.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint Type;
        public uint State;
        public uint Accepted;
        public uint ExitCode;
        public uint SpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [DllImport("advapi32.dll", EntryPoint = "StartServiceCtrlDispatcherW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartDispatcher(nint table);

    [DllImport("advapi32.dll", EntryPoint = "RegisterServiceCtrlHandlerExW", SetLastError = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint RegisterHandler(string service, nint handler, nint context);

    [DllImport("advapi32.dll", EntryPoint = "SetServiceStatus", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetStatus(nint status, ref ServiceStatus report);
}
