using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Router.Windows;

/// <summary>
/// Delivers Ctrl+C to a console process started without a window: the engine's
/// SIGINT handler then ends the attempt and closes the gateway session, as SIGTERM
/// does on macOS (see <c>WindowsSystem.on_stop</c>). Router itself ignores the event.
/// </summary>
internal static partial class ConsoleBreak
{
    private const uint ControlC = 0;
    private static readonly Lock Gate = new();

    public static bool Interrupt(Process process)
    {
        lock (Gate)
        {
            try
            {
                if (process.HasExited || !AttachConsole((uint)process.Id))
                {
                    return false;
                }
            }
            catch (InvalidOperationException)
            {
                return false;
            }

            try
            {
                _ = SetConsoleCtrlHandler(0, true);
                return GenerateConsoleCtrlEvent(ControlC, 0);
            }
            finally
            {
                _ = FreeConsole();
                // Restore Ctrl+C handling for this process once the event has been dispatched.
                _ = Task.Delay(500).ContinueWith(_ => SetConsoleCtrlHandler(0, false), TaskScheduler.Default);
            }
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AttachConsole(uint processId);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool FreeConsole();

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetConsoleCtrlHandler(nint handler, [MarshalAs(UnmanagedType.Bool)] bool add);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GenerateConsoleCtrlEvent(uint controlEvent, uint processGroupId);
}
