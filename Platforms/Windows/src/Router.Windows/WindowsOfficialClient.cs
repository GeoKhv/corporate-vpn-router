using System.Diagnostics;
using System.Runtime.InteropServices;
using Router.Core.Official;

namespace Router.Windows;

/// <summary>
/// The Check Point client on Windows, the counterpart of Sources/OfficialGUI.swift:
/// TrGUI.exe is the client window, trac.exe reports the sites, port 7779 is the
/// browser login return. Every check fails closed: when in doubt the official VPN stays.
/// </summary>
public sealed partial class WindowsOfficialClient : IOfficialClient
{
    private const int BrowserReturnPort = 7779;
    private const uint CloseMessage = 0x0010;

    public bool IsCompatible(bool checkPort)
    {
        try
        {
            return CheckPointInstall.Find() is { } install && Compatible(install, checkPort);
        }
        catch (Exception error) when (error is UnauthorizedAccessException or InvalidOperationException)
        {
            return false;
        }
    }

    private static bool Compatible(CheckPointInstall install, bool checkPort)
    {
        var guis = GuiProcesses(install);
        try
        {
            if (checkPort && !ListeningProcesses(BrowserReturnPort).All(pid => guis.Any(gui => gui.Id == pid)))
            {
                return false;
            }

            return guis.Count == 0 || install.IsSigned(install.Gui);
        }
        finally
        {
            guis.ForEach(gui => gui.Dispose());
        }
    }

    public async Task<bool> CloseIfIdleAsync(bool checkPort, CancellationToken cancellationToken)
    {
        if (CheckPointInstall.Find() is not { } install || !await IdleAsync(install, cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        if (!IsCompatible(checkPort) || !await IdleAsync(install, cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        List<Process> guis;
        try
        {
            guis = GuiProcesses(install);
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }

        try
        {
            // WM_CLOSE asks the client to quit normally, as Quit does on macOS. Never killed.
            foreach (var gui in guis)
            {
                CloseWindowsOf((uint)gui.Id);
            }

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            foreach (var gui in guis)
            {
                await gui.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }

            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        finally
        {
            guis.ForEach(gui => gui.Dispose());
        }
    }

    private static async Task<bool> IdleAsync(CheckPointInstall install, CancellationToken cancellationToken) =>
        await install.RunTracAsync("info", cancellationToken).ConfigureAwait(false) is { } output && TracStatus.AllSitesIdle(output);

    private static List<Process> GuiProcesses(CheckPointInstall install)
    {
        var result = new List<Process>();
        foreach (var process in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(install.Gui)))
        {
            string? path;
            try
            {
                path = process.MainModule?.FileName;
            }
            catch (Exception error) when (error is System.ComponentModel.Win32Exception or InvalidOperationException)
            {
                path = null;
            }

            // A process with this name elsewhere, or one we cannot inspect, is not the client: refuse later.
            if (path is null || !string.Equals(Path.GetFullPath(path), Path.GetFullPath(install.Gui), StringComparison.OrdinalIgnoreCase))
            {
                result.ForEach(gui => gui.Dispose());
                process.Dispose();
                throw new UnauthorizedAccessException("OFFICIAL_GUI_UNKNOWN");
            }

            result.Add(process);
        }

        return result;
    }

    private static unsafe void CloseWindowsOf(uint processId) =>
        EnumWindows(&CloseIfOwned, (nint)processId);

    [UnmanagedCallersOnly]
    private static int CloseIfOwned(nint window, nint processId)
    {
        if (GetWindowThreadProcessId(window, out var owner) != 0 && owner == (uint)processId)
        {
            PostMessageW(window, CloseMessage, 0, 0);
        }

        return 1;
    }

    /// <summary>Owners of TCP listeners on the port, IPv4 and IPv6.</summary>
    private static HashSet<int> ListeningProcesses(int port) =>
        [.. TcpOwners.Listening(port)];

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool EnumWindows(delegate* unmanaged<nint, nint, int> visitor, nint state);

    [LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(nint window, out uint processId);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PostMessageW(nint window, uint message, nuint wParam, nint lParam);
}
