using System.ComponentModel;
using System.Diagnostics;

namespace Router.Windows;

/// <summary>«Удалить Router…»: the uninstaller Inno Setup put next to Router.exe. User data is kept.</summary>
public static class Uninstaller
{
    public static string Path => System.IO.Path.Combine(AppContext.BaseDirectory, "unins000.exe");

    public static bool Available => File.Exists(Path);

    /// <summary>Starts the uninstaller; Router must exit right after so its files can be removed.</summary>
    public static bool Start()
    {
        if (!Available)
        {
            return false;
        }

        try
        {
            Process.Start(new ProcessStartInfo(Path) { UseShellExecute = false })?.Dispose();
            return true;
        }
        catch (Win32Exception)
        {
            return false;
        }
    }
}
