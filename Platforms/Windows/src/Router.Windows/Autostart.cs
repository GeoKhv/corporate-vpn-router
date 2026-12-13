using Microsoft.Win32;

namespace Router.Windows;

/// <summary>
/// Start at sign-in: the HKCU Run value the installer's optional task writes, the
/// counterpart of the menu LaunchAgent on macOS. Started this way Router stays in the tray.
/// </summary>
public static class Autostart
{
    public const string LoginArgument = "--login";
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Name = "Corporate VPN Router";

    public static bool Enabled
    {
        get
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKey);
            return key?.GetValue(Name) is string;
        }
    }

    public static void Set(bool enabled)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (enabled)
        {
            key.SetValue(Name, $"\"{Environment.ProcessPath}\" {LoginArgument}", RegistryValueKind.String);
        }
        else
        {
            key.DeleteValue(Name, throwOnMissingValue: false);
        }
    }
}
