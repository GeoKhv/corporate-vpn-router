using System.Diagnostics;

namespace Router.App;

/// <summary>Opens a fixed https address of the project in the default browser.</summary>
internal static class Browser
{
    public static void Open(string address)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true })?.Dispose();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // No browser registered for https.
        }
    }
}
