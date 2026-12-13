using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Router.Core.Browser;

namespace Router.Windows;

/// <summary>
/// The browser Windows opens https links with. The engine accepts the gateway's return
/// only from that executable, so its full path is what the engine gets back.
/// </summary>
public sealed partial class DefaultBrowser : IBrowserLauncher
{
    private const int Executable = 2;
    private const int NotFoundOrNoAssociation = unchecked((int)0x80070483);

    public string? Open(Uri address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.Scheme != Uri.UriSchemeHttps || HttpsHandler() is not { } path)
        {
            return null;
        }

        try
        {
            var start = new ProcessStartInfo(path) { UseShellExecute = false };
            start.ArgumentList.Add(address.AbsoluteUri);
            using var process = Process.Start(start);
            return process is null ? null : path;
        }
        catch (Win32Exception)
        {
            return null;
        }
    }

    /// <summary>Full path of the executable registered for https, or null.</summary>
    public static string? HttpsHandler()
    {
        var size = 1024u;
        var buffer = new char[size];
        var result = AssocQueryStringW(0, Executable, "https", "open", buffer, ref size);
        if (result != 0 || result == NotFoundOrNoAssociation || size == 0)
        {
            return null;
        }

        var path = new string(buffer, 0, (int)size - 1);
        return Path.IsPathFullyQualified(path) && path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(path) ? path : null;
    }

    [LibraryImport("shlwapi.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int AssocQueryStringW(int flags, int kind, string association, string extra, [Out] char[] output, ref uint size);
}
