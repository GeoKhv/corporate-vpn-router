using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Router.Core.Connection;
using Router.Core.Sites;

namespace Router.Windows;

/// <summary>
/// Sends work sites from browsers to the tunnel while it is connected. Windows reads a
/// proxy auto-config script from a loopback address set in the user's Internet Settings
/// (Edge, Chrome and Firefox with system settings use it). The script sends work names
/// to Backend/http_router.py on 127.0.0.1:1091, which this class runs meanwhile, as the
/// router agent does on macOS. The previous value is kept on disk and put back on
/// disconnect, on exit and at the next start after a crash.
/// </summary>
public sealed partial class BrowserRouting : IDisposable
{
    private const string SettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string AutoConfig = "AutoConfigURL";
    private const int SettingsChanged = 39;
    private const int Refresh = 37;

    private readonly string sitesPath;
    private readonly string restorePath;
    private readonly EngineScripts? scripts;
    private readonly DiagnosticLog? log;
    private System.Diagnostics.Process? router;
    private readonly Lock gate = new();
    private TcpListener? listener;
    private CancellationTokenSource? serving;
    private byte[] script = [];

    /// <param name="scripts">Runs the HTTP router. Null only to restore the setting.</param>
    public BrowserRouting(string sitesPath, string restorePath, EngineScripts? scripts = null, DiagnosticLog? log = null)
    {
        this.sitesPath = sitesPath;
        this.restorePath = restorePath;
        this.scripts = scripts;
        this.log = log;
        RestoreAfterCrash();
    }

    public bool Active
    {
        get
        {
            lock (gate)
            {
                return listener is not null;
            }
        }
    }

    /// <summary>Follows the connection: routing is on only while it is connected.</summary>
    public void Follow(ConnectionSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (snapshot.Phase == ConnectionPhase.Connected)
        {
            Start();
        }
        else
        {
            Stop();
        }
    }

    public void Start()
    {
        lock (gate)
        {
            if (listener is not null)
            {
                return;
            }

            WorkProfile sites;
            try
            {
                sites = WorkProfile.Load(sitesPath);
            }
            catch (Exception error) when (error is FormatException or IOException or UnauthorizedAccessException)
            {
                return;
            }

            if (sites.Sites.Count == 0 || scripts is null)
            {
                return;
            }

            StartRouter();
            script = Encoding.UTF8.GetBytes(PacScript.For(sites));
            listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            serving = new CancellationTokenSource();
            _ = ServeAsync(listener, serving.Token);
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;

            using var key = Registry.CurrentUser.CreateSubKey(SettingsKey);
            if (!File.Exists(restorePath))
            {
                // Remember what the user had, once, before the first change.
                var previous = key.GetValue(AutoConfig) as string;
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(restorePath))!);
                File.WriteAllText(restorePath, previous is null ? "\n" : "=" + previous);
            }

            key.SetValue(AutoConfig, $"http://127.0.0.1:{port}/router.pac?{Environment.TickCount64}", RegistryValueKind.String);
            Announce();
        }
    }

    /// <summary>Rebuilds the script from the saved list. Browsers read it again at once.</summary>
    public void Reload()
    {
        lock (gate)
        {
            if (listener is null)
            {
                return;
            }

            try
            {
                var sites = WorkProfile.Load(sitesPath);
                if (sites.Sites.Count > 0)
                {
                    script = Encoding.UTF8.GetBytes(PacScript.For(sites));
                }
            }
            catch (Exception error) when (error is FormatException or IOException or UnauthorizedAccessException)
            {
                return;
            }

            using var key = Registry.CurrentUser.CreateSubKey(SettingsKey);
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            // A new address makes browsers drop their cached copy.
            key.SetValue(AutoConfig, $"http://127.0.0.1:{port}/router.pac?{Environment.TickCount64}", RegistryValueKind.String);
            Announce();
        }
    }

    public void Stop()
    {
        lock (gate)
        {
            serving?.Cancel();
            serving?.Dispose();
            serving = null;
            listener?.Stop();
            listener = null;
            RestoreSettings();
            StopRouter();
        }
    }

    /// <summary>The router re-reads work-sites.json by itself every 100 ms.</summary>
    private void StartRouter()
    {
        if (router is { HasExited: false })
        {
            return;
        }

        router?.Dispose();
        router = scripts!.Start("http_router.py", []);
        log?.Write("routing", router is null ? "http router did not start" : "http router started");
    }

    private void StopRouter()
    {
        if (router is null)
        {
            return;
        }

        try
        {
            if (!router.HasExited)
            {
                router.Kill(entireProcessTree: true);
            }
        }
        catch (Exception error) when (error is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // Already gone.
        }

        router.Dispose();
        router = null;
    }

    public void Dispose() => Stop();

    private void RestoreAfterCrash()
    {
        lock (gate)
        {
            RestoreSettings();
        }
    }

    private void RestoreSettings()
    {
        if (!File.Exists(restorePath))
        {
            return;
        }

        var saved = File.ReadAllText(restorePath);
        using (var key = Registry.CurrentUser.CreateSubKey(SettingsKey))
        {
            var current = key.GetValue(AutoConfig) as string;
            // Only undo our own value: if the user or a policy changed it meanwhile, keep theirs.
            if (current is null || (current.StartsWith("http://127.0.0.1:", StringComparison.Ordinal) && current.Contains("/router.pac", StringComparison.Ordinal)))
            {
                if (saved.StartsWith('='))
                {
                    key.SetValue(AutoConfig, saved[1..], RegistryValueKind.String);
                }
                else
                {
                    key.DeleteValue(AutoConfig, throwOnMissingValue: false);
                }
            }
        }

        File.Delete(restorePath);
        Announce();
    }

    private async Task ServeAsync(TcpListener server, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await server.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception error) when (error is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                return;
            }

            _ = AnswerAsync(client, cancellationToken);
        }
    }

    private async Task AnswerAsync(TcpClient client, CancellationToken cancellationToken)
    {
        using (client)
        {
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(TimeSpan.FromSeconds(5));
                var stream = client.GetStream();
                var request = new byte[4096];
                var read = 0;
                // Read the request head only; the answer is the same for any path.
                while (read < request.Length)
                {
                    var count = await stream.ReadAsync(request.AsMemory(read), timeout.Token).ConfigureAwait(false);
                    if (count == 0)
                    {
                        break;
                    }

                    read += count;
                    if (request.AsSpan(0, read).IndexOf("\r\n\r\n"u8) >= 0)
                    {
                        break;
                    }
                }

                var body = script;
                var head = Encoding.ASCII.GetBytes(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n" +
                    $"Content-Length: {body.Length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(head, timeout.Token).ConfigureAwait(false);
                await stream.WriteAsync(body, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException or OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // The browser asks again.
            }
        }
    }

    private static void Announce()
    {
        _ = InternetSetOptionW(0, SettingsChanged, 0, 0);
        _ = InternetSetOptionW(0, Refresh, 0, 0);
    }

    [LibraryImport("wininet.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool InternetSetOptionW(nint handle, int option, nint buffer, int length);
}
