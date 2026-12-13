using System.ComponentModel;
using System.Diagnostics;
using Router.Core.Diagnostics;

namespace Router.Windows;

/// <summary>
/// «Проверить HTTPS»: one ranged GET through the tunnel's SOCKS with the curl.exe of
/// Windows, which checks the certificate against the Windows store. The same request
/// as the macOS diagnostics.
/// </summary>
public static class HttpsProbe
{
    public static async Task<HttpsProbeResult> RunAsync(string host, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(host);
        var curl = Path.Combine(Environment.SystemDirectory, "curl.exe");
        if (!File.Exists(curl))
        {
            return new HttpsProbeResult(-3, string.Empty);
        }

        var info = new ProcessStartInfo(curl)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in (string[])["-q", "--noproxy", string.Empty, "--proxy", "socks5h://127.0.0.1:1090",
            "--request", "GET", "--range", "0-0", "--max-filesize", "65536", "--silent", "--max-time", "12",
            "--output", "NUL", "--write-out", "%{http_code} %{ssl_verify_result}", "https://" + host + "/"])
        {
            info.ArgumentList.Add(argument);
        }

        PythonEngineLauncher.UseMinimalEnvironment(info);
        try
        {
            using var process = Process.Start(info);
            if (process is null)
            {
                return new HttpsProbeResult(-3, string.Empty);
            }

            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit.CancelAfter(TimeSpan.FromSeconds(14));
            try
            {
                var output = process.StandardOutput.ReadToEndAsync(limit.Token);
                _ = process.StandardError.ReadToEndAsync(limit.Token);
                await process.WaitForExitAsync(limit.Token).ConfigureAwait(false);
                return new HttpsProbeResult(process.ExitCode, await output.ConfigureAwait(false));
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);
                return new HttpsProbeResult(-2, string.Empty);
            }
        }
        catch (Win32Exception)
        {
            return new HttpsProbeResult(-3, string.Empty);
        }
    }
}
