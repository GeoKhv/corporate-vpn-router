using System.Diagnostics;
using System.Text.Json;

namespace Router.Windows;

/// <summary>
/// The installed Check Point client: one folder under Program Files whose executables
/// carry a valid Authenticode signature of Check Point Software Technologies.
/// </summary>
public sealed class CheckPointInstall
{
    private const string Signer = "O=Check Point Software Technologies Ltd";
    private static readonly string[] ClientFolders = [@"CheckPoint\Endpoint Connect", @"CheckPoint\Endpoint Security\Endpoint Connect"];
    // Shared by every lookup: each PowerShell run can take many seconds on a managed laptop.
    private static readonly Dictionary<string, (long Size, DateTime Written)> Verified = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Lock Gate = new();
    private static readonly TimeSpan SignatureLimit = TimeSpan.FromSeconds(30);

    private CheckPointInstall(string folder) => Folder = folder;

    public string Folder { get; }

    public string Trac => Path.Combine(Folder, "trac.exe");

    public string Gui => Path.Combine(Folder, "TrGUI.exe");

    /// <summary>The single installed client, or null when there is none or more than one.</summary>
    public static CheckPointInstall? Find()
    {
        var roots = new[] { Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.ProgramFiles }
            .Select(Environment.GetFolderPath)
            .Where(root => root.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase);
        var found = roots.SelectMany(root => ClientFolders.Select(folder => Path.Combine(root, folder)))
            .Where(folder => File.Exists(Path.Combine(folder, "trac.exe")))
            .ToList();
        return found.Count == 1 ? new CheckPointInstall(found[0]) : null;
    }

    /// <summary>Authenticode is valid and the signer is Check Point. Cached per file size and time.</summary>
    public bool IsSigned(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists)
        {
            return false;
        }

        var stamp = (file.Length, file.LastWriteTimeUtc);
        lock (Gate)
        {
            if (Verified.TryGetValue(path, out var known) && known == stamp)
            {
                return true;
            }
        }

        if (!Authenticode(path))
        {
            return false;
        }

        lock (Gate)
        {
            Verified[path] = stamp;
        }

        return true;
    }

    /// <summary>Runs signed trac.exe. Null when the signature or the run fails.</summary>
    public async Task<string?> RunTracAsync(string arguments, CancellationToken cancellationToken)
    {
        if (!IsSigned(Trac))
        {
            return null;
        }

        var start = new ProcessStartInfo(Trac, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var process = Process.Start(start);
        if (process is null)
        {
            return null;
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(12));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            _ = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            return process.ExitCode == 0 ? await output.ConfigureAwait(false) : null;
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            return null;
        }
    }

    private static bool Authenticode(string path)
    {
        var shell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var start = new ProcessStartInfo(shell)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            "$s = Get-AuthenticodeSignature -LiteralPath $env:CVR_SIGNED_FILE; " +
            "[pscustomobject]@{status = [string]$s.Status; subject = [string]$s.SignerCertificate.Subject} | ConvertTo-Json -Compress" })
        {
            start.ArgumentList.Add(argument);
        }

        start.Environment["CVR_SIGNED_FILE"] = path;
        // A PSModulePath inherited from PowerShell 7 hides the built-in Security module of 5.1.
        start.Environment.Remove("PSModulePath");
        try
        {
            using var process = Process.Start(start);
            if (process is null)
            {
                return false;
            }

            // Both pipes are drained and the whole run is bounded: a PowerShell that blocks
            // on a full stderr pipe or on a revocation lookup must never hang a connection.
            using var limit = new CancellationTokenSource(SignatureLimit);
            var output = process.StandardOutput.ReadToEndAsync(limit.Token);
            var errors = process.StandardError.ReadToEndAsync(limit.Token);
            try
            {
                Task.WaitAll([output, errors, process.WaitForExitAsync(limit.Token)], limit.Token);
            }
            catch (Exception error) when (error is OperationCanceledException or AggregateException)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception gone) when (gone is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                    // Already gone.
                }

                return false;
            }

            var text = output.Result;
            if (process.ExitCode != 0)
            {
                return false;
            }

            using var report = JsonDocument.Parse(text);
            var status = report.RootElement.GetProperty("status").GetString();
            var subject = report.RootElement.GetProperty("subject").GetString() ?? string.Empty;
            return status == "Valid" && subject.Split(',')
                .Any(part => part.Replace("\"", string.Empty, StringComparison.Ordinal).Trim().TrimEnd('.').Equals(Signer, StringComparison.Ordinal));
        }
        catch (Exception error) when (error is System.ComponentModel.Win32Exception or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return false;
        }
    }
}
