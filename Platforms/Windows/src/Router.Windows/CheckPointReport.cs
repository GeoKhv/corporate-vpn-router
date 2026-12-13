using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;

namespace Router.Windows;

/// <summary>
/// Runs Engine\checkpoint_windows_diagnostic.py: a read-only report on the installed
/// Check Point client, without site names, addresses, logins or fingerprints.
/// </summary>
public sealed class CheckPointReport(EngineLayout layout)
{
    private readonly EngineLayout layout = layout ?? throw new ArgumentNullException(nameof(layout));

    public string Script => Path.Combine(layout.EngineDirectory, "checkpoint_windows_diagnostic.py");

    /// <summary>Writes the report to the desktop and returns its path, or null if it could not run.</summary>
    public Task<string?> CreateAsync(CancellationToken cancellationToken)
    {
        var name = string.Create(CultureInfo.InvariantCulture, $"Router-CheckPoint-{DateTime.Now:yyyyMMdd-HHmmss}.json");
        return WriteAsync(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), name), cancellationToken);
    }

    /// <summary>Writes the report to <paramref name="report"/>; its path, or null if it could not run.</summary>
    public async Task<string?> WriteAsync(string report, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (!File.Exists(layout.Python) || !File.Exists(Script))
        {
            return null;
        }

        var info = new ProcessStartInfo(layout.Python)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = layout.EngineDirectory,
        };
        foreach (var argument in (string[])["-I", "-B", Script, report])
        {
            info.ArgumentList.Add(argument);
        }

        PythonEngineLauncher.UseMinimalEnvironment(info);
        try
        {
            using var process = Process.Start(info);
            if (process is null)
            {
                return null;
            }

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            _ = process.StandardOutput.ReadToEndAsync(timeout.Token);
            _ = process.StandardError.ReadToEndAsync(timeout.Token);
            try
            {
                await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);
                return null;
            }

            return process.ExitCode == 0 && File.Exists(report) ? report : null;
        }
        catch (Win32Exception)
        {
            return null;
        }
    }
}
