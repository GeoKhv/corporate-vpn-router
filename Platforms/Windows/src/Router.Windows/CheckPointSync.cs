using System.Diagnostics;
using System.Text.Json;

namespace Router.Windows;

/// <summary>
/// Runs Engine\checkpoint_sync.py: a read-only check whether Router needs one sign-in
/// in Check Point first, as CheckpointSync.swift does. Also opens the Check Point window.
/// </summary>
/// <param name="State">ready, sign_in, connected, missing or attention (Backend/checkpoint_sync.py).</param>
public sealed record SyncStatus(string State, string? Code)
{
    public static SyncStatus Unknown { get; } = new("unknown", null);
}

public sealed class CheckPointSync(EngineScripts scripts)
{
    private readonly EngineScripts scripts = scripts ?? throw new ArgumentNullException(nameof(scripts));

    public async Task<SyncStatus> CheckAsync(CancellationToken cancellationToken = default)
    {
        var result = await scripts.RunAsync("checkpoint_sync.py", [], null, TimeSpan.FromSeconds(50), cancellationToken).ConfigureAwait(false);
        try
        {
            using var document = JsonDocument.Parse(result.Output.Split('\n').LastOrDefault() ?? string.Empty);
            var root = document.RootElement;
            var state = root.GetProperty("state").GetString() ?? string.Empty;
            var code = root.TryGetProperty("code", out var value) ? value.GetString() : null;
            return new SyncStatus(state, code);
        }
        catch (Exception error) when (error is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return SyncStatus.Unknown;
        }
    }

    /// <summary>Opens TrGUI.exe next to the signed trac.exe. False if there is none.</summary>
    public static bool OpenCheckPoint()
    {
        var install = CheckPointInstall.Find();
        if (install is null || !install.IsSigned(install.Gui))
        {
            return false;
        }

        try
        {
            Process.Start(new ProcessStartInfo(install.Gui) { UseShellExecute = false, WorkingDirectory = install.Folder })?.Dispose();
            return true;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }
}
