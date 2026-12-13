using System.Text.Json;
using System.Text.Json.Serialization;

namespace Router.Core.Settings;

/// <summary>
/// Small user preferences, the counterpart of UserDefaults on macOS: the sign-in method
/// that last succeeded and the connected sound. A damaged file reads as defaults.
/// </summary>
public sealed class AppSettings
{
    private readonly string path;
    private readonly Lock gate = new();
    private Values values;

    public AppSettings(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        this.path = path;
        values = Load(path);
    }

    /// <summary>"browser" or "otp", as LoginScope methods.</summary>
    public string LastSuccessfulMethod
    {
        get
        {
            lock (gate)
            {
                return values.LastSuccessfulMethod ?? Logins.LoginScope.CodeMethod;
            }
        }

        set => Update(values with { LastSuccessfulMethod = value });
    }

    public bool ConnectedSound
    {
        get
        {
            lock (gate)
            {
                return !values.MuteConnectedSound;
            }
        }

        set => Update(values with { MuteConnectedSound = !value });
    }

    private void Update(Values next)
    {
        lock (gate)
        {
            if (next == values)
            {
                return;
            }

            values = next;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
                var temporary = path + ".tmp";
                File.WriteAllBytes(temporary, JsonSerializer.SerializeToUtf8Bytes(values, SettingsJson.Default.Values));
                File.Move(temporary, path, overwrite: true);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                // Preferences stay in memory for this run.
            }
        }
    }

    private static Values Load(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            return JsonSerializer.Deserialize(stream, SettingsJson.Default.Values) ?? new Values();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
        {
            return new Values();
        }
    }

    internal sealed record Values(string? LastSuccessfulMethod = null, bool MuteConnectedSound = false);
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true)]
[JsonSerializable(typeof(AppSettings.Values))]
internal sealed partial class SettingsJson : JsonSerializerContext;
