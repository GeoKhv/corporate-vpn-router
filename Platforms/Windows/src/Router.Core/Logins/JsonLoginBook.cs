using System.Text.Json;
using System.Text.Json.Serialization;

namespace Router.Core.Logins;

/// <summary>
/// Logins in a small JSON file in the user's data folder. A damaged file reads as
/// empty: the user types the login once more and the file is written again.
/// </summary>
public sealed class JsonLoginBook : ILoginBook
{
    private readonly string path;
    private readonly Lock gate = new();

    public JsonLoginBook(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        this.path = path;
    }

    public string? Find(LoginScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        lock (gate)
        {
            return Load().FirstOrDefault(entry => entry.Matches(scope))?.Username;
        }
    }

    public void Remember(LoginScope scope, string username)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        lock (gate)
        {
            var entries = Load().Where(entry => !entry.Matches(scope)).ToList();
            entries.Add(new LoginEntry(scope.Site, scope.Pin, scope.Realm, username, scope.Method));
            Save(entries);
        }
    }

    public SavedLogin? Latest(string method = LoginScope.CodeMethod)
    {
        lock (gate)
        {
            return Load().LastOrDefault(entry => (entry.Method ?? LoginScope.CodeMethod) == method) is { } entry
                ? new SavedLogin(new LoginScope(entry.Site, entry.Pin, entry.Realm, entry.Method ?? LoginScope.CodeMethod), entry.Username)
                : null;
        }
    }

    private List<LoginEntry> Load()
    {
        try
        {
            using var stream = File.OpenRead(path);
            return JsonSerializer.Deserialize(stream, LoginBookJson.Default.ListLoginEntry) ?? [];
        }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException or JsonException)
        {
            return [];
        }
    }

    private void Save(List<LoginEntry> entries)
    {
        var folder = Path.GetDirectoryName(Path.GetFullPath(path))!;
        Directory.CreateDirectory(folder);
        var temporary = path + ".tmp";
        File.WriteAllBytes(temporary, JsonSerializer.SerializeToUtf8Bytes(entries, LoginBookJson.Default.ListLoginEntry));
        File.Move(temporary, path, overwrite: true);
    }
}

/// <summary>A file entry. Files from 0.1 have no method: those logins were typed for code sign-in.</summary>
internal sealed record LoginEntry(string Site, string Pin, string Realm, string Username, string? Method = null)
{
    public bool Matches(LoginScope scope) =>
        string.Equals(Site, scope.Site, StringComparison.Ordinal)
        && string.Equals(Pin, scope.Pin, StringComparison.Ordinal)
        && string.Equals(Realm, scope.Realm, StringComparison.Ordinal)
        && string.Equals(Method ?? LoginScope.CodeMethod, scope.Method, StringComparison.Ordinal);
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true)]
[JsonSerializable(typeof(List<LoginEntry>))]
internal sealed partial class LoginBookJson : JsonSerializerContext;
