using System.Text.Json;

namespace Router.Core.Protocol;

/// <summary>
/// One JSON object the engine wrote on stdout. The body is kept as is so that new
/// fields need no change here; typed accessors return null for a missing or wrong type.
/// </summary>
public abstract record EngineMessage(JsonElement Body)
{
    public string? Text(string name) =>
        Body.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    public int? Integer(string name) =>
        Body.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number)
            ? number
            : null;

    /// <summary>An array of strings; other items are skipped.</summary>
    public IReadOnlyList<string> Strings(string name) =>
        Body.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Array
            ? value.EnumerateArray().Where(item => item.ValueKind == JsonValueKind.String).Select(item => item.GetString()!).ToList()
            : [];

    public bool? Flag(string name) =>
        Body.TryGetProperty(name, out var value)
            ? value.ValueKind switch
            {
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                _ => null,
            }
            : null;

    /// <summary>Prompts, logins and identities never reach logs through string conversion.</summary>
    public sealed override string ToString() => GetType().Name;
}

/// <summary><c>{"stage": ...}</c>: progress of the attempt.</summary>
public sealed record StageMessage(string Stage, JsonElement Body) : EngineMessage(Body);

/// <summary><c>{"request": ...}</c>: the engine waits for exactly one answer line.</summary>
public sealed record EngineRequest(RequestKind Kind, string Name, string Prompt, JsonElement Body) : EngineMessage(Body);

/// <summary><c>{"identity": ...}</c>: the user name confirmed by a browser sign-in.</summary>
public sealed record IdentityMessage(string Identity, JsonElement Body) : EngineMessage(Body);

/// <summary><c>{"transport_event": ...}</c>: transport metrics, for diagnostics only.</summary>
public sealed record TransportEventMessage(string Name, JsonElement Body) : EngineMessage(Body);
