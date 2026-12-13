using System.Text.Json.Serialization;

namespace Router.Core.Passwords;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(string[]))]
[JsonSerializable(typeof(SavedPassword))]
public sealed partial class PasswordJson : JsonSerializerContext;
