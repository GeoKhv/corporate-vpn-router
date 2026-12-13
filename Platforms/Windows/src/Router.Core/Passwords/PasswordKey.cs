using System.Security.Cryptography;
using System.Text.Json;
using Router.Core.Logins;

namespace Router.Core.Passwords;

/// <summary>A stable, opaque name for one saved password: no login or site appears in it.</summary>
public static class PasswordKey
{
    public static string For(LoginScope scope, string user)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(user);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new[] { scope.Site, scope.Pin, scope.Realm, user }, PasswordJson.Default.StringArray);
        return Convert.ToHexStringLower(SHA256.HashData(bytes));
    }
}
