namespace Router.Core.Logins;

/// <summary>A saved login belongs to one gateway site, its CA pin, its realm and the way of signing in.</summary>
public sealed record LoginScope(string Site, string Pin, string Realm, string Method = LoginScope.CodeMethod)
{
    public const string CodeMethod = "otp";
    public const string BrowserMethod = "browser";
}

/// <summary>A login the gateway accepted, with its scope.</summary>
public sealed record SavedLogin(LoginScope Scope, string Username);

/// <summary>Logins remembered after the gateway accepted them. Logins only, never passwords.</summary>
public interface ILoginBook
{
    string? Find(LoginScope scope);

    /// <summary>Saves the login. Throws <see cref="IOException"/> or <see cref="UnauthorizedAccessException"/> on failure.</summary>
    void Remember(LoginScope scope, string username);

    /// <summary>The login accepted most recently for this way of signing in, or null.</summary>
    SavedLogin? Latest(string method = LoginScope.CodeMethod);
}
