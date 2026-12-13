using Router.Core.Logins;

namespace Router.Core.Passwords;

/// <summary>Saved work passwords, one per login scope and user. Failures return false, never throw.</summary>
public interface IPasswordStore
{
    SavedPassword? Read(LoginScope scope, string user);

    bool Save(LoginScope scope, string user, SavedPassword password);

    bool Remove(LoginScope scope, string user);

    /// <summary>True after the gateway rejected the saved password, until a new one is saved.</summary>
    bool IsBlocked(LoginScope scope, string user);

    void SetBlocked(LoginScope scope, string user, bool blocked);
}
