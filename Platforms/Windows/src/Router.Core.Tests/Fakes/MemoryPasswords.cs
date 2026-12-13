using Router.Core.Logins;
using Router.Core.Passwords;

namespace Router.Core.Tests.Fakes;

internal sealed class MemoryPasswords : IPasswordStore
{
    private readonly Dictionary<string, SavedPassword> items = [];
    private readonly HashSet<string> blocked = [];

    public bool FailWrites { get; set; }

    public int Reads { get; private set; }

    public SavedPassword? Read(LoginScope scope, string user)
    {
        Reads++;
        return items.GetValueOrDefault(PasswordKey.For(scope, user));
    }

    public bool Save(LoginScope scope, string user, SavedPassword password)
    {
        if (FailWrites)
        {
            return false;
        }

        items[PasswordKey.For(scope, user)] = password;
        return true;
    }

    public bool Remove(LoginScope scope, string user) => items.Remove(PasswordKey.For(scope, user)) || true;

    public bool IsBlocked(LoginScope scope, string user) => blocked.Contains(PasswordKey.For(scope, user));

    public void SetBlocked(LoginScope scope, string user, bool blocked)
    {
        if (blocked)
        {
            this.blocked.Add(PasswordKey.For(scope, user));
        }
        else
        {
            this.blocked.Remove(PasswordKey.For(scope, user));
        }
    }
}
