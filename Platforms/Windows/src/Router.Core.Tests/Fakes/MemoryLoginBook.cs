using Router.Core.Logins;

namespace Router.Core.Tests.Fakes;

internal sealed class MemoryLoginBook : ILoginBook
{
    private readonly Dictionary<LoginScope, string> logins = [];

    public bool FailWrites { get; set; }

    private readonly List<SavedLogin> order = [];

    public string? Find(LoginScope scope) => logins.GetValueOrDefault(scope);

    public SavedLogin? Latest(string method = LoginScope.CodeMethod) => order.LastOrDefault(login => login.Scope.Method == method);

    public void Remember(LoginScope scope, string username)
    {
        if (FailWrites)
        {
            throw new IOException("disk full");
        }

        logins[scope] = username;
        order.RemoveAll(login => login.Scope == scope);
        order.Add(new SavedLogin(scope, username));
    }
}
