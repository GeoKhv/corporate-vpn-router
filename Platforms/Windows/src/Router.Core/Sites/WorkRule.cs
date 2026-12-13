namespace Router.Core.Sites;

public enum SiteScope
{
    /// <summary>Only this name.</summary>
    Exact,

    /// <summary>This name and every name under it.</summary>
    Tree,
}

/// <summary>
/// One access rule of work-sites.json. <see cref="Tcp"/> null means the profile's
/// <c>ports</c>; <see cref="Alias"/> is the short name, always the first label.
/// </summary>
public sealed record WorkRule(string Domain, SiteScope Scope, TcpPorts? Tcp = null, string? Alias = null)
{
    public bool Matches(string host)
    {
        ArgumentNullException.ThrowIfNull(host);
        return host == Domain || (Scope == SiteScope.Tree && host.EndsWith("." + Domain, StringComparison.Ordinal));
    }

    /// <summary>"*.corp.example" for a rule with subdomains.</summary>
    public string Display => (Scope == SiteScope.Tree ? "*." : string.Empty) + Domain;

    private static readonly string[] ReservedShortNames = ["local", "localhost", "onion", "com", "net", "org"];

    /// <summary>
    /// The engine's rule for a short name (Backend/sites.py validate): the first label of the
    /// address, not only digits, not a reserved name, and not on an address open before login.
    /// </summary>
    public static bool ShortNameAllowed(string domain, string alias, IEnumerable<string> beforeLogin)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(alias);
        ArgumentNullException.ThrowIfNull(beforeLogin);
        return alias == FirstLabel(domain)
            && !alias.All(char.IsAsciiDigit)
            && !ReservedShortNames.Contains(alias)
            && !beforeLogin.Contains(domain);
    }

    public static string FirstLabel(string host)
    {
        ArgumentNullException.ThrowIfNull(host);
        var dot = host.IndexOf('.', StringComparison.Ordinal);
        return dot < 0 ? host : host[..dot];
    }
}
