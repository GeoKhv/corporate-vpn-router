using System.Text;

namespace Router.Core.Sites;

/// <summary>
/// The proxy auto-config script. Work sites and their short names go to the local
/// HTTP router (Backend/http_router.py), as Chrome's fixed proxy does on macOS: it
/// maps short names, checks the ports of the rule and the tunnel, then uses its SOCKS.
/// Everything else, and every name needed before login, stays direct.
/// </summary>
public static class PacScript
{
    public const int RouterPort = 1091;

    public static string For(WorkProfile profile, int routerPort = RouterPort)
    {
        ArgumentNullException.ThrowIfNull(profile);
        var exact = profile.Sites.Where(site => site.Scope == SiteScope.Exact).Select(site => site.Domain);
        var tree = profile.Sites.Where(site => site.Scope == SiteScope.Tree).Select(site => site.Domain);
        var aliases = profile.Sites.Select(site => site.Alias).OfType<string>();
        var direct = profile.BeforeLogin.Concat(profile.SystemRouteHosts);
        var script = new StringBuilder();
        script.AppendLine($"var PROXY = 'PROXY 127.0.0.1:{routerPort}';");
        script.AppendLine("var direct = " + List(direct) + ";");
        script.AppendLine("var aliases = " + List(aliases) + ";");
        script.AppendLine("var exact = " + List(exact) + ";");
        script.AppendLine("var tree = " + List(tree) + ";");
        script.AppendLine("function FindProxyForURL(url, host) {");
        script.AppendLine("  host = host.toLowerCase();");
        script.AppendLine("  if (host.charAt(host.length - 1) == '.') host = host.substring(0, host.length - 1);");
        script.AppendLine("  var i;");
        script.AppendLine("  for (i = 0; i < direct.length; i++) if (host == direct[i]) return 'DIRECT';");
        script.AppendLine("  for (i = 0; i < aliases.length; i++) if (host == aliases[i]) return PROXY;");
        script.AppendLine("  for (i = 0; i < exact.length; i++) if (host == exact[i]) return PROXY;");
        script.AppendLine("  for (i = 0; i < tree.length; i++) {");
        script.AppendLine("    var d = tree[i];");
        script.AppendLine("    if (host == d || (host.length > d.length && host.substring(host.length - d.length - 1) == '.' + d)) return PROXY;");
        script.AppendLine("  }");
        script.AppendLine("  return 'DIRECT';");
        script.AppendLine("}");
        return script.ToString();
    }

    // Names come from a validated profile: only a-z, 0-9, '-' and '.'. Anything else is left out.
    private static string List(IEnumerable<string> names) =>
        "[" + string.Join(", ", names.Where(name => name.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '-' or '.')).Select(name => "'" + name + "'")) + "]";
}
