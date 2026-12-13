using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Router.Core.Sites;

/// <summary>
/// work-sites.json, the file the engine, the SOCKS gate and the HTTP router read
/// (Backend/sites.py). The same fields as WorkProfile on macOS. Keys this class does
/// not edit (systemRouteHosts, vdiWorkHost, vdiAddedSites) are kept as they are.
/// Two profiles are equal when they write the same JSON.
/// </summary>
public sealed partial class WorkProfile : IEquatable<WorkProfile>
{
    public const int MaxSites = 256;
    public const int MaxBeforeLogin = 64;
    public const int MaxSearchDomains = 12;
    private static readonly string[] ReservedSuffixes = [".onion", ".localhost", ".local"];
    private static readonly string[] KeptKeys = ["systemRouteHosts", "vdiWorkHost", "vdiAddedSites"];
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    public int Version { get; set; } = 1;

    public List<WorkRule> Sites { get; } = [];

    public List<string> BeforeLogin { get; } = [];

    /// <summary>Null when the key is absent, as on macOS.</summary>
    public List<string>? SearchDomains { get; set; }

    public List<int> Ports { get; } = [443];

    private JsonObject Kept { get; } = [];

    /// <summary>Hosts kept on the normal route by the VDI settings of the profile.</summary>
    public IEnumerable<string> SystemRouteHosts =>
        Kept["systemRouteHosts"] is JsonArray hosts ? hosts.Select(host => host?.GetValue<string>() ?? string.Empty) : [];

    public static bool IsHostname(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length is < 1 or > 253 || !value.Contains('.', StringComparison.Ordinal)
            || ReservedSuffixes.Any(suffix => value.EndsWith(suffix, StringComparison.Ordinal)))
        {
            return false;
        }

        var labels = value.Split('.');
        return !labels[^1].All(char.IsAsciiDigit) && labels.All(label => Label().IsMatch(label));
    }

    /// <summary>Reads the file. A missing file is an empty profile; a damaged one throws <see cref="FormatException"/>.</summary>
    public static WorkProfile Load(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return File.Exists(path) ? Parse(File.ReadAllBytes(path)) : new WorkProfile();
    }

    public static WorkProfile Parse(ReadOnlySpan<byte> json)
    {
        try
        {
            return From(JsonNode.Parse(json) as JsonObject ?? throw new FormatException("profile format"));
        }
        catch (JsonException error)
        {
            throw new FormatException("profile format", error);
        }
    }

    public static WorkProfile From(JsonObject root)
    {
        ArgumentNullException.ThrowIfNull(root);
        try
        {
            var profile = new WorkProfile { Version = root["version"]!.GetValue<int>() };
            if (profile.Version is not (1 or 2))
            {
                throw new FormatException("profile format");
            }

            profile.Sites.AddRange(root["sites"]!.AsArray().Select(row => RuleFrom(row!.AsObject())));
            profile.BeforeLogin.AddRange(Strings(root["beforeLogin"]));
            if (root["searchDomains"] is JsonNode suffixes)
            {
                profile.SearchDomains = [.. Strings(suffixes)];
            }

            profile.Ports.Clear();
            profile.Ports.AddRange(root["ports"]!.AsArray().Select(port => port!.GetValue<int>()));
            foreach (var key in KeptKeys)
            {
                if (root[key] is JsonNode value)
                {
                    profile.Kept[key] = value.DeepClone();
                }
            }

            return profile;
        }
        catch (Exception error) when (error is InvalidOperationException or NullReferenceException or JsonException or KeyNotFoundException)
        {
            throw new FormatException("profile format", error);
        }
    }

    /// <summary>The rule as JSON, as the macOS editor writes it.</summary>
    public static JsonObject RuleJson(WorkRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var row = new JsonObject
        {
            ["domain"] = rule.Domain,
            ["scope"] = rule.Scope == SiteScope.Exact ? "exact" : "tree",
        };
        if (rule.Tcp is { } tcp)
        {
            row["tcp"] = tcp.IsAny ? "*" : new JsonArray([.. tcp.Ports.Select(port => (JsonNode)port)]);
        }

        if (rule.Alias is { } alias)
        {
            row["alias"] = alias;
        }

        return row;
    }

    public static WorkRule RuleFrom(JsonObject row)
    {
        ArgumentNullException.ThrowIfNull(row);
        var scope = row["scope"]!.GetValue<string>() switch
        {
            "exact" => SiteScope.Exact,
            "tree" => SiteScope.Tree,
            _ => throw new FormatException("sites"),
        };
        TcpPorts? tcp = row["tcp"] switch
        {
            null => null,
            JsonValue value when value.TryGetValue<string>(out var text) && text == "*" => TcpPorts.Any,
            JsonArray list => TcpPorts.Exactly(list.Select(port => port!.GetValue<int>())),
            _ => throw new FormatException("tcp"),
        };
        return new WorkRule(row["domain"]!.GetValue<string>(), scope, tcp, row["alias"]?.GetValue<string>());
    }

    public JsonObject ToJsonObject()
    {
        var root = new JsonObject
        {
            ["version"] = Version,
            ["sites"] = new JsonArray([.. Sites.Select(rule => (JsonNode)RuleJson(rule))]),
            ["beforeLogin"] = new JsonArray([.. BeforeLogin.Select(host => (JsonNode)host)]),
        };
        if (SearchDomains is not null)
        {
            root["searchDomains"] = new JsonArray([.. SearchDomains.Select(host => (JsonNode)host)]);
        }

        root["ports"] = new JsonArray([.. Ports.Select(port => (JsonNode)port)]);
        foreach (var (key, value) in Kept)
        {
            root[key] = value?.DeepClone();
        }

        return root;
    }

    public string ToJson(bool indented = false) => ToJsonObject().ToJsonString(indented ? Indented : null);

    public WorkProfile Clone() => From(ToJsonObject());

    /// <summary>The ports a rule allows: its own or the profile's.</summary>
    public TcpPorts PortsOf(WorkRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        return rule.Tcp ?? TcpPorts.Exactly(Ports);
    }

    /// <summary>The longest rule for a work host, or null if the host goes past the tunnel.</summary>
    public WorkRule? Matching(string host)
    {
        ArgumentNullException.ThrowIfNull(host);
        if (BeforeLogin.Contains(host) || SystemRouteHosts.Contains(host))
        {
            return null;
        }

        return Sites.Where(rule => rule.Matches(host)).MaxBy(rule => rule.Domain.Length);
    }

    /// <summary>True if the host goes through the tunnel.</summary>
    public bool Work(string host) => Matching(host) is not null;

    /// <summary>The rule that already allows everything <paramref name="row"/> would allow, or null.</summary>
    public WorkRule? Covers(WorkRule row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (Matching(row.Domain) is not { } match
            || !(row.Scope == SiteScope.Exact || match.Scope == SiteScope.Tree)
            || !(row.Alias is null || (row.Domain == match.Domain && row.Alias == match.Alias)))
        {
            return null;
        }

        var allowed = PortsOf(match);
        var wanted = PortsOf(row);
        return allowed.IsAny || (!wanted.IsAny && allowed.Covers(wanted)) ? match : null;
    }

    /// <summary>
    /// Adds the ports of a shared exact rule (kind "exact-tcp-rule"), as mergeExactRule on macOS.
    /// Throws <see cref="FormatException"/> with the text for the user.
    /// </summary>
    public void MergeExactRule(string domain, IReadOnlyList<int> ports, bool shortName)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(ports);
        if (!IsHostname(domain) || ports.Count is < 1 or > TcpPorts.MaxPorts || ports.Any(port => port is < 1 or > 65535) || BeforeLogin.Contains(domain))
        {
            throw new FormatException("Не удалось прочитать профиль рабочих сайтов.");
        }

        var index = Sites.FindIndex(rule => rule.Domain == domain);
        if (index >= 0 && Sites[index].Scope != SiteScope.Exact)
        {
            throw new FormatException("Для этого имени уже задано правило с поддоменами. Существующий охват сохранён.");
        }

        var inherited = Sites.Where(rule => rule.Domain == domain || (rule.Scope == SiteScope.Tree && domain.EndsWith("." + rule.Domain, StringComparison.Ordinal)))
            .MaxBy(rule => rule.Domain.Length);
        var row = index >= 0 ? Sites[index] : new WorkRule(domain, SiteScope.Exact);
        var basis = inherited is null ? TcpPorts.Of([]) : PortsOf(inherited);
        if (basis.IsAny)
        {
            row = row with { Tcp = TcpPorts.Any };
        }
        else
        {
            var merged = TcpPorts.Of(basis.Ports.Concat(ports));
            if (merged.Ports.Count > TcpPorts.MaxPorts)
            {
                throw new FormatException("В точном правиле получилось больше 32 TCP-портов.");
            }

            row = row with { Tcp = merged };
        }

        if (shortName)
        {
            var alias = WorkRule.FirstLabel(domain);
            if (Sites.Any(rule => rule.Domain != domain && rule.Alias == alias))
            {
                throw new FormatException("Это короткое имя уже привязано к другому серверу.");
            }

            row = row with { Alias = alias };
        }

        if (index >= 0)
        {
            Sites[index] = row;
        }
        else
        {
            if (Sites.Count >= MaxSites)
            {
                throw new FormatException("Не удалось прочитать профиль рабочих сайтов.");
            }

            Sites.Add(row);
        }

        Version = 2;
    }

    public bool Equals(WorkProfile? other) => other is not null && ToJson() == other.ToJson();

    public override bool Equals(object? obj) => Equals(obj as WorkProfile);

    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(ToJson());

    [GeneratedRegex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", RegexOptions.CultureInvariant)]
    private static partial Regex Label();

    private static IEnumerable<string> Strings(JsonNode? node) =>
        node?.AsArray().Select(item => item!.GetValue<string>()) ?? [];
}
