using System.Text;
using Router.Core.Sites;

namespace Router.Core.Tests;

public class WorkProfileTests
{
    private static WorkProfile Parse(string json) => WorkProfile.Parse(Encoding.UTF8.GetBytes(json));

    [Fact]
    public void Version_two_rules_keep_ports_alias_and_unknown_keys()
    {
        var json = """{"version":2,"sites":[{"domain":"corp.example","scope":"tree","tcp":"*"},{"domain":"git.corp.example","scope":"exact","tcp":[443,22],"alias":"git"}],"beforeLogin":["vpn.corp.example"],"searchDomains":["corp.example"],"ports":[443],"systemRouteHosts":["vdi.corp.example"]}""";
        var profile = Parse(json);

        Assert.Equal(2, profile.Version);
        Assert.Equal(TcpPorts.Any, profile.Sites[0].Tcp);
        Assert.Equal("git", profile.Sites[1].Alias);
        Assert.Equal(json, profile.ToJson());
        Assert.Equal(["vdi.corp.example"], profile.SystemRouteHosts);
    }

    [Fact]
    public void Matching_takes_the_longest_rule_and_skips_names_before_login()
    {
        var profile = Parse("""{"version":1,"sites":[{"domain":"corp.example","scope":"tree"},{"domain":"jira.corp.example","scope":"exact"}],"beforeLogin":["vpn.corp.example"],"ports":[443]}""");

        Assert.Equal("jira.corp.example", profile.Matching("jira.corp.example")!.Domain);
        Assert.Equal("corp.example", profile.Matching("wiki.corp.example")!.Domain);
        Assert.Null(profile.Matching("vpn.corp.example"));
        Assert.Null(profile.Matching("example.com"));
    }

    [Fact]
    public void Damaged_profile_is_a_format_error()
    {
        Assert.Throws<FormatException>(() => Parse("""{"version":3,"sites":[],"beforeLogin":[],"ports":[443]}"""));
        Assert.Throws<FormatException>(() => Parse("""{"version":2,"sites":[{"domain":"a.example","scope":"x"}],"beforeLogin":[],"ports":[443]}"""));
        Assert.Throws<FormatException>(() => Parse("not json"));
    }

    [Fact]
    public void Shared_exact_rule_merges_ports_with_the_inherited_rule()
    {
        var profile = Parse("""{"version":1,"sites":[{"domain":"corp.example","scope":"tree"}],"beforeLogin":[],"ports":[443]}""");

        profile.MergeExactRule("db.corp.example", [5432], shortName: true);

        var rule = profile.Sites[^1];
        Assert.Equal(TcpPorts.Of([443, 5432]), rule.Tcp);
        Assert.Equal("db", rule.Alias);
        Assert.Equal(2, profile.Version);
    }

    [Fact]
    public void Shared_exact_rule_refuses_a_tree_rule_of_the_same_name()
    {
        var profile = Parse("""{"version":1,"sites":[{"domain":"corp.example","scope":"tree"}],"beforeLogin":[],"ports":[443]}""");

        var error = Assert.Throws<FormatException>(() => profile.MergeExactRule("corp.example", [22], shortName: false));
        Assert.Contains("поддоменами", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("*", true, new int[0])]
    [InlineData("22, 443, 22", false, new[] { 22, 443 })]
    public void Ports_parse_any_or_a_sorted_list(string text, bool any, int[] expected)
    {
        var ports = TcpPorts.Parse(text)!;
        Assert.Equal(any, ports.IsAny);
        Assert.Equal(expected, ports.Ports);
    }

    [Theory]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("70000")]
    [InlineData("443,")]
    [InlineData("web")]
    public void Ports_refuse_anything_else(string text) => Assert.Null(TcpPorts.Parse(text));

    [Fact]
    public void Purpose_labels_match_the_macos_editor()
    {
        Assert.Equal("Любой TCP", AccessPurpose.Label(TcpPorts.Any));
        Assert.Equal("SSH 22, Веб 443", AccessPurpose.Label(TcpPorts.Of([443, 22])));
        Assert.Equal("Kubernetes · 6443", AccessPurpose.Label(6443, "https"));
        Assert.Equal("Веб · 8443", AccessPurpose.Label(8443, "https"));
        Assert.Equal("TCP · 8080", AccessPurpose.Label(8080));
    }

    [Fact]
    public void Pac_sends_work_names_and_short_names_to_the_router_and_keeps_login_names_direct()
    {
        var profile = Parse("""{"version":2,"sites":[{"domain":"corp.example","scope":"tree"},{"domain":"git.corp.example","scope":"exact","alias":"git"}],"beforeLogin":["vpn.corp.example"],"ports":[443]}""");

        var script = PacScript.For(profile);

        Assert.Contains("PROXY 127.0.0.1:1091", script, StringComparison.Ordinal);
        Assert.Contains("var direct = ['vpn.corp.example'];", script, StringComparison.Ordinal);
        Assert.Contains("var aliases = ['git'];", script, StringComparison.Ordinal);
        Assert.Contains("var tree = ['corp.example'];", script, StringComparison.Ordinal);
        Assert.DoesNotContain("SOCKS", script, StringComparison.Ordinal);
    }
}
