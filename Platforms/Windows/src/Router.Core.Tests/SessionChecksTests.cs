using System.Text;
using Router.Core.Diagnostics;
using Router.Core.Protocol;

namespace Router.Core.Tests;

public class SessionChecksTests
{
    private readonly SessionChecks checks = new();

    private void Stage(string json) => checks.Observe(EngineProtocol.Parse(Encoding.UTF8.GetBytes(json))!);

    private CheckFinding Find(string name) => checks.Findings.Single(finding => finding.Name == name);

    [Fact]
    public void A_successful_session_marks_every_step()
    {
        checks.Begin();
        Stage("""{"stage":"verifying_gateway"}""");
        Stage("""{"stage":"gateway_verified"}""");
        Stage("""{"stage":"authenticated"}""");
        Stage("""{"stage":"socks_starting","search_domains":["corp.example"]}""");
        Stage("""{"stage":"connected"}""");
        Stage("""{"stage":"traffic","counters":{"out_dns":3,"in_dns":2}}""");

        Assert.Equal(CheckHealth.Ready, Find(SessionChecks.Gateway).Health);
        Assert.Equal(CheckHealth.Ready, Find(SessionChecks.Authorization).Health);
        Assert.Equal(CheckHealth.Ready, Find(SessionChecks.Tunnel).Health);
        Assert.Equal(CheckHealth.Ready, Find(SessionChecks.Socks).Health);
        Assert.Equal("запросов 3, ответов 2", Find(SessionChecks.Dns).Text);
        Assert.Equal(["corp.example"], checks.GatewaySuffixes);
        Assert.Equal(2, checks.Counters["in_dns"]);
    }

    [Fact]
    public void A_failure_is_put_on_the_first_step_not_done()
    {
        checks.Begin();
        Stage("""{"stage":"verifying_gateway"}""");
        Stage("""{"stage":"gateway_verified"}""");
        Stage("""{"stage":"failed","code":"AUTHENTICATION_REJECTED"}""");

        Assert.Equal(CheckHealth.Error, Find(SessionChecks.Authorization).Health);
        Assert.Equal("AUTHENTICATION_REJECTED", Find(SessionChecks.Authorization).Text);
    }

    [Fact]
    public void A_new_attempt_turns_results_into_history()
    {
        checks.Begin();
        Stage("""{"stage":"gateway_verified"}""");
        checks.Begin();

        Assert.False(Find(SessionChecks.Gateway).Current);
        Assert.Equal("не проверялось", Find(SessionChecks.Https).Text);
    }

    [Theory]
    [InlineData(0, "200 0", true, "TLS проверен, ответ HTTP 200")]
    [InlineData(63, "206 0", true, "TLS проверен, ответ HTTP 206")]
    [InlineData(60, "000 20", false, "сертификат TLS не прошёл проверку (20)")]
    [InlineData(97, "000 0", false, "SOCKS не смог подключить этот адрес")]
    [InlineData(28, "", false, "истекло время ожидания ответа")]
    public void Https_probe_results_read_as_on_macos(int code, string output, bool reachable, string reason)
    {
        var result = new HttpsProbeResult(code, output);
        Assert.Equal(reachable, result.Reachable);
        Assert.Equal(reason, result.Reason);
    }
}
