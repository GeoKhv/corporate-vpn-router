using System.Text;
using Router.Core.Connection;
using Router.Core.Logins;
using Router.Core.Protocol;
using Router.Core.Tests.Fakes;

namespace Router.Core.Tests;

public class BrowserLoginTests
{
    private readonly MemoryLoginBook logins = new();
    private readonly ConnectionMachine machine;

    public BrowserLoginTests()
    {
        machine = new ConnectionMachine(logins, new MemoryPasswords());
    }

    private IReadOnlyList<ConnectionEffect> Apply(string json) =>
        machine.Apply(EngineProtocol.Parse(Encoding.UTF8.GetBytes(json))!);

    [Fact]
    public void Browser_request_opens_the_https_address()
    {
        machine.Begin(browserLogin: true);
        var effects = Apply("""{"request":"browser","prompt":"","url":"https://vpn.example/saml-vpn/x?y"}""");

        Assert.Equal(new Uri("https://vpn.example/saml-vpn/x?y"), Assert.IsType<OpenBrowser>(Assert.Single(effects)).Address);
        Assert.Equal(StatusTexts.BrowserTitle, machine.Snapshot.Title);
        Assert.Null(machine.Snapshot.Prompt);
    }

    [Theory]
    [InlineData("""{"request":"browser","prompt":"","url":"http://vpn.example/x"}""")]
    [InlineData("""{"request":"browser","prompt":"","url":"file:///C:/x"}""")]
    [InlineData("""{"request":"browser","prompt":""}""")]
    public void Anything_but_https_stops_the_attempt(string json)
    {
        machine.Begin(browserLogin: true);

        Assert.Equal([StopEngine.Instance], Apply(json));
        Assert.Equal(StatusTexts.BrowserAddressRefused, machine.Snapshot.Note);
    }

    [Fact]
    public void Browser_request_during_code_login_stops_the_attempt()
    {
        machine.Begin();

        Assert.Equal([StopEngine.Instance], Apply("""{"request":"browser","prompt":"","url":"https://vpn.example/x"}"""));
    }

    [Fact]
    public void Identity_after_browser_login_is_remembered_for_the_browser_method()
    {
        machine.Begin(browserLogin: true);
        Apply("""{"identity":"ivanov","site":"vpn.example","pin":"ab","realm":"saml"}""");

        Assert.Equal("ivanov", logins.Find(new LoginScope("vpn.example", "ab", "saml", LoginScope.BrowserMethod)));
        Assert.Null(logins.Find(new LoginScope("vpn.example", "ab", "saml")));
    }

    [Fact]
    public void Identity_during_code_login_is_ignored()
    {
        machine.Begin();
        Apply("""{"identity":"ivanov","site":"vpn.example","pin":"ab","realm":"saml"}""");

        Assert.Null(logins.Latest());
    }
}

public class LoginChangeTests
{
    private readonly MemoryLoginBook logins = new();
    private readonly MemoryPasswords passwords = new();
    private readonly ConnectionMachine machine;
    private readonly LoginScope scope = new("vpn.example", "ab", "otp");

    public LoginChangeTests()
    {
        machine = new ConnectionMachine(logins, passwords);
    }

    private IReadOnlyList<ConnectionEffect> Apply(string json) =>
        machine.Apply(EngineProtocol.Parse(Encoding.UTF8.GetBytes(json))!);

    [Fact]
    public void A_login_typed_before_connecting_answers_the_login_question_and_is_saved_after_success()
    {
        logins.Remember(scope, "old");
        machine.Begin(login: " new ");

        var effects = Apply("""{"request":"username","prompt":"","site":"vpn.example","pin":"ab","realm":"otp"}""");
        Assert.Equal("new", Assert.IsType<SendReply>(Assert.Single(effects)).Value);
        Assert.Equal("old", logins.Find(scope));

        Apply("""{"stage":"authenticated"}""");
        Assert.Equal("new", logins.Find(scope));
    }

    [Fact]
    public void Check_point_sync_holds_the_switch_until_continue()
    {
        machine.Begin(holdOfficialSwitch: true);

        Assert.Empty(Apply("""{"request":"switch_official","prompt":""}"""));
        Assert.Equal(StatusTexts.SyncTitle, machine.Snapshot.Title);
        Assert.Equal(RequestKind.SwitchOfficial, machine.Snapshot.Prompt!.Kind);

        var effects = machine.Submit(string.Empty);
        Assert.Equal(Replies.Accept, Assert.IsType<SendReply>(Assert.Single(effects)).Value);
        Assert.Null(machine.Snapshot.Prompt);
    }

    [Fact]
    public void Without_sync_the_switch_is_accepted_at_once()
    {
        machine.Begin();

        var effects = Apply("""{"request":"switch_official","prompt":""}""");

        Assert.Equal(Replies.Accept, Assert.IsType<SendReply>(Assert.Single(effects)).Value);
    }

    [Fact]
    public void Latest_account_is_kept_per_method()
    {
        logins.Remember(scope, "code-user");
        logins.Remember(scope with { Method = LoginScope.BrowserMethod }, "browser-user");

        Assert.Equal("code-user", logins.Latest()!.Username);
        Assert.Equal("browser-user", logins.Latest(LoginScope.BrowserMethod)!.Username);
    }
}
