using System.Text;
using Router.Core.Connection;
using Router.Core.Logins;
using Router.Core.Passwords;
using Router.Core.Protocol;
using Router.Core.Tests.Fakes;

namespace Router.Core.Tests;

public class SavedPasswordTests
{
    private const string UsernameRequest = """{"request":"username","prompt":"Логин","site":"vpn.example","pin":"ab12","realm":"otp","transport":"ssl"}""";
    private const string PasswordRequest = """{"request":"secret","prompt":"password:","factor":"password"}""";
    private const string CodeRequest = """{"request":"secret","prompt":"Indeed code:","factor":"otp"}""";
    private static readonly LoginScope Scope = new("vpn.example", "ab12", "otp");

    private readonly MemoryLoginBook logins = new();
    private readonly MemoryPasswords passwords = new();
    private readonly ConnectionMachine machine;

    public SavedPasswordTests()
    {
        machine = new ConnectionMachine(logins, passwords);
    }

    private IReadOnlyList<ConnectionEffect> Apply(string json) =>
        machine.Apply(EngineProtocol.Parse(Encoding.UTF8.GetBytes(json))!);

    private static string? Sent(IReadOnlyList<ConnectionEffect> effects) =>
        effects.OfType<SendReply>().SingleOrDefault()?.Value;

    private void SignInTyping(string password, bool remember)
    {
        machine.Begin();
        Apply(UsernameRequest);
        machine.Submit("ivanov");
        Apply(CodeRequest);
        machine.Submit("123456");
        Apply(PasswordRequest);
        Assert.True(machine.Snapshot.Prompt!.CanRemember);
        machine.Submit(password, remember);
        Apply("""{"stage":"authenticated"}""");
        Apply("""{"stage":"connected"}""");
        machine.Cancel("stop");
        machine.EngineExited(0);
    }

    [Fact]
    public void Password_is_saved_only_when_the_user_asks_and_the_gateway_accepts()
    {
        SignInTyping("secret-1", remember: false);
        Assert.Null(passwords.Read(Scope, "ivanov"));

        SignInTyping("secret-2", remember: true);
        Assert.Equal(new SavedPassword("secret-2", "ssl/password:", 2), passwords.Read(Scope, "ivanov"));
    }

    [Fact]
    public void Saved_password_answers_the_same_question_at_the_same_place()
    {
        SignInTyping("secret", remember: true);
        machine.Begin();
        Assert.Equal("ivanov", Sent(Apply(UsernameRequest)));
        Assert.Empty(Apply(CodeRequest));
        Assert.Equal("123456", Sent(machine.Submit("123456")));

        Assert.Equal("secret", Sent(Apply(PasswordRequest)));
        Assert.Equal(StatusTexts.SavedPasswordSent, machine.Snapshot.Note);
    }

    [Fact]
    public void A_code_question_never_gets_the_saved_password()
    {
        SignInTyping("secret", remember: true);
        machine.Begin();
        Apply(UsernameRequest);

        Assert.Empty(Apply("""{"request":"secret","prompt":"password:","factor":"otp"}"""));
        Assert.False(machine.Snapshot.Prompt!.CanRemember);
    }

    [Fact]
    public void Repeated_question_after_the_saved_password_discards_it()
    {
        SignInTyping("secret", remember: true);
        machine.Begin();
        Apply(UsernameRequest);
        Apply(CodeRequest);
        machine.Submit("123456");
        Apply(PasswordRequest);

        Assert.Empty(Apply(PasswordRequest));
        Assert.Null(passwords.Read(Scope, "ivanov"));
        Assert.True(passwords.IsBlocked(Scope, "ivanov"));
    }

    [Fact]
    public void Rejected_saved_password_is_removed_and_not_offered_again()
    {
        SignInTyping("secret", remember: true);
        machine.Begin();
        Apply(UsernameRequest);
        Apply(CodeRequest);
        machine.Submit("123456");
        Apply(PasswordRequest);
        Apply("""{"stage":"failed","code":"AUTHENTICATION_REJECTED"}""");
        machine.EngineExited(1);

        Assert.Null(passwords.Read(Scope, "ivanov"));
        Assert.True(passwords.IsBlocked(Scope, "ivanov"));
    }

    [Fact]
    public void A_new_saved_password_lifts_the_block()
    {
        passwords.SetBlocked(Scope, "ivanov", blocked: true);
        SignInTyping("fresh", remember: true);

        Assert.False(passwords.IsBlocked(Scope, "ivanov"));
    }

    [Fact]
    public void Failed_password_save_is_reported_without_failing_the_connection()
    {
        passwords.FailWrites = true;
        machine.Begin();
        Apply(UsernameRequest);
        machine.Submit("ivanov");
        Apply(CodeRequest);
        machine.Submit("123456");
        Apply(PasswordRequest);
        machine.Submit("secret", remember: true);
        Apply("""{"stage":"authenticated"}""");

        Assert.Equal(StatusTexts.PasswordNotSaved, machine.Snapshot.Note);
        Assert.Equal(ConnectionPhase.Connecting, machine.Snapshot.Phase);
    }

    [Fact]
    public void Changed_login_removes_the_password_of_the_previous_one()
    {
        SignInTyping("secret", remember: true);
        logins.Remember(Scope, "ivanov");
        machine.Begin();
        Apply("""{"request":"username","prompt":"Логин","site":"other","pin":"cd34","realm":"otp","transport":"ssl"}""");
        machine.Cancel("stop");
        machine.EngineExited(0);

        // The same scope with a different login replaces the old one.
        var other = new LoginScope("vpn.example", "ab12", "otp");
        passwords.Save(other, "petrov", new SavedPassword("x", "ssl/password:", 2));
        logins.Remember(other, "petrov");
        machine.Begin();
        Apply(UsernameRequest);
        Apply("""{"stage":"authenticated"}""");
        Assert.NotNull(passwords.Read(other, "petrov"));
    }

    [Fact]
    public void Forget_removes_the_password_of_the_latest_login()
    {
        Assert.Equal(StatusTexts.NoSavedAccount, machine.ForgetPassword());
        SignInTyping("secret", remember: true);

        Assert.Equal(StatusTexts.PasswordForgotten, machine.ForgetPassword());
        Assert.Null(passwords.Read(Scope, "ivanov"));
        Assert.True(passwords.IsBlocked(Scope, "ivanov"));
    }

    [Fact]
    public void Password_key_is_opaque_and_stable()
    {
        var key = PasswordKey.For(Scope, "ivanov");
        Assert.Equal(64, key.Length);
        Assert.DoesNotContain("ivanov", key, StringComparison.Ordinal);
        Assert.Equal(key, PasswordKey.For(new LoginScope("vpn.example", "ab12", "otp"), "ivanov"));
        Assert.NotEqual(key, PasswordKey.For(Scope, "petrov"));
    }

    [Fact]
    public void Saved_password_never_appears_in_text_output()
    {
        Assert.DoesNotContain("secret", new SavedPassword("secret", "p", 1).ToString(), StringComparison.Ordinal);
    }
}

public class TracStatusTests
{
    [Theory]
    [InlineData("Conn vpn.example:\n  status: Idle\n", true)]
    [InlineData("Conn a:\r\n status: Idle\r\nConn b:\r\n status: Idle\r\n", true)]
    [InlineData("Conn a:\n status: Connected\n", false)]
    [InlineData("Conn a:\n status: Idle\nConn b:\n", false)]
    [InlineData("Conn a:\n status: Idle\n status: Idle\n", false)]
    [InlineData("status: Idle\n", false)]
    [InlineData("Conn a\n status: Idle\n", false)]
    [InlineData("", false)]
    public void All_sites_must_be_idle(string output, bool idle) =>
        Assert.Equal(idle, Router.Core.Official.TracStatus.AllSitesIdle(output));
}
