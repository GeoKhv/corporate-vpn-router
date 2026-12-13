using System.Text;
using Router.Core.Connection;
using Router.Core.Logins;
using Router.Core.Protocol;
using Router.Core.Tests.Fakes;

namespace Router.Core.Tests;

public class ConnectionMachineTests
{
    private const string UsernameRequest = """{"request":"username","prompt":"Логин","site":"vpn.example","pin":"ab12","realm":"otp","transport":"ssl"}""";
    private static readonly LoginScope Scope = new("vpn.example", "ab12", "otp");

    private readonly MemoryLoginBook logins = new();
    private readonly MemoryPasswords passwords = new();
    private readonly ConnectionMachine machine;

    public ConnectionMachineTests()
    {
        machine = new ConnectionMachine(logins, passwords);
    }

    private static EngineMessage Message(string json) => EngineProtocol.Parse(Encoding.UTF8.GetBytes(json))!;

    private IReadOnlyList<ConnectionEffect> Apply(string json) => machine.Apply(Message(json));

    [Fact]
    public void Starts_idle_and_ready_to_connect()
    {
        Assert.Equal(ConnectionPhase.Idle, machine.Snapshot.Phase);
        Assert.True(machine.Snapshot.CanConnect);
        Assert.False(machine.Snapshot.CanDisconnect);
    }

    [Fact]
    public void Begin_blocks_a_second_attempt_until_the_engine_exits()
    {
        machine.Begin();

        Assert.Equal(ConnectionPhase.Connecting, machine.Snapshot.Phase);
        Assert.False(machine.Snapshot.CanConnect);
        Assert.Throws<InvalidOperationException>(() => machine.Begin());
    }

    [Fact]
    public void Asks_for_the_login_when_none_is_saved_and_remembers_it_after_authentication()
    {
        machine.Begin();
        Assert.Empty(Apply(UsernameRequest));

        var prompt = machine.Snapshot.Prompt!;
        Assert.Equal(ConnectionPhase.AwaitingInput, machine.Snapshot.Phase);
        Assert.Equal(RequestKind.Username, prompt.Kind);
        Assert.Equal(InputMode.Text, prompt.Input);

        Assert.Equal([new SendReply("ivanov")], machine.Submit("  ivanov \n"));
        Assert.Null(machine.Snapshot.Prompt);
        Assert.Null(logins.Find(Scope));

        Apply("""{"stage":"authenticated"}""");
        Assert.Equal("ivanov", logins.Find(Scope));
        Assert.Equal("Открытие туннеля", machine.Snapshot.Title);
    }

    [Fact]
    public void Answers_with_the_saved_login_without_asking()
    {
        logins.Remember(Scope, "petrov");
        machine.Begin();

        Assert.Equal([new SendReply("petrov")], Apply(UsernameRequest));
        Assert.Null(machine.Snapshot.Prompt);
    }

    [Fact]
    public void A_rejected_login_is_not_remembered()
    {
        machine.Begin();
        Apply(UsernameRequest);
        machine.Submit("ivanov");
        Apply("""{"stage":"failed","code":"AUTHENTICATION_REJECTED"}""");

        Assert.Null(logins.Find(Scope));
        Assert.Equal(ConnectionPhase.Failed, machine.Snapshot.Phase);
        Assert.Equal("AUTHENTICATION_REJECTED", machine.Snapshot.FailureCode);
        Assert.StartsWith("Шлюз отклонил вход.", machine.Snapshot.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void A_rejected_login_shows_what_the_gateway_said()
    {
        machine.Begin();
        Apply(UsernameRequest);
        machine.Submit("ivanov");
        Apply("""{"stage":"failed","code":"AUTHENTICATION_REJECTED","server_code":101,"server_words":["access","denied","wrong","user","name","or","password"]}""");

        Assert.EndsWith("Ответ шлюза (код 101): «access denied wrong user name or password».", machine.Snapshot.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void A_gateway_that_wants_ipsec_is_named_before_any_question()
    {
        machine.Begin();
        Apply("""{"stage":"failed","code":"IPSEC_REQUIRED","failed_phase":"transport_preflight"}""");

        Assert.Null(machine.Snapshot.Prompt);
        Assert.Equal(ConnectionPhase.Failed, machine.Snapshot.Phase);
        Assert.Contains("только через IPsec", machine.Snapshot.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void An_empty_login_is_not_sent()
    {
        machine.Begin();
        Apply(UsernameRequest);

        Assert.Empty(machine.Submit("   "));
        Assert.NotNull(machine.Snapshot.Prompt);
    }

    [Fact]
    public void A_login_that_cannot_be_saved_does_not_stop_the_attempt()
    {
        logins.FailWrites = true;
        machine.Begin();
        Apply(UsernameRequest);
        machine.Submit("ivanov");
        Apply("""{"stage":"authenticated"}""");

        Assert.Equal(ConnectionPhase.Connecting, machine.Snapshot.Phase);
        Assert.Equal("Шлюз принял вход, но сохранить логин не удалось.", machine.Snapshot.Note);
    }

    [Fact]
    public void A_username_request_without_its_profile_stops_the_attempt()
    {
        machine.Begin();

        Assert.Equal([StopEngine.Instance], Apply("""{"request":"username","prompt":"Логин","site":"vpn.example"}"""));
        Assert.Equal(ConnectionPhase.Stopping, machine.Snapshot.Phase);
        Assert.Equal("Не указан профиль входа.", machine.Snapshot.Note);
    }

    [Theory]
    [InlineData("otp", "Одноразовый код")]
    [InlineData("otp_retry", "Введите новый одноразовый код")]
    [InlineData("password", "Рабочий пароль")]
    public void Names_the_secret_by_its_factor(string factor, string title)
    {
        machine.Begin();
        Apply($$"""{"request":"secret","prompt":"anything","factor":"{{factor}}"}""");

        Assert.Equal(title, machine.Snapshot.Prompt!.Title);
        Assert.Equal(InputMode.Secret, machine.Snapshot.Prompt.Input);
    }

    [Theory]
    [InlineData("password:", "Пароль")]
    [InlineData("Пароль", "Пароль")]
    [InlineData("", "Введите ответ")]
    [InlineData("  SMS code  ", "SMS code")]
    public void Without_a_factor_uses_the_gateway_prompt(string prompt, string title)
    {
        machine.Begin();
        Apply($$"""{"request":"challenge","prompt":"{{prompt}}","factor":"unknown"}""");

        Assert.Equal(title, machine.Snapshot.Prompt!.Title);
        Assert.Equal(InputMode.Secret, machine.Snapshot.Prompt.Input);
    }

    [Fact]
    public void Sends_secrets_exactly_as_typed()
    {
        machine.Begin();
        Apply("""{"request":"secret","prompt":"password:"}""");

        Assert.Equal([new SendReply(" p@ss ")], machine.Submit(" p@ss "));
    }

    [Fact]
    public void Trust_question_explains_itself_and_groups_the_fingerprint()
    {
        var machine = new ConnectionMachine(new MemoryLoginBook(), new MemoryPasswords());
        machine.Begin();
        machine.Apply(EngineProtocol.Parse("""{"stage":"gateway_dns_verified"}"""u8.ToArray())!);
        machine.Apply(EngineProtocol.Parse("""{"request":"trust","prompt":"vpn.example (192.0.2.1)\nSHA-256 CA: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}"""u8.ToArray())!);

        Assert.Equal(StatusTexts.TrustNote, machine.Snapshot.Note);
        Assert.Equal("vpn.example (192.0.2.1)\nSHA-256 CA: 9f86d081 884c7d65 9a2feaa0 c55ad015 a3bf4f1b 2b0b822c d15d6c15 b0f00a08", machine.Snapshot.Prompt!.Detail);
    }

    [Fact]
    public void Trust_is_confirmed_with_accept_whatever_is_typed()
    {
        machine.Begin();
        Apply("""{"request":"trust","prompt":"vpn.example (10.0.0.1)\nSHA-256 CA: ab"}""");

        Assert.Equal(InputMode.None, machine.Snapshot.Prompt!.Input);
        Assert.Contains("SHA-256 CA", machine.Snapshot.Prompt.Detail, StringComparison.Ordinal);
        Assert.Equal([new SendReply(Replies.Accept)], machine.Submit("no"));
    }

    [Fact]
    public void Hands_the_official_client_questions_to_the_controller()
    {
        machine.Begin();

        Assert.Equal([new CheckOfficialClient(false)], Apply("""{"request":"check_official_gui","prompt":"","check_port":false}"""));
        Assert.Equal([new CloseOfficialClient(true)], Apply("""{"request":"close_official_gui","prompt":""}"""));
        Assert.Equal([new SendReply(Replies.Accept)], Apply("""{"request":"switch_official","prompt":"Официальный VPN активен."}"""));
        Assert.Equal("Переключение на Router", machine.Snapshot.Title);
    }

    [Theory]
    [InlineData("""{"request":"browser","prompt":"","url":"https://vpn.example"}""", "Шлюз запросил вход в браузере, но выбран вход с кодом и паролем.")]
    [InlineData("""{"request":"new_kind","prompt":""}""", "Неизвестный запрос шлюза.")]
    public void Stops_on_requests_this_version_cannot_answer(string json, string note)
    {
        machine.Begin();

        Assert.Equal([StopEngine.Instance], Apply(json));
        Assert.Equal(note, machine.Snapshot.Note);

        machine.EngineExited(0);
        Assert.Equal(ConnectionPhase.Idle, machine.Snapshot.Phase);
        Assert.Equal(note, machine.Snapshot.Note);
        Assert.True(machine.Snapshot.CanConnect);
    }

    [Fact]
    public void Connected_plays_the_sound_and_a_closed_tunnel_is_an_error()
    {
        machine.Begin();

        Assert.Equal([PlayConnectedSound.Instance], Apply("""{"stage":"connected","socks_port":1090}"""));
        Assert.Equal(ConnectionPhase.Connected, machine.Snapshot.Phase);
        Assert.True(machine.Snapshot.CanDisconnect);

        Apply("""{"stage":"traffic","counters":{"out_dns":1}}""");
        Assert.Equal(ConnectionPhase.Connected, machine.Snapshot.Phase);

        Apply("""{"stage":"dataplane_closed","socks_port":null}""");
        Assert.Equal(ConnectionPhase.Failed, machine.Snapshot.Phase);
        Assert.Equal("Туннель закрыт.", machine.Snapshot.Note);
        Assert.False(machine.Snapshot.CanConnect);

        machine.EngineExited(0);
        Assert.Equal("Туннель закрыт.", machine.Snapshot.Note);
        Assert.True(machine.Snapshot.CanConnect);
    }

    [Fact]
    public void Dataplane_closing_before_connected_waits_for_the_failure_code()
    {
        machine.Begin();
        Apply("""{"stage":"dataplane_closed"}""");
        Assert.Equal(ConnectionPhase.Connecting, machine.Snapshot.Phase);

        Apply("""{"stage":"failed","code":"SSL_SESSION_REFUSED","server_code":17}""");
        Assert.Equal("После авторизации шлюз закрыл SSL-сеанс до готовности SOCKS. Код шлюза: 17.", machine.Snapshot.Note);
    }

    [Fact]
    public void Unknown_failure_codes_are_shown_as_is()
    {
        machine.Begin();
        Apply("""{"stage":"failed","code":"NEW_CODE"}""");

        Assert.Equal("Подключение закрыто (NEW_CODE).", machine.Snapshot.Note);
    }

    [Fact]
    public void A_missing_check_point_client_has_its_own_explanation()
    {
        machine.Begin();
        Apply("""{"stage":"failed","code":"OFFICIAL_CLIENT_MISSING"}""");

        Assert.Contains("Check Point Endpoint Security", machine.Snapshot.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void An_engine_that_exits_mid_attempt_is_an_error()
    {
        machine.Begin();
        machine.EngineExited(3);

        Assert.Equal(ConnectionPhase.Failed, machine.Snapshot.Phase);
        Assert.Equal("Сеанс неожиданно завершился (код 3).", machine.Snapshot.Note);
        Assert.Equal("ENGINE_EXIT", machine.Snapshot.FailureCode);
    }

    [Fact]
    public void Cancel_clears_the_question_and_ignores_later_messages()
    {
        machine.Begin();
        Apply("""{"request":"secret","prompt":"password:"}""");

        Assert.Equal([StopEngine.Instance], machine.Cancel("Отключено пользователем."));
        Assert.Null(machine.Snapshot.Prompt);
        Assert.Empty(machine.Submit("late"));
        Assert.Empty(Apply("""{"stage":"connected"}"""));
        Assert.Equal(ConnectionPhase.Stopping, machine.Snapshot.Phase);
    }

    [Fact]
    public void Stage_notes_keep_the_open_question()
    {
        machine.Begin();
        Apply("""{"request":"secret","prompt":"password:"}""");
        Apply("""{"stage":"gateway_dns_retry"}""");

        Assert.NotNull(machine.Snapshot.Prompt);
        Assert.Equal(ConnectionPhase.AwaitingInput, machine.Snapshot.Phase);
    }

    [Fact]
    public void Effects_never_print_answers()
    {
        Assert.Equal("SendReply", new SendReply("secret").ToString());
    }
}
