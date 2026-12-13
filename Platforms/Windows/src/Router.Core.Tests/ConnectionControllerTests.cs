using Router.Core.Connection;
using Router.Core.Engine;
using Router.Core.Logins;
using Router.Core.Tests.Fakes;

namespace Router.Core.Tests;

public class ConnectionControllerTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    private readonly FakeEngine engine = new();
    private readonly MemoryLoginBook logins = new();
    private readonly CountingSound sound = new();
    private readonly FakeBrowser browser = new();

    private ConnectionController Controller(IEngineLauncher? launcher = null, FakeOfficialClient? official = null) =>
        new(new ConnectionServices(launcher ?? engine, official ?? new FakeOfficialClient(), logins, new MemoryPasswords(), sound, browser));

    private static async Task<ConnectionSnapshot> WaitFor(ConnectionController controller, Func<ConnectionSnapshot, bool> condition)
    {
        var reached = new TaskCompletionSource<ConnectionSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
        void Check(object? sender, ConnectionSnapshot snapshot)
        {
            if (condition(snapshot))
            {
                reached.TrySetResult(snapshot);
            }
        }

        controller.Changed += Check;
        try
        {
            Check(null, controller.Snapshot);
            return await reached.Task.WaitAsync(Timeout);
        }
        finally
        {
            controller.Changed -= Check;
        }
    }

    [Fact]
    public async Task Runs_a_whole_login_and_disconnects()
    {
        using var controller = Controller();
        var attempt = controller.ConnectAsync();

        engine.Emit("""{"stage":"verifying_gateway"}""");
        engine.Emit("""{"request":"check_official_gui","prompt":"","check_port":false}""");
        Assert.Equal("\"available\"", await engine.NextReplyAsync());
        engine.Emit("""{"request":"close_official_gui","prompt":"","check_port":false}""");
        Assert.Equal("\"closed\"", await engine.NextReplyAsync());

        engine.Emit("""{"request":"username","prompt":"Логин","site":"vpn.example","pin":"ab","realm":"otp"}""");
        await WaitFor(controller, s => s.Prompt?.Kind == Protocol.RequestKind.Username);
        controller.Submit("ivanov");
        Assert.Equal("\"ivanov\"", await engine.NextReplyAsync());

        engine.Emit("""{"request":"secret","prompt":"password:","factor":"password"}""");
        await WaitFor(controller, s => s.Prompt?.Kind == Protocol.RequestKind.Secret);
        controller.Submit("Пароль\"1");
        Assert.Equal("\"\\u041F\\u0430\\u0440\\u043E\\u043B\\u044C\\u00221\"", await engine.NextReplyAsync());

        engine.Emit("""{"stage":"authenticated"}""");
        engine.Emit("""{"stage":"connected","socks_port":1090}""");
        await WaitFor(controller, s => s.Phase == ConnectionPhase.Connected);
        Assert.Equal("ivanov", logins.Find(new LoginScope("vpn.example", "ab", "otp")));

        controller.Disconnect();
        await attempt.WaitAsync(Timeout);

        // The snapshot is published before its effects run; the finished attempt has run them all.
        Assert.Equal(1, sound.Played);
        Assert.Equal(1, engine.Terminated);
        Assert.Equal(ConnectionPhase.Idle, controller.Snapshot.Phase);
        Assert.Equal(ConnectionController.UserStopReason, controller.Snapshot.Note);
        Assert.True(controller.Snapshot.CanConnect);
    }

    [Fact]
    public async Task Refuses_the_handover_when_the_official_client_is_not_supported()
    {
        using var controller = Controller(official: new FakeOfficialClient(compatible: false, closes: false));
        _ = controller.ConnectAsync();

        engine.Emit("""{"request":"check_official_gui","prompt":"","check_port":false}""");
        Assert.Equal("\"unavailable\"", await engine.NextReplyAsync());
        engine.Emit("""{"request":"close_official_gui","prompt":"","check_port":false}""");
        Assert.Equal("\"failed\"", await engine.NextReplyAsync());
    }

    [Fact]
    public async Task A_failure_stays_on_screen_after_the_engine_exits()
    {
        using var controller = Controller();
        var attempt = controller.ConnectAsync();

        engine.Emit("""{"stage":"failed","code":"OFFICIAL_CLIENT_MISSING"}""");
        engine.Exit(1);
        await attempt.WaitAsync(Timeout);

        Assert.Equal(ConnectionPhase.Failed, controller.Snapshot.Phase);
        Assert.Equal("OFFICIAL_CLIENT_MISSING", controller.Snapshot.FailureCode);
        Assert.True(controller.Snapshot.CanConnect);
        Assert.Equal(0, engine.Terminated);
    }

    [Fact]
    public async Task An_unexpected_exit_is_reported_with_its_code()
    {
        using var controller = Controller();
        var attempt = controller.ConnectAsync();

        engine.Emit("""{"stage":"verifying_gateway"}""");
        engine.Exit(9);
        await attempt.WaitAsync(Timeout);

        Assert.Equal("Сеанс неожиданно завершился (код 9).", controller.Snapshot.Note);
    }

    [Fact]
    public async Task Endless_output_stops_the_engine()
    {
        using var controller = Controller();
        var attempt = controller.ConnectAsync();

        engine.EmitRaw(new byte[Protocol.LineFramer.DefaultLimit + 1]);
        await attempt.WaitAsync(Timeout);

        Assert.Equal(1, engine.Terminated);
        Assert.Equal(ConnectionPhase.Failed, controller.Snapshot.Phase);
    }

    [Fact]
    public async Task A_second_connect_joins_the_running_attempt()
    {
        using var controller = Controller();
        var first = controller.ConnectAsync();
        var second = controller.ConnectAsync();

        Assert.Same(first, second);
        Assert.Equal(1, engine.Starts);

        engine.Exit(0);
        await first.WaitAsync(Timeout);
        Assert.True(controller.Snapshot.CanConnect);
    }

    [Fact]
    public void A_missing_engine_is_a_start_error()
    {
        using var controller = Controller(new BrokenLauncher());
        var attempt = controller.ConnectAsync();

        Assert.True(attempt.IsCompleted);
        Assert.Equal(ConnectionPhase.Failed, controller.Snapshot.Phase);
        Assert.Equal("ENGINE_FILES_MISSING", controller.Snapshot.FailureCode);
        Assert.True(controller.Snapshot.CanConnect);
    }

    [Fact]
    public async Task Changed_is_raised_through_the_given_context()
    {
        var context = new RecordingContext();
        using var controller = new ConnectionController(new ConnectionServices(engine, new FakeOfficialClient(), logins, new MemoryPasswords(), sound, browser), context);
        controller.Changed += (_, _) => { };
        var attempt = controller.ConnectAsync();
        engine.Exit(0);
        await attempt.WaitAsync(Timeout);

        Assert.True(context.Posts >= 2);
    }

    private sealed class BrokenLauncher : IEngineLauncher
    {
        public IEngineProcess Start(EngineStartOptions options) => throw new EngineStartException("ENGINE_FILES_MISSING");
    }

    private sealed class RecordingContext : SynchronizationContext
    {
        private int posts;

        public int Posts => Volatile.Read(ref posts);

        public override void Post(SendOrPostCallback d, object? state)
        {
            Interlocked.Increment(ref posts);
            d(state);
        }
    }
}

public class StalledAttemptTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);
    private readonly FakeEngine engine = new();

    private ConnectionController Controller() =>
        new(new ConnectionServices(engine, new FakeOfficialClient(), new MemoryLoginBook(), new MemoryPasswords(), new CountingSound(), new FakeBrowser()))
        {
            StallLimit = TimeSpan.FromMilliseconds(300),
        };

    [Fact]
    public async Task A_silent_preparation_step_is_stopped_with_its_name()
    {
        using var controller = Controller();
        var attempt = controller.ConnectAsync();
        engine.Emit("""{"stage":"gateway_dns_verified"}""");

        await attempt.WaitAsync(Timeout);

        Assert.Equal(ConnectionPhase.Idle, controller.Snapshot.Phase);
        Assert.StartsWith("Подключение остановлено: 1 мин. без ответа", controller.Snapshot.Note, StringComparison.Ordinal);
        Assert.Contains("«Адрес шлюза подтверждён. Проверяем сертификат»", controller.Snapshot.Note, StringComparison.Ordinal);
        // The real engine process ignores a second stop request.
        Assert.True(engine.Terminated >= 1);
    }

    [Fact]
    public async Task A_login_question_waits_for_the_user()
    {
        using var controller = Controller();
        _ = controller.ConnectAsync();
        engine.Emit("""{"request":"username","prompt":"Логин","site":"vpn.example","pin":"ab","realm":"otp"}""");

        await Task.Delay(TimeSpan.FromSeconds(1));

        Assert.Equal(ConnectionPhase.AwaitingInput, controller.Snapshot.Phase);
        Assert.Equal(0, engine.Terminated);
        controller.Disconnect();
    }

    [Fact]
    public async Task Steady_progress_is_not_a_stall()
    {
        using var controller = Controller();
        _ = controller.ConnectAsync();
        foreach (var stage in new[] { "verifying_gateway", "gateway_dns_lookup", "gateway_dns_verified", "gateway_anchor_verified", "gateway_capabilities", "transport_preflight" })
        {
            engine.Emit($$"""{"stage":"{{stage}}"}""");
            await Task.Delay(TimeSpan.FromMilliseconds(150));
        }

        Assert.Equal(ConnectionPhase.Connecting, controller.Snapshot.Phase);
        Assert.Equal(0, engine.Terminated);
        controller.Disconnect();
    }
}
