using System.Threading.Channels;
using Router.Core.Browser;
using Router.Core.Diagnostics;
using Router.Core.Engine;
using Router.Core.Feedback;
using Router.Core.Logins;
using Router.Core.Official;
using Router.Core.Passwords;
using Router.Core.Protocol;

namespace Router.Core.Connection;

/// <summary>
/// Runs login attempts. Engine messages, user answers and the engine exit go
/// through one queue and are applied one at a time, so the state machine never
/// sees two inputs at once whatever thread they come from.
/// </summary>
public sealed class ConnectionController : IDisposable
{
    public const string UserStopReason = "Отключено пользователем.";

    private readonly IEngineLauncher launcher;
    private readonly IOfficialClient official;
    private readonly IConnectionSound sound;
    private readonly IBrowserLauncher browser;
    private readonly SynchronizationContext? events;
    private readonly ConnectionMachine machine;
    private readonly ILoginBook logins;
    private readonly SessionChecks checks = new();
    private readonly Lock gate = new();
    private Attempt? attempt;
    private ConnectionSnapshot? published;
    private int publishedChecks = -1;

    /// <param name="events">Where <see cref="Changed"/> is raised, usually the UI thread. Null raises it on the worker thread.</param>
    public ConnectionController(ConnectionServices services, SynchronizationContext? events = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        launcher = services.Launcher ?? throw new ArgumentException("Launcher", nameof(services));
        official = services.Official ?? throw new ArgumentException("Official", nameof(services));
        sound = services.Sound ?? throw new ArgumentException("Sound", nameof(services));
        browser = services.Browser ?? throw new ArgumentException("Browser", nameof(services));
        this.events = events;
        logins = services.Logins ?? throw new ArgumentException("Logins", nameof(services));
        machine = new ConnectionMachine(services.Logins, services.Passwords);
    }

    public event EventHandler<ConnectionSnapshot>? Changed;

    /// <summary>The diagnostics checks changed. Raised where <see cref="Changed"/> is.</summary>
    public event EventHandler<IReadOnlyList<CheckFinding>>? ChecksChanged;

    public IReadOnlyList<CheckFinding> Checks
    {
        get
        {
            lock (gate)
            {
                return checks.Findings;
            }
        }
    }

    /// <summary>Search suffixes the gateway sent in the current or last session.</summary>
    public IReadOnlyList<string> GatewaySuffixes
    {
        get
        {
            lock (gate)
            {
                return checks.GatewaySuffixes;
            }
        }
    }

    /// <summary>Tunnel counters of the last session, for the status file.</summary>
    public IReadOnlyDictionary<string, int> Counters
    {
        get
        {
            lock (gate)
            {
                return checks.Counters;
            }
        }
    }

    /// <summary>The login shown in the window for this way of signing in.</summary>
    public SavedLogin? Account(bool browserLogin) => logins.Latest(browserLogin ? LoginScope.BrowserMethod : LoginScope.CodeMethod);

    /// <summary>The result of «Проверить HTTPS».</summary>
    public void MarkHttps(CheckHealth health, string text)
    {
        lock (gate)
        {
            checks.MarkHttps(health, text);
        }

        Publish();
    }

    public ConnectionSnapshot Snapshot
    {
        get
        {
            lock (gate)
            {
                return machine.Snapshot;
            }
        }
    }

    /// <summary>Starts one attempt. The task completes once the engine has exited.</summary>
    /// <param name="login">A login typed before connecting, see <see cref="ConnectionMachine.Begin"/>.</param>
    /// <param name="holdOfficialSwitch">Check Point sync, see <see cref="ConnectionMachine.Begin"/>.</param>
    public Task ConnectAsync(EngineStartOptions? options = null, string? login = null, bool holdOfficialSwitch = false)
    {
        Attempt? current = null;
        lock (gate)
        {
            if (attempt is not null)
            {
                return attempt.Completion;
            }

            try
            {
                options ??= new EngineStartOptions();
                current = new Attempt(launcher.Start(options));
                machine.Begin(options.BrowserLogin, login, holdOfficialSwitch);
                checks.Begin();
                attempt = current;
            }
            catch (EngineStartException error)
            {
                machine.StartFailed(error.Code);
            }
        }

        Publish();
        if (current is null)
        {
            return Task.CompletedTask;
        }

        _ = RunAsync(current);
        _ = PumpAsync(current);
        _ = WatchAsync(current);
        return current.Completion;
    }

    /// <summary>Answers the question currently shown.</summary>
    public void Submit(string input, bool remember = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        Current()?.Inbox.Writer.TryWrite(new UserAnswer(input, remember));
    }

    /// <summary>Forgets the saved password of the latest login. Returns the note to show.</summary>
    public string ForgetPassword()
    {
        lock (gate)
        {
            return machine.ForgetPassword();
        }
    }

    /// <summary>Stops the attempt and the engine.</summary>
    public void Disconnect(string reason = UserStopReason)
    {
        if (Current() is not { } current)
        {
            return;
        }

        current.Cancellation.Cancel();
        current.Inbox.Writer.TryWrite(new StopRequested(reason));
    }

    /// <summary>Stops the engine and waits a few seconds for it to exit.</summary>
    public void Dispose()
    {
        var current = Current();
        if (current is null)
        {
            return;
        }

        Disconnect();
        current.Completion.Wait(TimeSpan.FromSeconds(5));
    }

    private Attempt? Current()
    {
        lock (gate)
        {
            return attempt;
        }
    }

    private async Task RunAsync(Attempt current)
    {
        try
        {
            await ProcessAsync(current).ConfigureAwait(false);
        }
        finally
        {
            current.Finish();
        }
    }

    private async Task ProcessAsync(Attempt current)
    {
        await foreach (var command in current.Inbox.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            current.LastActivity = System.Diagnostics.Stopwatch.GetTimestamp();
            if (command is EngineGone gone)
            {
                lock (gate)
                {
                    machine.EngineExited(gone.ExitCode);
                    attempt = null;
                }

                current.Process.Dispose();
                Publish();
                return;
            }

            IReadOnlyList<ConnectionEffect> effects;
            lock (gate)
            {
                effects = command switch
                {
                    FromEngine message => Observe(message.Message),
                    UserAnswer answer => machine.Submit(answer.Input, answer.Remember),
                    // An engine that already reported a failure may still be running: stop it anyway.
                    StopRequested stop => machine.Cancel(stop.Reason) is { Count: > 0 } stopping ? stopping : [StopEngine.Instance],
                    _ => [],
                };
            }

            Publish();
            await ExecuteAsync(current, effects).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// How long a preparation step may stay silent. Every step before the login questions
    /// is bounded in the engine; a step that still makes no progress is a hang, and the
    /// window must say so instead of loading forever. Login questions and the browser
    /// login wait for the user and are not watched.
    /// </summary>
    /// <summary>An attempt with no word from the engine for this long is stopped.</summary>
    public TimeSpan StallLimit { get; internal set; } = TimeSpan.FromMinutes(2);

    private async Task WatchAsync(Attempt current)
    {
        var interval = StallLimit / 8 < TimeSpan.FromSeconds(5) ? StallLimit / 8 : TimeSpan.FromSeconds(5);
        while (!current.Completion.IsCompleted)
        {
            await Task.WhenAny(Task.Delay(interval), current.Completion).ConfigureAwait(false);
            string? step = null;
            lock (gate)
            {
                var snapshot = machine.Snapshot;
                if (attempt == current && snapshot.Phase == ConnectionPhase.Connecting && snapshot.Title != StatusTexts.BrowserTitle
                    && System.Diagnostics.Stopwatch.GetElapsedTime(current.LastActivity) > StallLimit)
                {
                    step = snapshot.Note;
                }
            }

            if (step is not null)
            {
                Disconnect(StatusTexts.Stalled(step, StallLimit));
                // Also when the step that hangs is the app's own work and the queue cannot run.
                current.Process.Terminate();
                return;
            }
        }
    }

    private static async Task PumpAsync(Attempt current)
    {
        try
        {
            await foreach (var message in current.Engine.ReadAsync().ConfigureAwait(false))
            {
                current.Inbox.Writer.TryWrite(new FromEngine(message));
            }
        }
        catch (ProtocolException)
        {
            current.Process.Terminate();
        }
        catch (Exception error) when (error is IOException or ObjectDisposedException)
        {
            current.Process.Terminate();
        }

        var exitCode = await current.Process.Exited.ConfigureAwait(false);
        current.Inbox.Writer.TryWrite(new EngineGone(exitCode));
        current.Inbox.Writer.TryComplete();
    }

    private async Task ExecuteAsync(Attempt current, IReadOnlyList<ConnectionEffect> effects)
    {
        foreach (var effect in effects)
        {
            switch (effect)
            {
                case SendReply reply:
                    await ReplyAsync(current, reply.Value).ConfigureAwait(false);
                    break;
                case CheckOfficialClient check:
                    await ReplyAsync(current, official.IsCompatible(check.CheckPort) ? Replies.Available : Replies.Unavailable).ConfigureAwait(false);
                    break;
                case CloseOfficialClient close:
                    await ReplyAsync(current, await CloseOfficialAsync(current, close.CheckPort).ConfigureAwait(false) ? Replies.Closed : Replies.Failed).ConfigureAwait(false);
                    break;
                case StopEngine:
                    current.Process.Terminate();
                    break;
                case OpenBrowser open:
                    await ReplyAsync(current, browser.Open(open.Address) ?? Replies.Failed).ConfigureAwait(false);
                    break;
                case PlayConnectedSound:
                    sound.PlayConnected();
                    break;
                default:
                    throw new InvalidOperationException(effect.ToString());
            }
        }
    }

    private async Task<bool> CloseOfficialAsync(Attempt current, bool checkPort)
    {
        try
        {
            return await official.CloseIfIdleAsync(checkPort, current.Cancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    private async Task ReplyAsync(Attempt current, string value)
    {
        try
        {
            await current.Engine.ReplyAsync(value, current.Cancellation.Token).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or ObjectDisposedException or OperationCanceledException or ProtocolException)
        {
            lock (gate)
            {
                machine.Cancel(StatusTexts.AttemptEnded);
            }

            current.Process.Terminate();
            Publish();
        }
    }

    /// <summary>Under the gate: the checks see every message the machine sees.</summary>
    private IReadOnlyList<ConnectionEffect> Observe(EngineMessage message)
    {
        var wasConnected = machine.Snapshot.Phase == ConnectionPhase.Connected;
        checks.Observe(message);
        var effects = machine.Apply(message);
        if (wasConnected && machine.Snapshot.Phase == ConnectionPhase.Failed && machine.Snapshot.FailureCode == "TRANSPORT_LOST")
        {
            checks.TunnelLost();
        }

        return effects;
    }

    private void Publish()
    {
        ConnectionSnapshot? snapshot;
        IReadOnlyList<CheckFinding>? findings = null;
        lock (gate)
        {
            snapshot = machine.Snapshot;
            if (snapshot.Equals(published))
            {
                snapshot = null;
            }
            else
            {
                published = snapshot;
            }

            if (checks.Version != publishedChecks)
            {
                publishedChecks = checks.Version;
                findings = checks.Findings;
            }
        }

        Raise(Changed, snapshot);
        Raise(ChecksChanged, findings);
    }

    private void Raise<T>(EventHandler<T>? handler, T? value)
        where T : class
    {
        if (handler is null || value is null)
        {
            return;
        }

        if (events is null)
        {
            handler(this, value);
        }
        else
        {
            events.Post(_ => handler(this, value), null);
        }
    }

    private sealed class Attempt(IEngineProcess process)
    {
        private readonly TaskCompletionSource finished = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public IEngineProcess Process { get; } = process;

        public EngineChannel Engine { get; } = new(process);

        public Channel<Command> Inbox { get; } = Channel.CreateUnbounded<Command>(new UnboundedChannelOptions { SingleReader = true });

        /// <summary>Cancelled on stop. Not disposed: a late <see cref="Disconnect"/> may still cancel it.</summary>
        public CancellationTokenSource Cancellation { get; } = new();

        public Task Completion => finished.Task;

        /// <summary>When the attempt last heard from the engine or the user.</summary>
        public long LastActivity { get; set; } = System.Diagnostics.Stopwatch.GetTimestamp();

        public void Finish() => finished.TrySetResult();
    }

    private abstract record Command
    {
        public sealed override string ToString() => GetType().Name;
    }

    private sealed record FromEngine(EngineMessage Message) : Command;

    private sealed record UserAnswer(string Input, bool Remember) : Command;

    private sealed record StopRequested(string Reason) : Command;

    private sealed record EngineGone(int ExitCode) : Command;
}
