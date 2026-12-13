using Router.Core.Logins;
using Router.Core.Passwords;
using Router.Core.Protocol;

namespace Router.Core.Connection;

/// <summary>
/// State of one login attempt. Synchronous and free of I/O except the login book,
/// so every rule is testable on any OS. Each input returns the work to do next.
/// Not thread-safe: <see cref="ConnectionController"/> serializes calls.
/// </summary>
public sealed class ConnectionMachine
{
    private readonly ILoginBook logins;
    private readonly IPasswordStore passwords;
    private bool running;
    private bool browser;
    private string transport = string.Empty;
    private string? passwordUser;
    private PasswordAttempt? attempt;
    private EngineRequest? pending;
    private LoginScope? scope;
    private string? pendingLogin;
    private string? loginDraft;
    private bool holdSwitch;

    public ConnectionMachine(ILoginBook logins, IPasswordStore passwords)
    {
        ArgumentNullException.ThrowIfNull(logins);
        ArgumentNullException.ThrowIfNull(passwords);
        this.logins = logins;
        this.passwords = passwords;
        Snapshot = new(ConnectionPhase.Idle, StatusTexts.Disconnected, string.Empty, CanConnect: true);
    }

    public ConnectionSnapshot Snapshot { get; private set; }

    private bool Live => Snapshot.Phase is ConnectionPhase.Connecting or ConnectionPhase.AwaitingInput or ConnectionPhase.Connected;

    /// <summary>The engine has been started for a new attempt.</summary>
    /// <param name="browserLogin">The attempt signs in through the browser (SAML) instead of a code and password.</param>
    /// <param name="login">A login typed in the window before connecting: answers the login question in place of the saved one.</param>
    /// <param name="holdOfficialSwitch">Check Point sync: once the gateway is bound, wait for «Продолжить» before switching Check Point off.</param>
    public void Begin(bool browserLogin = false, string? login = null, bool holdOfficialSwitch = false)
    {
        if (running)
        {
            throw new InvalidOperationException("ATTEMPT_ALREADY_RUNNING");
        }

        running = true;
        browser = browserLogin;
        pending = null;
        scope = null;
        pendingLogin = null;
        loginDraft = string.IsNullOrWhiteSpace(login) || browserLogin ? null : login.Trim();
        holdSwitch = holdOfficialSwitch;
        transport = string.Empty;
        EndPasswordAttempt();
        Set(ConnectionPhase.Connecting, StatusTexts.Connecting, StatusTexts.StartNote);
    }

    /// <summary>The engine could not be started.</summary>
    public void StartFailed(string code)
    {
        running = false;
        Set(ConnectionPhase.Failed, StatusTexts.StartError, StatusTexts.StartFailed, failureCode: code);
    }

    public IReadOnlyList<ConnectionEffect> Apply(EngineMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (!Live)
        {
            return [];
        }

        return message switch
        {
            EngineRequest request => OnRequest(request),
            StageMessage stage => OnStage(stage),
            IdentityMessage identity => OnIdentity(identity),
            _ => [],
        };
    }

    /// <summary>The user answered the shown question.</summary>
    /// <param name="remember">The user asked to save this password after the gateway accepts it.</param>
    public IReadOnlyList<ConnectionEffect> Submit(string input, bool remember = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (pending is null || !Live)
        {
            return [];
        }

        string value;
        switch (pending.Kind)
        {
            case RequestKind.Username:
                value = input.Trim();
                if (value.Length == 0)
                {
                    return [];
                }

                pendingLogin = value;
                BeginPasswordAttempt(value);
                break;
            case RequestKind.Trust:
                value = Replies.Accept;
                break;
            case RequestKind.SwitchOfficial:
                value = Replies.Accept;
                Set(ConnectionPhase.Connecting, StatusTexts.SwitchingTitle, StatusTexts.SwitchingNote);
                pending = null;
                return [new SendReply(value)];
            default:
                value = input;
                if (remember && pending.Kind == RequestKind.Secret)
                {
                    attempt?.Typed(input);
                }

                break;
        }

        pending = null;
        Set(ConnectionPhase.Connecting, Snapshot.Title, StatusTexts.AnswerSent);
        return [new SendReply(value)];
    }

    /// <summary>The user or the controller stops the attempt.</summary>
    public IReadOnlyList<ConnectionEffect> Cancel(string reason)
    {
        ArgumentNullException.ThrowIfNull(reason);
        if (!Live)
        {
            return [];
        }

        pending = null;
        pendingLogin = null;
        EndPasswordAttempt();
        Set(ConnectionPhase.Stopping, StatusTexts.Stopping, reason);
        return [StopEngine.Instance];
    }

    public void EngineExited(int exitCode)
    {
        running = false;
        pending = null;
        pendingLogin = null;
        EndPasswordAttempt();
        switch (Snapshot.Phase)
        {
            case ConnectionPhase.Stopping:
                Set(ConnectionPhase.Idle, StatusTexts.Disconnected, Snapshot.Note);
                break;
            case ConnectionPhase.Failed or ConnectionPhase.Idle:
                Set(Snapshot.Phase, Snapshot.Title, Snapshot.Note, failureCode: Snapshot.FailureCode);
                break;
            default:
                Set(ConnectionPhase.Failed, StatusTexts.Error, StatusTexts.UnexpectedExit(exitCode), failureCode: "ENGINE_EXIT");
                break;
        }
    }

    private IReadOnlyList<ConnectionEffect> OnRequest(EngineRequest request)
    {
        switch (request.Kind)
        {
            case RequestKind.CheckOfficialGui:
                return [new CheckOfficialClient(request.Flag("check_port") ?? true)];
            case RequestKind.CloseOfficialGui:
                return [new CloseOfficialClient(request.Flag("check_port") ?? true)];
            case RequestKind.SwitchOfficial when holdSwitch:
                // The gateway is bound by now: say so on the sync screen, then hand over.
                holdSwitch = false;
                pending = request;
                Set(ConnectionPhase.AwaitingInput, StatusTexts.SyncTitle, StatusTexts.SyncDone,
                    new PromptRequest(request.Kind, StatusTexts.SyncDone, null, null, InputMode.None, "Продолжить"));
                return [];
            case RequestKind.SwitchOfficial:
                Set(ConnectionPhase.Connecting, StatusTexts.SwitchingTitle, StatusTexts.SwitchingNote);
                return [new SendReply(Replies.Accept)];
            case RequestKind.Browser:
                return OnBrowser(request);
            case RequestKind.Unknown:
                return Cancel(StatusTexts.UnknownRequest);
            case RequestKind.Username:
                return OnUsername(request);
            case RequestKind.Secret or RequestKind.Challenge:
                return OnSecret(request);
            default:
                return Ask(request);
        }
    }

    private IReadOnlyList<ConnectionEffect> OnUsername(EngineRequest request)
    {
        if (request.Text("site") is not { } site || request.Text("pin") is not { } pin || request.Text("realm") is not { } realm)
        {
            return Cancel(StatusTexts.MissingProfile);
        }

        scope = new LoginScope(site, pin, realm);
        transport = request.Text("transport") ?? string.Empty;
        if (loginDraft is { } typed)
        {
            // Kept until the gateway accepts it; the login it replaces loses its saved password then.
            loginDraft = null;
            pendingLogin = typed;
            BeginPasswordAttempt(typed);
            return [new SendReply(typed)];
        }

        if (logins.Find(scope) is { } saved)
        {
            pendingLogin = saved;
            BeginPasswordAttempt(saved);
            return [new SendReply(saved)];
        }

        return Ask(request);
    }

    private IReadOnlyList<ConnectionEffect> OnBrowser(EngineRequest request)
    {
        if (!browser)
        {
            return Cancel(StatusTexts.BrowserUnsupported);
        }

        if (!Uri.TryCreate(request.Text("url"), UriKind.Absolute, out var address) || address.Scheme != Uri.UriSchemeHttps)
        {
            return Cancel(StatusTexts.BrowserAddressRefused);
        }

        Set(ConnectionPhase.Connecting, StatusTexts.BrowserTitle, StatusTexts.BrowserNote);
        return [new OpenBrowser(address)];
    }

    /// <summary>After a browser sign-in the engine reports the account the gateway accepted.</summary>
    private IReadOnlyList<ConnectionEffect> OnIdentity(IdentityMessage message)
    {
        if (!browser || message.Text("site") is not { } site || message.Text("pin") is not { } pin || message.Text("realm") is not { } realm)
        {
            return [];
        }

        try
        {
            logins.Remember(new LoginScope(site, pin, realm, LoginScope.BrowserMethod), message.Identity);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException)
        {
            Set(Snapshot.Phase, Snapshot.Title, StatusTexts.LoginNotSaved, Snapshot.Prompt);
        }

        return [];
    }

    private IReadOnlyList<ConnectionEffect> OnSecret(EngineRequest request)
    {
        if (attempt is null || scope is null || passwordUser is null)
        {
            return Ask(request);
        }

        var current = scope;
        var user = passwordUser;
        var value = attempt.Question(
            request.Prompt,
            request.Kind == RequestKind.Secret,
            request.Text("factor"),
            () => passwords.IsBlocked(current, user) ? null : passwords.Read(current, user));
        if (value is not null)
        {
            Set(ConnectionPhase.Connecting, Snapshot.Title, StatusTexts.SavedPasswordSent);
            return [new SendReply(value)];
        }

        // The saved password was sent and the gateway asks again: it is not trusted any more.
        if (attempt.SentSaved && (attempt.Retrying || attempt.LastKind != SecretKind.Code))
        {
            Discard(current, user);
        }

        return Ask(request);
    }

    private IReadOnlyList<ConnectionEffect> Ask(EngineRequest request)
    {
        pending = request;
        var prompt = Prompts.For(request);
        if (request.Kind == RequestKind.Secret && attempt is { CanRemember: true })
        {
            prompt = prompt with { CanRemember = true };
        }

        Set(ConnectionPhase.AwaitingInput, StatusTexts.AwaitingLogin, Prompts.NoteFor(request.Kind) ?? (Snapshot.Note is StatusTexts.TrustNote or StatusTexts.OtherCaNote ? string.Empty : Snapshot.Note), prompt);
        return [];
    }

    /// <summary>The user asked to forget the saved password of the latest login.</summary>
    public string ForgetPassword()
    {
        if (running)
        {
            return Snapshot.Note;
        }

        if (logins.Latest(LoginScope.CodeMethod) is not { } latest)
        {
            return StatusTexts.NoSavedAccount;
        }

        return Discard(latest.Scope, latest.Username) ? StatusTexts.PasswordForgotten : StatusTexts.PasswordForgetFailed;
    }

    /// <summary>Blocks autofill first, so a failed removal still never sends the password again.</summary>
    private bool Discard(LoginScope where, string user)
    {
        passwords.SetBlocked(where, user, blocked: true);
        return passwords.Remove(where, user);
    }

    private void BeginPasswordAttempt(string user)
    {
        passwordUser = user;
        attempt = new PasswordAttempt(transport);
    }

    private void EndPasswordAttempt()
    {
        passwordUser = null;
        attempt = null;
    }

    private IReadOnlyList<ConnectionEffect> OnStage(StageMessage message)
    {
        var note = StatusTexts.StageNotes.GetValueOrDefault(message.Stage);
        switch (message.Stage)
        {
            case "gateway_verified":
                Set(ConnectionPhase.Connecting, StatusTexts.AwaitingLogin, note!);
                return [];
            case "authenticated":
                var problem = RememberLogin();
                problem = RememberPassword() ?? problem;
                Set(ConnectionPhase.Connecting, StatusTexts.OpeningTunnel, problem ?? note!);
                return [];
            case "connected":
                Set(ConnectionPhase.Connected, StatusTexts.Connected, StatusTexts.ConnectedNote);
                return [PlayConnectedSound.Instance];
            case "failed":
                var code = message.Text("code") ?? "UNKNOWN";
                pending = null;
                if (code == "AUTHENTICATION_REJECTED" && attempt is { SentSaved: true } tried && tried.LastKind != SecretKind.Code
                    && scope is not null && passwordUser is not null)
                {
                    Discard(scope, passwordUser);
                }

                EndPasswordAttempt();
                Set(ConnectionPhase.Failed, StatusTexts.Error, StatusTexts.Failure(code, message.Integer("server_code"), message.Strings("server_words")), failureCode: code);
                return [];
            case "transport_lost" or "server_disconnect" or "dataplane_closed":
                if (Snapshot.Phase == ConnectionPhase.Connected)
                {
                    Set(ConnectionPhase.Failed, StatusTexts.Error, StatusTexts.TunnelClosed, failureCode: "TRANSPORT_LOST");
                }

                return [];
            default:
                if (note is not null)
                {
                    Set(Snapshot.Phase, Snapshot.Title, note, Snapshot.Prompt);
                }

                return [];
        }
    }

    /// <summary>Saves the login the gateway has just accepted. Returns a note if that failed.</summary>
    private string? RememberLogin()
    {
        if (scope is null || pendingLogin is null)
        {
            return null;
        }

        try
        {
            var previous = logins.Find(scope);
            logins.Remember(scope, pendingLogin);
            if (previous is not null && previous != pendingLogin)
            {
                passwords.Remove(scope, previous);
            }

            return null;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return StatusTexts.LoginNotSaved;
        }
        finally
        {
            pendingLogin = null;
        }
    }

    /// <summary>Saves the password the user typed and asked to remember. Returns a note if that failed.</summary>
    private string? RememberPassword()
    {
        var saved = attempt?.PasswordToStore;
        var where = scope;
        var user = passwordUser;
        EndPasswordAttempt();
        if (saved is null || where is null || user is null)
        {
            return null;
        }

        if (!passwords.Save(where, user, saved))
        {
            return StatusTexts.PasswordNotSaved;
        }

        passwords.SetBlocked(where, user, blocked: false);
        return null;
    }

    private void Set(ConnectionPhase phase, string title, string note, PromptRequest? prompt = null, string? failureCode = null) =>
        Snapshot = new(phase, title, note, !running && phase is ConnectionPhase.Idle or ConnectionPhase.Failed, prompt, failureCode);
}
