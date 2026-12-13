using Router.Core.Connection;
using Router.Core.Engine;
using Router.Core.Protocol;
using Router.Core.Settings;
using Router.Core.Sites;
using Router.Windows;

namespace Router.App;

/// <summary>
/// The main window, as on macOS: state, note, the Check Point sync screen, the way of
/// signing in, the login, the gateway's question and the actions. It also starts
/// attempts, so the tray menu and the window behave the same.
/// </summary>
internal sealed class MainWindow : Form
{
    // Fixed layout: every row has its own place and size, and the window never changes size.
    // An earlier window sized itself to its contents; on some screens it kept re-measuring
    // itself, stopped painting and left copies of rows behind.
    internal const int Left0 = 22;
    internal const int ContentWidth = 476;
    internal static readonly Size WindowSize = new(Left0 * 2 + ContentWidth, 540);
    private const int NoteHeight = 80;
    private const int SyncNoteHeight = 150;
    private const string Project = "https://github.com/GeoKhv/corporate-vpn-router";
    private static readonly Color Green = Color.FromArgb(46, 160, 67);
    private static readonly Color Warning = Color.FromArgb(196, 98, 0);

    private readonly ConnectionController controller;
    private readonly AppSettings settings;
    private readonly CheckPointSync sync;
    private readonly string sitesPath;
    private readonly StateDot dot = new() { Location = new Point(Left0, 22) };
    private readonly Label title = Fixed(46, 14, ContentWidth - 24, 34, new Font("Segoe UI", 15f, FontStyle.Bold));
    private readonly Label activity = Fixed(Left0, 52, ContentWidth, 22, new Font("Segoe UI", 9.5f));
    private readonly Label note = Fixed(Left0, 78, ContentWidth, NoteHeight);
    private readonly Panel methodRow = Box(162, 28);
    private readonly RadioButton codeMethod = new() { Text = "Код + пароль", Bounds = new Rectangle(0, 2, 160, 24) };
    private readonly RadioButton browserMethod = new() { Text = "Ключ доступа в браузере", Bounds = new Rectangle(170, 2, 280, 24) };
    private readonly Panel accountRow = Box(194, 32);
    private readonly Label account = Fixed(0, 0, 212, 30);
    private readonly Button edit = Button0("Изменить", 216, 0, 100, 30);
    private readonly Button forget = Button0("Забыть пароль", 322, 0, 154, 30);
    private readonly Panel loginForm = Box(194, 32);
    private readonly TextBox loginDraft = new() { Bounds = new Rectangle(70, 1, 300, 28), PlaceholderText = "Рабочий логин", Font = new Font("Segoe UI", 11f) };
    private readonly Panel promptBox = Box(232, 206);
    private readonly Label promptTitle = Fixed(0, 0, ContentWidth, 42, new Font("Segoe UI", 10f, FontStyle.Bold));
    private readonly Label promptDetail = Fixed(0, 44, ContentWidth, 64);
    private readonly TextBox input = new() { Bounds = new Rectangle(0, 84, 300, 28), Font = new Font("Segoe UI", 11f) };
    private readonly CheckBox remember = new() { Text = "Сохранить пароль в диспетчере учётных данных Windows", Bounds = new Rectangle(0, 116, ContentWidth, 22) };
    private readonly Button submit = Button0("Продолжить", 0, 140, 150, 32);
    private readonly Button useCode = Button0("Войти с кодом и паролем", Left0, 232, 230, 30);
    private readonly Panel syncActions = Box(446, 36);
    private readonly Button syncOpen = Button0("Открыть Check Point", 0, 0, 200, 34);
    private readonly Button syncContinue = Button0("Продолжить", 0, 0, 200, 34);
    private readonly Panel mainActions = Box(446, 36);
    private readonly Button primary = Button0("Подключить", 0, 0, 226, 34);
    private readonly System.Windows.Forms.Timer syncTimer = new() { Interval = 3000 };
    private readonly System.Windows.Forms.Timer clock = new() { Interval = 1000 };
    private DateTime attemptStarted;
    private DateTime lastEvent;
    private ConnectionSnapshot snapshot;
    private PromptRequest? shownPrompt;
    private bool editingLogin;
    private string? localNote;
    private string? syncState;
    private string? syncNotice;
    private string? syncFailure;
    private DateTime syncRetryAt = DateTime.MinValue;
    private bool syncChecking;
    private bool syncPaused;
    private bool syncBinding;
    private int syncEpoch;

    public MainWindow(ConnectionController controller, AppSettings settings, CheckPointSync sync, string sitesPath)
    {
        this.controller = controller;
        this.settings = settings;
        this.sync = sync;
        this.sitesPath = sitesPath;
        snapshot = controller.Snapshot;

        Text = "Corporate VPN Router";
        Icon = TrayIcons.Application();
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.None;
        Font = new Font("Segoe UI", 10f);
        ClientSize = WindowSize;
        DoubleBuffered = true;

        syncContinue.BackColor = Green;
        syncContinue.ForeColor = Color.White;
        syncOpen.Click += (_, _) => OpenCheckPoint();
        syncContinue.Click += (_, _) => SyncProceed();
        var syncCancel = Button0("Отменить", 208, 0, 130, 34);
        syncCancel.Click += (_, _) => CancelSync();
        syncActions.Controls.AddRange([syncOpen, syncContinue, syncCancel]);

        (settings.LastSuccessfulMethod == Router.Core.Logins.LoginScope.BrowserMethod ? browserMethod : codeMethod).Checked = true;
        codeMethod.CheckedChanged += (_, _) => ChangeMethod();
        methodRow.Controls.AddRange([codeMethod, browserMethod]);

        edit.Click += (_, _) => ChangeLogin();
        forget.Click += (_, _) => ForgetPassword();
        account.TextAlign = ContentAlignment.MiddleLeft;
        accountRow.Controls.AddRange([account, edit, forget]);

        var loginLabel = Fixed(0, 0, 66, 30);
        loginLabel.Text = "Логин";
        loginLabel.TextAlign = ContentAlignment.MiddleLeft;
        loginForm.Controls.AddRange([loginLabel, loginDraft]);
        loginDraft.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                Toggle();
            }
        };

        // One «Отменить вход»: the main button below does it for every step.
        submit.Click += (_, _) => Answer();
        promptBox.Controls.AddRange([promptTitle, promptDetail, input, remember, submit]);
        input.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                Answer();
            }
        };

        useCode.Click += (_, _) => FallbackToCode();
        primary.Click += (_, _) => Toggle();
        var access = Button0("Доступы…", 234, 0, 116, 34);
        access.Click += (_, _) => AccessRequested?.Invoke(this, EventArgs.Empty);
        var diagnose = Button0("Диагностика…", 358, 0, 118, 34);
        diagnose.Click += (_, _) => DiagnosticsRequested?.Invoke(this, EventArgs.Empty);
        mainActions.Controls.AddRange([primary, access, diagnose]);

        Controls.AddRange([dot, title, activity, note, methodRow, accountRow, loginForm, promptBox, useCode, syncActions, mainActions]);
        AddFooter();

        clock.Tick += (_, _) => ShowActivity();
        clock.Start();
        syncTimer.Tick += (_, _) =>
        {
            syncTimer.Stop();
            CheckCheckPoint();
        };
        VisibleChanged += (_, _) =>
        {
            if (Visible)
            {
                syncPaused = false;
                CheckCheckPoint();
            }
        };
        Render(snapshot);
    }

    public event EventHandler? AccessRequested;

    public event EventHandler? DiagnosticsRequested;

    private bool BrowserMode => browserMethod.Checked;

    private bool AttemptRunning => snapshot.Phase is ConnectionPhase.Connecting or ConnectionPhase.AwaitingInput or ConnectionPhase.Connected or ConnectionPhase.Stopping;

    public void ShowAndActivate()
    {
        Show();
        if (WindowState == FormWindowState.Minimized)
        {
            WindowState = FormWindowState.Normal;
        }

        // Started from Setup's «Запустить», from Explorer or opened again: Windows may keep a
        // new window behind the one in front. Raised above it once, then an ordinary window.
        TopMost = true;
        TopMost = false;
        Activate();
        BringToFront();
    }

    /// <summary>«Подключить» from the window or the menu.</summary>
    public void Connect()
    {
        if (AttemptRunning)
        {
            return;
        }

        if (!syncBinding)
        {
            PauseSync();
        }

        WorkProfile profile;
        try
        {
            profile = WorkProfile.Load(sitesPath);
        }
        catch (Exception error) when (error is FormatException or IOException or UnauthorizedAccessException)
        {
            profile = new WorkProfile();
        }

        if (profile.Sites.Count == 0)
        {
            Say("Откройте «Доступы…» и добавьте адреса.");
            ShowAndActivate();
            return;
        }

        string? login = null;
        if (!BrowserMode && !syncBinding && (controller.Account(browserLogin: false) is null || editingLogin))
        {
            login = loginDraft.Text.Trim();
            if (login.Length == 0)
            {
                Say("Введите рабочий логин.");
                ShowAndActivate();
                loginDraft.Focus();
                return;
            }
        }

        localNote = null;
        _ = controller.ConnectAsync(new EngineStartOptions(BrowserMode), login, holdOfficialSwitch: syncBinding);
    }

    /// <summary>The primary button: connect, cancel the login or close the tunnel.</summary>
    public void Toggle()
    {
        if (snapshot.Phase == ConnectionPhase.Stopping)
        {
            return;
        }

        if (!AttemptRunning)
        {
            Connect();
        }
        else
        {
            controller.Disconnect(snapshot.Phase == ConnectionPhase.Connected ? "Сеанс завершён." : "Вход отменён.");
        }
    }

    /// <summary>The clock for the activity line; tests move it.</summary>
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal Func<DateTime> Now { get; set; } = () => DateTime.UtcNow;

    /// <summary>The line under the title: how long the attempt runs and when the engine last said something.</summary>
    internal string ActivityText => activity.Text;

    internal bool ActivityWarns => activity.ForeColor == Warning;

    public void Render(ConnectionSnapshot current)
    {
        ArgumentNullException.ThrowIfNull(current);
        if (InvokeRequired)
        {
            BeginInvoke(() => Render(current));
            return;
        }

        var previous = snapshot;
        snapshot = current;
        var now = Now();
        if (current.Phase != previous.Phase && (previous.Phase is ConnectionPhase.Idle or ConnectionPhase.Failed || current.Phase == ConnectionPhase.Connected))
        {
            attemptStarted = now;
        }

        lastEvent = now;
        if (current.Phase == ConnectionPhase.Connected && previous.Phase != ConnectionPhase.Connected)
        {
            settings.LastSuccessfulMethod = BrowserMode ? Router.Core.Logins.LoginScope.BrowserMethod : Router.Core.Logins.LoginScope.CodeMethod;
            editingLogin = false;
            loginDraft.Clear();
        }

        if (current.Phase is ConnectionPhase.Connecting && previous.Phase is ConnectionPhase.Idle or ConnectionPhase.Failed)
        {
            localNote = null;
        }

        if (syncBinding && !AttemptRunning && previous.Phase != current.Phase)
        {
            BindingFailed();
        }

        Refresh2();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            if (!syncBinding)
            {
                PauseSync();
            }

            return;
        }

        base.OnFormClosing(e);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            syncTimer.Dispose();
            clock.Dispose();
        }

        base.Dispose(disposing);
    }

    /// <summary>Text in a fixed box: long text wraps inside it and ends with «…» instead of moving anything.</summary>
    private static Label Fixed(int x, int y, int width, int height, Font? font = null) => new()
    {
        AutoSize = false,
        AutoEllipsis = true,
        Bounds = new Rectangle(x, y, width, height),
        Font = font ?? new Font("Segoe UI", 10f),
        Margin = Padding.Empty,
    };

    private static Panel Box(int y, int height) => new() { Bounds = new Rectangle(Left0, y, ContentWidth, height), Margin = Padding.Empty };

    private static Button Button0(string text, int x, int y, int width, int height) => new() { Text = text, AutoSize = false, Bounds = new Rectangle(x, y, width, height), AutoEllipsis = true };

    private void AddFooter()
    {
        var small = new Font("Segoe UI", 8f);
        var motto = Fixed(Left0, 496, ContentWidth, 18, small);
        motto.Text = "Trust me, I'm an engineer.";
        motto.ForeColor = SystemColors.GrayText;
        var author = new Label { Text = "Made by @geokhv ·", AutoSize = true, Font = small, ForeColor = SystemColors.GrayText, Location = new Point(Left0, 514) };
        var github = new LinkLabel { Text = "GitHub", AutoSize = true, Font = small, Location = new Point(Left0 + 110, 514) };
        github.LinkClicked += (_, _) => Browser.Open(Project);
        var version = new Label { Text = "· v" + Application.ProductVersion.Split('+')[0], AutoSize = true, Font = small, ForeColor = SystemColors.GrayText, Location = new Point(Left0 + 160, 514) };
        Controls.AddRange([motto, author, github, version]);

        // Single-line labels size themselves once; nothing else depends on their size.
        github.Left = author.Right;
        version.Left = github.Right;
    }

    private void Say(string text)
    {
        localNote = text;
        Refresh2();
    }

    private void ChangeMethod()
    {
        editingLogin = false;
        loginDraft.Clear();
        localNote = null;
        Refresh2();
    }

    private void ChangeLogin()
    {
        if (BrowserMode)
        {
            Say("При следующем входе выберите другой ключ или аккаунт на странице провайдера.");
            return;
        }

        editingLogin = true;
        loginDraft.Text = controller.Account(browserLogin: false)?.Username ?? string.Empty;
        Say("Измените логин. Новый логин сохранится после успешного входа.");
        if (!AttemptRunning)
        {
            loginDraft.Focus();
            loginDraft.SelectAll();
        }
    }

    private void ForgetPassword()
    {
        if (AttemptRunning || BrowserMode)
        {
            return;
        }

        Say(controller.ForgetPassword());
    }

    private void FallbackToCode()
    {
        if (AttemptRunning)
        {
            return;
        }

        codeMethod.Checked = true;
        Connect();
    }

    private void Answer()
    {
        if (shownPrompt is null)
        {
            return;
        }

        var text = input.Text;
        var save = remember.Visible && remember.Checked;
        input.Clear();
        remember.Checked = false;
        controller.Submit(text, save);
    }

    // ---- Check Point sync, as CheckpointSync.swift ----

    private void CheckCheckPoint()
    {
        if (!Visible || syncPaused || syncChecking || AttemptRunning || syncBinding)
        {
            return;
        }

        var epoch = ++syncEpoch;
        syncChecking = true;
        _ = PollAsync(epoch);
    }

    private async Task PollAsync(int epoch)
    {
        var status = await sync.CheckAsync().ConfigureAwait(true);
        if (epoch != syncEpoch || syncPaused || !syncChecking)
        {
            return;
        }

        syncChecking = false;
        if (!Visible)
        {
            return;
        }

        ApplySync(status);
    }

    private void ApplySync(SyncStatus status)
    {
        if (syncPaused || AttemptRunning || syncBinding)
        {
            return;
        }

        syncEpoch++;
        if (status.State is not ("ready" or "sign_in" or "connected" or "missing" or "attention"))
        {
            syncState = null;
            syncNotice = "Не удалось запустить проверку Check Point. Откройте «Диагностика» или повторите вход кнопкой «Подключить».";
            Refresh2();
            return;
        }

        syncNotice = StatusTexts.CheckPointNotice(status.State, status.Code);
        // After a failed attempt the next one waits a little instead of looping.
        if (status.State == "connected" && DateTime.Now >= syncRetryAt)
        {
            StartBinding();
            return;
        }

        syncState = status.State is "sign_in" or "connected" ? "sign_in" : null;
        if (syncState is null)
        {
            syncFailure = null;
            syncRetryAt = DateTime.MinValue;
        }

        Refresh2();
        if (syncState == "sign_in")
        {
            syncTimer.Start();
        }
    }

    private void StartBinding()
    {
        if (syncPaused || AttemptRunning || syncBinding)
        {
            return;
        }

        syncEpoch++;
        syncState = "binding";
        syncBinding = true;
        Connect();
        if (!AttemptRunning)
        {
            BindingFailed();
        }
        else
        {
            Refresh2();
        }
    }

    private void BindingFailed()
    {
        if (syncPaused || syncState != "binding")
        {
            return;
        }

        syncBinding = false;
        syncState = "sign_in";
        syncFailure = (localNote ?? snapshot.Note).Trim();
        syncRetryAt = DateTime.Now.AddSeconds(15);
        Refresh2();
        syncTimer.Start();
    }

    private void PauseSync()
    {
        syncEpoch++;
        syncChecking = false;
        syncTimer.Stop();
        syncPaused = true;
        syncBinding = false;
        syncState = null;
        syncFailure = null;
        syncRetryAt = DateTime.MinValue;
        syncNotice = null;
    }

    private void CancelSync()
    {
        var active = syncBinding && AttemptRunning;
        PauseSync();
        if (active)
        {
            controller.Disconnect("Синхронизация отменена.");
        }
        else
        {
            Say("Синхронизация отменена. Чтобы войти, нажмите «Подключить».");
        }
    }

    private void SyncProceed()
    {
        if (shownPrompt?.Kind != RequestKind.SwitchOfficial)
        {
            return;
        }

        PauseSync();
        controller.Submit(string.Empty);
    }

    private async void OpenCheckPoint()
    {
        // The signature check runs PowerShell; never on the window's thread.
        syncOpen.Enabled = false;
        var opened = await Task.Run(CheckPointSync.OpenCheckPoint).ConfigureAwait(true);
        syncOpen.Enabled = true;
        if (!opened)
        {
            Say("Не удалось открыть Check Point. Откройте его из меню «Пуск».");
        }
    }

    private string SyncMessage()
    {
        const string Intro = "Router ещё не знает шлюз вашего сайта. Откройте Check Point и войдите в него как обычно. Router запомнит шлюз, это нужно сделать один раз.";
        return syncState switch
        {
            "sign_in" => Intro + "\nЖдём входа в Check Point…" + (syncFailure is { Length: > 0 } failure ? "\nНе удалось запомнить шлюз: " + failure + " Router попробует ещё раз сам." : string.Empty),
            "binding" => "Check Point подключён. Router собирает данные шлюза…" + (snapshot.Note.Trim() is { Length: > 0 } step ? "\n" + step : string.Empty),
            _ => string.Empty,
        };
    }

    // ---- Drawing ----

    private void Refresh2()
    {
        var prompt = snapshot.Prompt;
        var holding = prompt?.Kind == RequestKind.SwitchOfficial;
        var syncing = syncState is "sign_in" or "binding" || holding;
        var fresh = !Equals(prompt, shownPrompt);
        shownPrompt = prompt;

        dot.Phase = snapshot.Phase;
        Set(title, syncing ? StatusTexts.SyncTitle : snapshot.Title);
        Set(note, holding ? StatusTexts.SyncDone
            : syncing ? SyncMessage()
            : localNote ?? (!AttemptRunning && snapshot.Phase != ConnectionPhase.Failed && syncNotice is not null ? syncNotice : snapshot.Note));
        var noteHeight = syncing ? SyncNoteHeight : NoteHeight;
        if (note.Height != noteHeight)
        {
            note.Height = noteHeight;
        }

        var idle = !AttemptRunning;
        var who = controller.Account(BrowserMode);
        var enterLogin = !BrowserMode && idle && (who is null || editingLogin);
        Set(account, "Пользователь · " + (who?.Username ?? (BrowserMode ? "выбирается в браузере" : "ожидает проверки шлюза")));
        edit.Visible = who is not null && !enterLogin;
        edit.Enabled = idle || snapshot.Phase == ConnectionPhase.Connected;
        forget.Visible = !BrowserMode && who is not null && !enterLogin && idle;
        var accountWidth = edit.Visible ? edit.Left - 4 : ContentWidth;
        if (account.Width != accountWidth)
        {
            account.Width = accountWidth;
        }

        codeMethod.Enabled = browserMethod.Enabled = idle;
        methodRow.Visible = !syncing;
        accountRow.Visible = !syncing && !enterLogin;
        loginForm.Visible = !syncing && enterLogin;

        promptBox.Visible = prompt is not null && !holding;
        Set(promptTitle, prompt?.Title ?? string.Empty);
        promptDetail.Visible = !string.IsNullOrEmpty(prompt?.Detail);
        Set(promptDetail, prompt?.Detail ?? string.Empty);
        input.Visible = prompt is { Input: not InputMode.None };
        input.UseSystemPasswordChar = prompt?.Input == InputMode.Secret;
        input.PlaceholderText = prompt?.Placeholder ?? string.Empty;
        remember.Visible = prompt is { CanRemember: true };

        // Inside the question box each part goes right under the one before, at places fixed by
        // what is shown; nothing here measures text, so nothing can grow.
        var y = promptDetail.Visible ? promptDetail.Bottom + 4 : promptTitle.Bottom + 6;
        Place(input, input.Visible, ref y, 6);
        Place(remember, remember.Visible, ref y, 4);
        Place(submit, true, ref y, 0);
        Set(submit, prompt?.SubmitLabel ?? "Продолжить");
        if (fresh)
        {
            input.Clear();
            remember.Checked = false;
        }

        syncActions.Visible = syncing;
        syncOpen.Visible = syncState == "sign_in" && !holding;
        syncContinue.Visible = holding;
        useCode.Visible = !syncing && BrowserMode && idle;
        mainActions.Visible = !syncing;
        primary.Enabled = snapshot.Phase != ConnectionPhase.Stopping;
        Set(primary, snapshot.Phase switch
        {
            ConnectionPhase.Connected => "Отключить рабочий туннель",
            ConnectionPhase.Connecting or ConnectionPhase.AwaitingInput => "Отменить вход",
            ConnectionPhase.Stopping => "Отключение…",
            _ => "Подключить",
        });
        var green = primary.Text == "Подключить" && primary.Enabled;
        primary.BackColor = green ? Green : SystemColors.Control;
        primary.ForeColor = green ? Color.White : SystemColors.ControlText;
        primary.UseVisualStyleBackColor = !green;

        ShowActivity();

        // The gateway asks seconds after «Подключить»; the window may be hidden by then.
        if (prompt is not null && fresh)
        {
            ShowAndActivate();
            (holding ? syncContinue : input.Visible ? input : (Control)submit).Focus();
        }
    }

    private static void Place(Control control, bool shown, ref int y, int gap)
    {
        if (!shown)
        {
            return;
        }

        if (control.Top != y)
        {
            control.Top = y;
        }

        y = control.Bottom + gap;
    }

    private static void Set(Control control, string text)
    {
        if (control.Text != text)
        {
            control.Text = text;
        }
    }

    /// <summary>
    /// Shows that Router is alive and how long it waits. The line counts every second, so a
    /// frozen count means a frozen window; a silent gateway turns the line orange.
    /// </summary>
    internal void ShowActivity()
    {
        var now = Now();
        var running = now - attemptStarted;
        var quiet = now - lastEvent;
        var limit = controller.StallLimit;
        var (text, warns) = snapshot.Phase switch
        {
            ConnectionPhase.Connecting when quiet >= TimeSpan.FromSeconds(20) =>
                ($"Шлюз не отвечает {Clock(quiet)}. Router остановит попытку сам через {Clock(limit - quiet)}.", true),
            ConnectionPhase.Connecting => ($"Идёт подключение · {Clock(running)}. Router работает.", false),
            ConnectionPhase.AwaitingInput => ($"Шлюз ждёт вашего ответа · {Clock(running)}", false),
            ConnectionPhase.Connected => ($"Туннель работает · {Clock(running)}", false),
            ConnectionPhase.Stopping => ("Отключение…", false),
            _ => (string.Empty, false),
        };
        Set(activity, text);
        var color = warns ? Warning : SystemColors.GrayText;
        if (activity.ForeColor != color)
        {
            activity.ForeColor = color;
        }
    }

    private static string Clock(TimeSpan span)
    {
        var seconds = Math.Max(0, (int)span.TotalSeconds);
        return $"{seconds / 60}:{seconds % 60:00}";
    }

    /// <summary>The coloured state dot left of the title.</summary>
    private sealed class StateDot : Control
    {
        private ConnectionPhase phase;

        public StateDot()
        {
            Size = new Size(18, 18);
            Margin = new Padding(0, 9, 0, 0);
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
        }

        [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
        public ConnectionPhase Phase
        {
            get => phase;
            set
            {
                if (phase != value)
                {
                    phase = value;
                    Invalidate();
                }
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            ArgumentNullException.ThrowIfNull(e);
            e.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            using var fill = new SolidBrush(TrayIcons.ColorOf(phase));
            e.Graphics.FillEllipse(fill, 1, 1, Width - 3, Height - 3);
        }
    }
}
