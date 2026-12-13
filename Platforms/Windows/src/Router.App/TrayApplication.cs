using Microsoft.Win32;
using Router.Core.Connection;
using Router.Core.Settings;
using Router.Windows;

namespace Router.App;

/// <summary>The Windows services the tray and the windows use besides the connection.</summary>
internal sealed record TrayServices(
    BrowserRouting Routing,
    string SitesPath,
    DiagnosticLog Log,
    CheckPointReport Report,
    EngineScripts Scripts,
    AppSettings Settings);

/// <summary>
/// The tray icon and its menu, the counterpart of the macOS menu bar item: state,
/// connect or disconnect, the windows, the connected sound, maintenance and quit.
/// </summary>
internal sealed class TrayApplication : ApplicationContext
{
    private const int TooltipLimit = 127;
    private const string Releases = "https://github.com/GeoKhv/corporate-vpn-router/releases";

    private readonly NotifyIcon icon;
    private readonly ToolStripMenuItem status = new() { Enabled = false };
    private readonly ToolStripMenuItem main = new();
    private readonly ToolStripMenuItem cancel;
    private readonly ToolStripMenuItem sound;
    private readonly ToolStripMenuItem autostart;
    private readonly ConnectionController controller;
    private readonly BrowserRouting routing;
    private readonly TrayServices services;
    private readonly TrayIcons icons = new();
    private readonly MainWindow window;
    private DiagnosticsWindow? diagnostics;
    private AccessWindow? access;
    private string? tooltip;
    private Icon? shownIcon;
    private Bitmap? statusImage;
    private (ConnectionPhase, string, string?, string?)? logged;

    /// <summary>Questions Router itself names; a gateway's own wording is not written to the log.</summary>
    private static readonly HashSet<string> KnownQuestions =
        ["Логин", "Одноразовый код", "Введите новый одноразовый код", "Рабочий пароль", "Пароль", "Подтвердите привязку к шлюзу", "Другой удостоверяющий центр"];
    private bool quitting;

    public TrayApplication(Func<SynchronizationContext, ConnectionController> compose, TrayServices services, bool showWindow)
    {
        ArgumentNullException.ThrowIfNull(compose);
        ArgumentNullException.ThrowIfNull(services);
        this.services = services;
        routing = services.Routing;
        // Only the window thread's own context: a plain SynchronizationContext, which some .NET
        // classes install when there is none, runs handlers on the thread pool, away from the tray.
        controller = compose(SynchronizationContext.Current as WindowsFormsSynchronizationContext ?? new WindowsFormsSynchronizationContext());
        window = new MainWindow(controller, services.Settings, new CheckPointSync(services.Scripts), services.SitesPath);
        window.AccessRequested += (_, _) => ShowAccess();
        window.DiagnosticsRequested += (_, _) => ShowDiagnostics();

        main.Click += (_, _) => MainAction();
        cancel = new ToolStripMenuItem("Отменить подключение", null, (_, _) => controller.Disconnect("Вход отменён."));
        sound = new ToolStripMenuItem("Звук при подключении", null, (_, _) => ToggleSound()) { Checked = services.Settings.ConnectedSound };
        autostart = new ToolStripMenuItem("Запускать при входе в Windows", null, (_, _) => ToggleAutostart());
        var diagnose = new ToolStripMenuItem("Диагностика");
        diagnose.DropDownItems.AddRange(
        [
            new ToolStripMenuItem("Окно диагностики…", null, (_, _) => ShowDiagnostics()),
            new ToolStripMenuItem("Сохранить и открыть логи…", null, async (_, _) => await SaveLogsAsync().ConfigureAwait(true)),
        ]);
        var maintenance = new ToolStripMenuItem("Обслуживание");
        maintenance.DropDownItems.AddRange(
        [
            new ToolStripMenuItem("Обновления…", null, (_, _) => Browser.Open(Releases)),
            autostart,
            new ToolStripMenuItem("Удалить Router…", null, (_, _) => Uninstall()) { Enabled = Uninstaller.Available },
        ]);
        maintenance.DropDownOpening += (_, _) => autostart.Checked = Autostart.Enabled;

        var menu = new ContextMenuStrip();
        menu.Items.AddRange(
        [
            status,
            main,
            cancel,
            new ToolStripSeparator(),
            new ToolStripMenuItem("Открыть Router", null, (_, _) => window.ShowAndActivate()),
            sound,
            new ToolStripMenuItem("Доступы…", null, (_, _) => ShowAccess()),
            diagnose,
            maintenance,
            new ToolStripSeparator(),
            new ToolStripMenuItem("Завершить", null, (_, _) => Quit()),
        ]);
        icon = new NotifyIcon { ContextMenuStrip = menu, Visible = true };
        icon.MouseClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Left)
            {
                window.ShowAndActivate();
            }
        };

        controller.Changed += (_, snapshot) => Render(snapshot);
        controller.Changed += (_, snapshot) => FollowRouting(snapshot);
        controller.Changed += (_, snapshot) => Log(snapshot);
        controller.Changed += (_, _) => WriteStatus();
        controller.ChecksChanged += (_, _) => WriteStatus();
        SystemEvents.PowerModeChanged += OnPowerModeChanged;
        Render(controller.Snapshot);
        if (showWindow)
        {
            window.ShowAndActivate();
        }
    }

    /// <summary>Setup is about to replace or remove Router's files: exit without asking.</summary>
    public void QuitForSetup() => Exit();

    /// <summary>Router was opened again: show its window.</summary>
    public void ShowWindow() => window.ShowAndActivate();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            SystemEvents.PowerModeChanged -= OnPowerModeChanged;
            controller.Dispose();
            routing.Stop();
            access?.Dispose();
            diagnostics?.Dispose();
            icons.Dispose();
            statusImage?.Dispose();
            icon.Visible = false;
            icon.ContextMenuStrip?.Dispose();
            icon.Dispose();
            window.Dispose();
        }

        base.Dispose(disposing);
    }

    private bool Running => controller.Snapshot.Phase is ConnectionPhase.Connecting or ConnectionPhase.AwaitingInput or ConnectionPhase.Connected or ConnectionPhase.Stopping;

    private void MainAction()
    {
        var phase = controller.Snapshot.Phase;
        if (phase == ConnectionPhase.Connected)
        {
            controller.Disconnect("Сеанс завершён.");
        }
        else if (phase is ConnectionPhase.Connecting or ConnectionPhase.AwaitingInput)
        {
            window.ShowAndActivate();
        }
        else if (phase != ConnectionPhase.Stopping)
        {
            window.ShowAndActivate();
            window.Connect();
        }
    }

    private void ShowAccess()
    {
        if (access is null || access.IsDisposed)
        {
            access = new AccessWindow(services, controller);
            access.Saved += (_, _) => FollowRouting(controller.Snapshot, reload: true);
        }

        access.ShowAndActivate();
    }

    private void ShowDiagnostics()
    {
        if (diagnostics is null || diagnostics.IsDisposed)
        {
            diagnostics = new DiagnosticsWindow(controller, services);
        }

        diagnostics.ShowAndActivate();
    }

    private void ToggleSound()
    {
        services.Settings.ConnectedSound = !services.Settings.ConnectedSound;
        sound.Checked = services.Settings.ConnectedSound;
    }

    private void ToggleAutostart()
    {
        try
        {
            Autostart.Set(!Autostart.Enabled);
        }
        catch (Exception error) when (error is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            icon.ShowBalloonTip(5000, "Corporate VPN Router", "Не удалось изменить автозапуск: " + error.Message, ToolTipIcon.Warning);
        }

        autostart.Checked = Autostart.Enabled;
    }

    private void OnPowerModeChanged(object? sender, PowerModeChangedEventArgs e)
    {
        // The gateway session does not survive sleep: stop it cleanly, as the macOS app does.
        if (e.Mode == PowerModes.Suspend && Running)
        {
            controller.Disconnect("Для подключения после сна войдите снова.");
        }
    }

    private void FollowRouting(ConnectionSnapshot snapshot, bool reload = false)
    {
        try
        {
            if (reload)
            {
                routing.Reload();
            }

            routing.Follow(snapshot);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Net.Sockets.SocketException or System.Security.SecurityException)
        {
            icon.ShowBalloonTip(5000, "Corporate VPN Router", "Не удалось настроить браузеры на рабочие сайты: " + error.Message, ToolTipIcon.Warning);
        }
    }

    /// <summary>The tray's «Сохранить и открыть логи…»: the diagnostics window, then its save dialog.</summary>
    private async Task SaveLogsAsync()
    {
        ShowDiagnostics();
        await diagnostics!.SaveLogsAsync().ConfigureAwait(true);
    }

    private void WriteStatus() =>
        DiagnosticsWindow.WriteStatus(WindowsPaths.Status, controller.Snapshot, controller.Checks, controller.Counters);

    /// <summary>States and failure codes only: a snapshot never holds what the user typed.</summary>
    private void Log(ConnectionSnapshot snapshot)
    {
        // Which question was on screen, so two questions in a row are both in the log.
        var question = snapshot.Prompt is { } prompt
            ? (KnownQuestions.Contains(prompt.Title) ? prompt.Title : "другой вопрос шлюза") + $" ({prompt.Kind})"
            : null;
        var entry = (snapshot.Phase, snapshot.Title, snapshot.FailureCode, question);
        if (entry == logged)
        {
            return;
        }

        logged = entry;
        services.Log.Write("state", $"{snapshot.Phase} {snapshot.FailureCode}".TrimEnd() + " · " + snapshot.Note + (question is null ? string.Empty : " · вопрос: " + question));
    }

    private bool Confirm(string heading, string text, string yes)
    {
        var accept = new TaskDialogButton(yes);
        var page = new TaskDialogPage
        {
            Caption = "Corporate VPN Router",
            Heading = heading,
            Text = text,
            Icon = TaskDialogIcon.Warning,
            Buttons = { accept, TaskDialogButton.Cancel },
        };
        var answer = window.Visible ? TaskDialog.ShowDialog(window, page) : TaskDialog.ShowDialog(page);
        return answer == accept;
    }

    private void Uninstall()
    {
        if (Running)
        {
            icon.ShowBalloonTip(5000, "Corporate VPN Router", "Сначала отключите туннель.", ToolTipIcon.Info);
            return;
        }

        if (!Confirm("Удалить Router?", "Настройки прокси Windows будут восстановлены, автозапуск снят. Ваши доступы и сохранённые логины останутся в профиле пользователя.", "Удалить"))
        {
            return;
        }

        routing.Stop();
        if (Uninstaller.Start())
        {
            Exit();
        }
        else
        {
            icon.ShowBalloonTip(5000, "Corporate VPN Router", "Программа удаления не найдена. Удалите Router в «Параметры → Приложения».", ToolTipIcon.Warning);
        }
    }

    private void Quit()
    {
        if (Running && !Confirm("Отключить рабочий туннель и выйти?", "Рабочие доступы станут недоступны до следующего входа.", "Отключить и выйти"))
        {
            return;
        }

        Exit();
    }

    private void Exit()
    {
        if (quitting)
        {
            return;
        }

        quitting = true;
        controller.Dispose();
        routing.Stop();
        icon.Visible = false;
        ExitThread();
    }

    private void Render(ConnectionSnapshot snapshot)
    {
        status.Text = snapshot.Title;
        var state = icons.For(snapshot.Phase);
        if (!ReferenceEquals(state, shownIcon))
        {
            icon.Icon = shownIcon = state;
            var previous = statusImage;
            statusImage = state.ToBitmap();
            status.Image = statusImage;
            previous?.Dispose();
        }

        main.Text = snapshot.Phase switch
        {
            ConnectionPhase.Connected => "Отключить",
            ConnectionPhase.Connecting or ConnectionPhase.AwaitingInput => "Показать окно входа",
            ConnectionPhase.Stopping => "Отключение…",
            _ => "Подключить…",
        };
        main.Enabled = snapshot.Phase != ConnectionPhase.Stopping;
        cancel.Visible = snapshot.Phase is ConnectionPhase.Connecting or ConnectionPhase.AwaitingInput;

        // Windows re-shows a tooltip whenever its text is assigned, so assign it only on change.
        var text = $"Corporate VPN Router · {snapshot.Title}";
        text = text.Length > TooltipLimit ? text[..TooltipLimit] : text;
        if (text != tooltip)
        {
            icon.Text = tooltip = text;
        }

        window.Render(snapshot);
    }
}
