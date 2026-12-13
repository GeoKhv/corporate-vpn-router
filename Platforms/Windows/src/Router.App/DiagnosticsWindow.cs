using System.Collections.Specialized;
using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Router.Core.Connection;
using Router.Core.Diagnostics;
using Router.Core.Sites;
using Router.Windows;

namespace Router.App;

/// <summary>
/// «Проверки текущего сеанса», as the macOS diagnostics window: one row per check,
/// «Проверить HTTPS» through the tunnel and «Сохранить и открыть логи…», the version beside them.
/// The DNS repair of macOS has no counterpart: on Windows Router does not change the system DNS,
/// work names are resolved inside the tunnel.
/// </summary>
internal sealed class DiagnosticsWindow : Form
{
    private readonly ConnectionController controller;
    private readonly TrayServices services;
    private readonly Dictionary<string, (Panel Dot, Label Text, Label Time)> rows = [];
    private readonly Button probe = new() { Text = "Проверить HTTPS", AutoSize = true, MinimumSize = new Size(140, 32) };
    private const string SaveLogsTitle = "Сохранить и открыть логи…";
    private readonly Button logs = new() { Text = SaveLogsTitle, AutoSize = true, MinimumSize = new Size(200, 32) };
    private readonly Label status = new() { AutoSize = true, MaximumSize = new Size(560, 0), ForeColor = SystemColors.GrayText, Margin = new Padding(0, 10, 0, 0) };
    private int probing;

    public DiagnosticsWindow(ConnectionController controller, TrayServices services)
    {
        this.controller = controller;
        this.services = services;
        Text = "Диагностика · Corporate VPN Router";
        Icon = TrayIcons.Application();
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        // The window keeps one size; what does not fit scrolls. A window that sized itself to
        // its wrapped text could keep re-measuring itself and stop answering.
        AutoScroll = true;
        AutoScaleMode = AutoScaleMode.None;
        Font = new Font("Segoe UI", 10f);

        var heading = new Label { Text = "Проверки текущего сеанса", AutoSize = true, Font = new Font("Segoe UI", 13f, FontStyle.Bold), Margin = new Padding(0, 0, 0, 10) };
        var table = new TableLayoutPanel { ColumnCount = 4, AutoSize = true, Margin = new Padding(0) };
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 24));
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 170));
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 300));
        // Times appear after the window is sized: the column is as wide as the longest one
        // in the user's format («23:59:59» or «11:59:59 PM»).
        var longestTime = new DateTime(2000, 1, 1, 23, 59, 59).ToString("T", CultureInfo.CurrentCulture);
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, TextRenderer.MeasureText(longestTime, Font).Width + 12));
        foreach (var name in SessionChecks.Names)
        {
            var dot = new Panel { Size = new Size(12, 12), Margin = new Padding(4, 7, 4, 4) };
            dot.Paint += (_, e) =>
            {
                e.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                using var fill = new SolidBrush((Color)(dot.Tag ?? TrayIcons.ColorOf(CheckHealth.Idle)));
                e.Graphics.FillEllipse(fill, 0, 0, 11, 11);
            };
            var text = new Label { AutoSize = true, MaximumSize = new Size(300, 0), Margin = new Padding(0, 4, 8, 4) };
            var time = new Label { AutoSize = true, ForeColor = SystemColors.GrayText, Margin = new Padding(0, 4, 0, 4) };
            table.Controls.AddRange([dot, new Label { Text = name, AutoSize = true, Margin = new Padding(0, 4, 8, 4) }, text, time]);
            rows[name] = (dot, text, time);
        }

        probe.Click += async (_, _) => await ProbeAsync().ConfigureAwait(true);
        logs.Click += async (_, _) => await SaveLogsAsync().ConfigureAwait(true);
        var version = new Label { Text = "Версия " + Application.ProductVersion.Split('+')[0], AutoSize = true, ForeColor = SystemColors.GrayText, Margin = new Padding(8, 9, 0, 0) };
        var actions = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 14, 0, 0) };
        actions.Controls.AddRange([probe, logs, version]);

        var layout = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, Padding = new Padding(20) };
        layout.Controls.AddRange([heading, table, actions, status]);
        Controls.Add(layout);
        FixSize(layout, 120);
        // Messages appear after the window is sized: they wrap inside it instead of running past its edge.
        status.MaximumSize = new Size(ClientSize.Width - layout.Padding.Horizontal - SystemInformation.VerticalScrollBarWidth, 0);

        controller.ChecksChanged += (_, findings) => Render(findings);
        controller.Changed += (_, snapshot) => RenderButtons(snapshot);
        Render(controller.Checks);
        RenderButtons(controller.Snapshot);
    }

    /// <summary>Sizes the window once, for its contents plus room for rows that appear later.</summary>
    private void FixSize(Control layout, int room)
    {
        var wanted = layout.GetPreferredSize(Size.Empty);
        var screen = Screen.PrimaryScreen?.WorkingArea.Size ?? new Size(1280, 800);
        ClientSize = new Size(
            Math.Min(wanted.Width + SystemInformation.VerticalScrollBarWidth, screen.Width - 40),
            Math.Min(wanted.Height + room, screen.Height - 60));
    }

    public void ShowAndActivate()
    {
        Show();
        if (WindowState == FormWindowState.Minimized)
        {
            WindowState = FormWindowState.Normal;
        }

        Activate();
    }

    /// <summary>Writes the state of the session, as ssl-status.json on macOS: no logins or answers.</summary>
    public static void WriteStatus(string path, ConnectionSnapshot snapshot, IReadOnlyList<CheckFinding> findings, IReadOnlyDictionary<string, int> counters)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(counters);
        var checks = new JsonObject();
        foreach (var finding in findings)
        {
            checks[finding.Name] = new JsonObject
            {
                ["health"] = finding.Health.ToString().ToLowerInvariant(),
                ["text"] = finding.Text,
                ["current"] = finding.Current,
                ["checked"] = finding.Checked == DateTime.MinValue ? null : finding.Checked.ToString("O", CultureInfo.InvariantCulture),
            };
        }

        var root = new JsonObject
        {
            ["state"] = snapshot.Phase.ToString().ToLowerInvariant(),
            ["message"] = snapshot.Note,
            ["code"] = snapshot.FailureCode,
            ["checks"] = checks,
            ["counters"] = new JsonObject(counters.Select(pair => KeyValuePair.Create(pair.Key, (JsonNode?)pair.Value))),
        };
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
            var temporary = path + ".tmp";
            File.WriteAllText(temporary, root.ToJsonString());
            File.Move(temporary, path, overwrite: true);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // Diagnostics only.
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        base.OnFormClosing(e);
    }

    private void Render(IReadOnlyList<CheckFinding> findings)
    {
        foreach (var finding in findings)
        {
            if (!rows.TryGetValue(finding.Name, out var row))
            {
                continue;
            }

            var historical = !finding.Current && finding.Checked != DateTime.MinValue && finding.Health != CheckHealth.Error;
            row.Dot.Tag = TrayIcons.ColorOf(historical ? CheckHealth.Idle : finding.Health);
            row.Dot.Invalidate();
            row.Text.Text = (historical ? "ранее: " : string.Empty) + finding.Text;
            row.Time.Text = finding.Checked == DateTime.MinValue ? string.Empty : finding.Checked.ToString("T", CultureInfo.CurrentCulture);
        }

        RenderButtons(controller.Snapshot);
    }

    private void RenderButtons(ConnectionSnapshot snapshot)
    {
        var https = controller.Checks.FirstOrDefault(finding => finding.Name == SessionChecks.Https);
        probe.Enabled = snapshot.Phase == ConnectionPhase.Connected && probing == 0 && !(https is { Current: true, Health: CheckHealth.Waiting });
    }

    /// <summary>The first work host from certificate-endpoints.json, then from the profile, with port 443 allowed.</summary>
    private string? ProbeHost()
    {
        WorkProfile profile;
        try
        {
            profile = WorkProfile.Load(services.SitesPath);
        }
        catch (Exception error) when (error is FormatException or IOException or UnauthorizedAccessException)
        {
            return null;
        }

        var configured = new List<string>();
        try
        {
            if (JsonNode.Parse(File.ReadAllBytes(WindowsPaths.CertificateEndpoints))?["hosts"] is JsonArray hosts)
            {
                configured.AddRange(hosts.Select(host => host?.GetValue<string>() ?? string.Empty));
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or InvalidOperationException)
        {
            // Optional file.
        }

        return configured.Concat(profile.Sites.Select(site => site.Domain))
            .FirstOrDefault(host => WorkProfile.IsHostname(host) && profile.Matching(host) is { } rule && profile.PortsOf(rule).Covers(TcpPorts.Of([443])));
    }

    private async Task ProbeAsync()
    {
        if (controller.Snapshot.Phase != ConnectionPhase.Connected)
        {
            return;
        }

        if (ProbeHost() is not { } host)
        {
            controller.MarkHttps(CheckHealth.Idle, "в профиле нет адреса для проверки");
            return;
        }

        probing++;
        controller.MarkHttps(CheckHealth.Waiting, host + " — проверяется");
        try
        {
            var result = await HttpsProbe.RunAsync(host).ConfigureAwait(true);
            if (controller.Snapshot.Phase == ConnectionPhase.Connected)
            {
                controller.MarkHttps(result.Reachable ? CheckHealth.Ready : CheckHealth.Error, host + " — " + result.Reason);
                services.Log.Write("https", (result.Reachable ? "ok " : "failed ") + result.ExitCode.ToString(CultureInfo.InvariantCulture));
            }
        }
        finally
        {
            probing--;
            RenderButtons(controller.Snapshot);
        }
    }

    /// <summary>
    /// «Сохранить и открыть логи…», as on macOS: one text report saved where the user picks
    /// (Downloads by default), opened, and put on the clipboard as a file for Ctrl+V.
    /// </summary>
    public async Task SaveLogsAsync()
    {
        if (!logs.Enabled)
        {
            return;
        }

        string target;
        using (var dialog = new SaveFileDialog
        {
            Title = "Сохранить журналы Router",
            FileName = SupportReport.DefaultName(),
            Filter = "Текст (*.txt)|*.txt",
            InitialDirectory = WindowsPaths.Downloads,
            OverwritePrompt = true,
        })
        {
            if (dialog.ShowDialog(this) != DialogResult.OK)
            {
                return;
            }

            target = dialog.FileName;
        }

        logs.Enabled = false;
        logs.Text = "Собираю логи…";
        status.Text = string.Empty;
        try
        {
            await SupportReport.WriteAsync(target, services.Log.Path, services.Report).ConfigureAwait(true);
            services.Log.Write("router", "report saved");
            status.Text = CopyFile(target)
                ? "Отчёт сохранён: " + target + ". Файл в буфере — можно вставить через Ctrl+V."
                : "Отчёт сохранён: " + target + ". Скопировать файл в буфер не удалось.";
            Open(target);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            services.Log.Write("router", "report not saved: " + error.GetType().Name);
            MessageBox.Show(this, "Сбор или запись отчёта завершились с ошибкой: " + error.Message + "\n\nПопробуйте сохранить в другую папку.",
                "Не удалось сохранить отчёт", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            logs.Text = SaveLogsTitle;
            logs.Enabled = true;
        }
    }

    private static bool CopyFile(string path)
    {
        try
        {
            Clipboard.SetFileDropList(new StringCollection { path });
            return true;
        }
        catch (System.Runtime.InteropServices.ExternalException)
        {
            return false;
        }
    }

    private static void Open(string path)
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path) { UseShellExecute = true })?.Dispose();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            Explorer.Select(path);
        }
    }
}

/// <summary>
/// The report «Сохранить и открыть логи…» writes, as support_report.py on macOS: one text file with
/// the last failure first, the session state, the Check Point client, engine.log (network, gateway
/// replies, stages) and router.log (the window). Neither log holds typed logins, codes or passwords.
/// </summary>
internal static class SupportReport
{
    public static string DefaultName() =>
        "Router-Logs-" + DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH-mm-ss'Z'", CultureInfo.InvariantCulture) + ".txt";

    public static async Task WriteAsync(string target, string routerLog, CheckPointReport checkPoint)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(routerLog);
        ArgumentNullException.ThrowIfNull(checkPoint);
        var data = Path.GetDirectoryName(routerLog)!;
        var engineLogs = new[] { Path.Combine(data, "engine.previous.log"), Path.Combine(data, "engine.log") };
        var text = new StringBuilder();
        text.AppendLine("# Corporate VPN Router — отчёт диагностики");
        text.AppendLine("Время в журналах — местное время этого компьютера. Снимок состояния может отличаться от состояния в момент сбоя.");
        text.AppendLine("Строка engine.log: время [этап] событие поля. Начните с последнего session_failed и строк перед ним.");
        text.AppendLine(new JsonObject
        {
            ["UTC"] = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            ["version"] = Application.ProductVersion.Split('+')[0],
            ["windows"] = Environment.OSVersion.Version.ToString(),
            ["arch"] = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString(),
        }.ToJsonString());
        text.AppendLine();
        text.AppendLine("Последняя записанная ошибка подключения:");
        var failures = engineLogs.SelectMany(Lines).Where(line => line.Contains(" session_failed ", StringComparison.Ordinal)).ToList();
        text.AppendLine(failures.Count == 0 ? "В журнале движка нет ошибки подключения." : failures[^1]);

        Section(text, "Последнее состояние Router и проверки");
        text.AppendLine(Read(Path.Combine(data, "ssl-status.json")) ?? "Данные отсутствуют.");

        Section(text, "Правила доступа");
        text.AppendLine(RulesSummary(Path.Combine(data, "work-sites.json")));

        Section(text, "Штатный Check Point");
        var temporary = Path.Combine(Path.GetTempPath(), "router-checkpoint-" + Environment.ProcessId.ToString(CultureInfo.InvariantCulture) + ".json");
        try
        {
            var written = await checkPoint.WriteAsync(temporary, CancellationToken.None).ConfigureAwait(true);
            text.AppendLine(written is null ? "Проверку клиента Check Point выполнить не удалось." : Read(written) ?? "Данные отсутствуют.");
        }
        finally
        {
            File.Delete(temporary);
        }

        Section(text, "Журнал движка (engine.log): сеть, ответы шлюза, этапы");
        Append(text, engineLogs);

        Section(text, "Журнал окна (router.log)");
        Append(text, [routerLog + ".1", routerLog]);

        var folder = Path.GetDirectoryName(Path.GetFullPath(target))!;
        Directory.CreateDirectory(folder);
        var partial = target + ".tmp";
        await File.WriteAllTextAsync(partial, text.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true)).ConfigureAwait(true);
        File.Move(partial, target, overwrite: true);
    }

    private static void Section(StringBuilder text, string title)
    {
        text.AppendLine();
        text.AppendLine("## " + title);
    }

    private static void Append(StringBuilder text, IEnumerable<string> files)
    {
        var any = false;
        foreach (var file in files)
        {
            if (Read(file) is { } content)
            {
                text.AppendLine("— " + Path.GetFileName(file));
                text.Append(content);
                if (!content.EndsWith('\n'))
                {
                    text.AppendLine();
                }

                any = true;
            }
        }

        if (!any)
        {
            text.AppendLine("Данные отсутствуют.");
        }
    }

    private static IEnumerable<string> Lines(string file) =>
        Read(file)?.Split('\n').Select(line => line.TrimEnd('\r')) ?? [];

    /// <summary>Counts only: the report may be sent on, the rule names stay on this computer.</summary>
    private static string RulesSummary(string file)
    {
        try
        {
            var profile = WorkProfile.Load(file);
            return string.Create(CultureInfo.InvariantCulture,
                $"Правил: {profile.Sites.Count}, с поддоменами: {profile.Sites.Count(rule => rule.Scope == SiteScope.Tree)}, с коротким именем: {profile.Sites.Count(rule => rule.Alias is not null)}, до входа: {profile.BeforeLogin.Count}, порты: {string.Join(",", profile.Ports)}.");
        }
        catch (Exception error) when (error is FormatException or IOException or UnauthorizedAccessException)
        {
            return "Правила не прочитаны: " + error.GetType().Name + ".";
        }
    }

    private static string? Read(string file)
    {
        try
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            return reader.ReadToEnd();
        }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }
}

/// <summary>Shows a file selected in Explorer.</summary>
internal static class Explorer
{
    public static void Select(string path) =>
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe") { ArgumentList = { "/select," + path }, UseShellExecute = false })?.Dispose();
}
