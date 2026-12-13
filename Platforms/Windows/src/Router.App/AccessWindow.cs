using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Router.Core.Connection;
using Router.Core.Sites;
using Router.Windows;

namespace Router.App;

/// <summary>
/// «Доступы»: the work-sites editor of the macOS app. Add addresses through the parser,
/// edit or remove rules, set the lists in «Дополнительно», import, export and save.
/// Every change goes to the draft file first; «Сохранить» hands it to the engine.
/// </summary>
internal sealed class AccessWindow : Form
{
    private const int Width0 = 740;

    private readonly TrayServices services;
    private readonly ConnectionController controller;
    private readonly AccessEditor editor;
    private readonly TextBox address = new() { Multiline = true, Width = Width0, Height = 88, ScrollBars = ScrollBars.Vertical, PlaceholderText = "Вставьте ссылки, имена, user@host, host:порт или строку server: из kubeconfig — по одной на строку" };
    private readonly Label preview = Note();
    private readonly FlowLayoutPanel previewBox = Column();
    private readonly Label previewTitle = new() { AutoSize = true, Font = new Font("Segoe UI", 10f, FontStyle.Bold) };
    private readonly FlowLayoutPanel previewList = new() { FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Width = Width0, Height = 160, BorderStyle = BorderStyle.FixedSingle };
    private readonly Button addButton = Button0("Добавить 0");
    private readonly TextBox search = new() { Width = 320, PlaceholderText = "Поиск по адресу или короткому имени" };
    private readonly DataGridView table = new()
    {
        Width = Width0,
        Height = 220,
        ReadOnly = true,
        AllowUserToAddRows = false,
        AllowUserToDeleteRows = false,
        AllowUserToResizeRows = false,
        RowHeadersVisible = false,
        SelectionMode = DataGridViewSelectionMode.FullRowSelect,
        MultiSelect = false,
        AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
        BackgroundColor = SystemColors.Window,
        ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize,
    };
    private readonly Button editButton = Button0("Изменить");
    private readonly Button deleteButton = Button0("Удалить");
    private readonly FlowLayoutPanel editBox = Column();
    private readonly TextBox domain = new() { Width = 320 };
    private readonly CheckBox tree = new() { Text = "С поддоменами", AutoSize = true, Margin = new Padding(10, 4, 0, 0) };
    private readonly TextBox ports = new() { Width = 200, PlaceholderText = "443, 22 или *" };
    private readonly ComboBox purpose = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 200 };
    private readonly CheckBox shortName = new() { Text = "Короткое имя", AutoSize = true };
    private readonly Button advancedToggle = Button0("Дополнительно ▸");
    private readonly FlowLayoutPanel advanced = Column();
    private readonly Label gatewaySuffixes = Note();
    private readonly TextBox suffixes = new() { Width = 480, PlaceholderText = "Дополнительные суффиксы поиска через запятую" };
    private readonly TextBox beforeLogin = new() { Width = 480, PlaceholderText = "Точные имена для доступа до входа" };
    private readonly Label routeStatus = Note();
    private readonly Label stateLabel = new() { AutoSize = true, Margin = new Padding(10, 8, 10, 0) };
    private readonly Label settingsNote = Note();
    private readonly Button cancelButton = Button0("Отменить");
    private readonly Button saveButton = Button0("Сохранить");
    private readonly List<PreviewItem> items = [];
    private List<int> shown = [];
    private int? editing;
    private string? parsedText;
    private int request;
    private bool saving;
    private bool loading;

    public AccessWindow(TrayServices services, ConnectionController controller)
    {
        this.services = services;
        this.controller = controller;
        var saved = LoadSaved();
        editor = new AccessEditor(saved, AccessEditor.ReadDraft(WindowsPaths.WorkSitesDraft, saved));

        Text = "Доступы · Corporate VPN Router";
        Icon = TrayIcons.Application();
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        // The window keeps one size; what does not fit scrolls. A window that sized itself to
        // its wrapped text could keep re-measuring itself and stop answering.
        AutoScroll = true;
        AutoScaleMode = AutoScaleMode.None;
        Font = new Font("Segoe UI", 10f);

        // Add.
        var parse = Button0("Разобрать");
        parse.Click += async (_, _) => await ParseAsync().ConfigureAwait(true);
        var check = Button0("Проверить");
        check.Click += async (_, _) => await CheckAddressAsync().ConfigureAwait(true);
        var import = Button0("Импорт…");
        import.Click += (_, _) => Import();
        address.TextChanged += (_, _) => ClearPreview();
        addButton.Click += (_, _) => AddPreview();
        var clear = Button0("Очистить");
        clear.Click += (_, _) => ClearPreview();
        previewBox.Controls.AddRange([previewTitle, previewList, Row(addButton, clear)]);
        previewBox.Visible = false;

        // Rules.
        table.Columns.Add("host", "Адрес");
        table.Columns.Add("purpose", "Для чего");
        table.Columns.Add("alias", "Короткое имя");
        table.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0)
            {
                SelectRule();
            }
        };
        search.TextChanged += (_, _) => LoadTable();
        editButton.Click += (_, _) => SelectRule();
        deleteButton.Click += (_, _) => RemoveRule();

        purpose.Items.Add("Добавить назначение");
        purpose.Items.Add(AccessPurpose.AnyTcp);
        foreach (var (name, port) in AccessPurpose.Named)
        {
            purpose.Items.Add(AccessPurpose.Label(port));
        }

        purpose.SelectedIndex = 0;
        purpose.SelectedIndexChanged += (_, _) => PickPurpose();
        var cancelEdit = Button0("Отмена");
        cancelEdit.Click += (_, _) =>
        {
            NewSite();
            settingsNote.Text = "Правка отменена.";
        };
        var done = Button0("Готово");
        done.Click += (_, _) => EditRule();
        editBox.Controls.AddRange([
            Heading("Правка доступа"),
            Row(Caption("Имя"), domain, tree),
            Row(Caption("Порты"), ports, purpose),
            Row(Caption("Короткое имя"), shortName),
            Row(cancelEdit, done),
        ]);
        editBox.BorderStyle = BorderStyle.FixedSingle;
        editBox.Padding = new Padding(10);
        editBox.Visible = false;

        // Advanced.
        advancedToggle.Click += (_, _) =>
        {
            advanced.Visible = !advanced.Visible;
            advancedToggle.Text = advanced.Visible ? "Дополнительно ▾" : "Дополнительно ▸";
        };
        suffixes.TextChanged += (_, _) => ListsChanged();
        beforeLogin.TextChanged += (_, _) => ListsChanged();
        advanced.Controls.AddRange([
            gatewaySuffixes,
            Row(Caption("Свои суффиксы"), suffixes),
            Row(Caption("Доступ до входа"), beforeLogin),
            Note("Эти имена идут мимо туннеля, они нужны для входа."),
            routeStatus,
        ]);
        advanced.Visible = false;

        // Bottom bar.
        var more = Button0("Ещё ▾");
        var menu = new ContextMenuStrip();
        menu.Items.Add("Экспорт…", null, (_, _) => Export());
        menu.Items.Add("Вернуть предыдущие правила…", null, (_, _) => UndoSites());
        more.Click += (_, _) => menu.Show(more, new Point(0, more.Height));
        cancelButton.Click += (_, _) => CancelChanges();
        saveButton.Click += async (_, _) => await SaveAsync().ConfigureAwait(true);
        var bottom = new TableLayoutPanel { ColumnCount = 4, AutoSize = true, Width = Width0, Margin = new Padding(0, 12, 0, 0) };
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        bottom.Controls.AddRange([more, stateLabel, cancelButton, saveButton]);

        var layout = Column();
        layout.Padding = new Padding(20, 14, 20, 14);
        layout.Controls.AddRange([
            Heading("Добавить доступ"),
            address,
            Row(parse, check, import),
            preview,
            previewBox,
            Heading("Мои доступы"),
            search,
            table,
            Row(editButton, deleteButton),
            editBox,
            advancedToggle,
            advanced,
            settingsNote,
            bottom,
        ]);
        Controls.Add(layout);
        FixSize(layout, 260);
        AcceptButton = null;
        LoadDraft();
    }

    /// <summary>Raised after a successful save, so browser routing reads the new rules.</summary>
    public event EventHandler? Saved;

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
        UpdateSearchSource();
        Show();
        if (WindowState == FormWindowState.Minimized)
        {
            WindowState = FormWindowState.Normal;
        }

        Activate();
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

    private static FlowLayoutPanel Column() => new() { FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, Margin = new Padding(0, 4, 0, 4) };

    private static FlowLayoutPanel Row(params Control[] controls)
    {
        var row = new FlowLayoutPanel { FlowDirection = FlowDirection.LeftToRight, WrapContents = false, AutoSize = true, Margin = new Padding(0, 4, 0, 4) };
        row.Controls.AddRange(controls);
        return row;
    }

    private static Button Button0(string text) => new() { Text = text, AutoSize = true, MinimumSize = new Size(96, 30), Margin = new Padding(0, 0, 8, 0) };

    private static Label Heading(string text) => new() { Text = text, AutoSize = true, Font = new Font("Segoe UI", 11.5f, FontStyle.Bold), Margin = new Padding(0, 10, 0, 4) };

    private static Label Caption(string text) => new() { Text = text, AutoSize = false, Width = 140, Height = 26, TextAlign = ContentAlignment.MiddleLeft };

    private static Label Note(string text = "") => new() { Text = text, AutoSize = true, MaximumSize = new Size(Width0, 0), ForeColor = SystemColors.GrayText, Margin = new Padding(0, 4, 0, 4) };

    private WorkProfile LoadSaved()
    {
        try
        {
            return WorkProfile.Load(services.SitesPath);
        }
        catch (FormatException)
        {
            settingsNote.Text = "Сохранённый список повреждён. Соберите его заново и сохраните.";
            return new WorkProfile();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return new WorkProfile();
        }
    }

    // ---- Draft ----

    private void LoadDraft(int selected = -1)
    {
        loading = true;
        try
        {
            beforeLogin.Text = string.Join(", ", editor.Draft.BeforeLogin);
            suffixes.Text = string.Join(", ", editor.Draft.SearchDomains ?? []);
        }
        finally
        {
            loading = false;
        }

        LoadTable(selected);
        NewSite();
        RefreshState();
    }

    private void LoadTable(int selected = -1)
    {
        var query = search.Text.Trim().ToLowerInvariant();
        shown = [.. Enumerable.Range(0, editor.Draft.Sites.Count).Where(index =>
            query.Length == 0 || editor.Draft.Sites[index].Domain.Contains(query, StringComparison.Ordinal) || (editor.Draft.Sites[index].Alias ?? string.Empty).Contains(query, StringComparison.Ordinal))];
        table.Rows.Clear();
        foreach (var index in shown)
        {
            var rule = editor.Draft.Sites[index];
            table.Rows.Add(rule.Display, AccessPurpose.Label(editor.Draft.PortsOf(rule)), rule.Alias ?? "—");
        }

        search.Visible = editor.Draft.Sites.Count > 10 || query.Length > 0;
        var row = shown.IndexOf(selected);
        if (row >= 0)
        {
            table.ClearSelection();
            table.Rows[row].Selected = true;
            table.FirstDisplayedScrollingRowIndex = row;
        }
    }

    private void ChangedDraft(int selected = -1)
    {
        LoadDraft(selected);
        PersistDraft();
    }

    private void PersistDraft()
    {
        try
        {
            editor.WriteDraft(WindowsPaths.WorkSitesDraft);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            settingsNote.Text = "Черновик в памяти. Записать его на диск не удалось.";
        }
    }

    private void ListsChanged()
    {
        if (loading)
        {
            return;
        }

        editor.SetLists(beforeLogin.Text, suffixes.Text);
        PersistDraft();
        RefreshState();
    }

    private void RefreshState()
    {
        stateLabel.Text = saving ? "Сохраняем…" : editor.StateText();
        stateLabel.ForeColor = editor.ChangeCount() == 0 || saving ? SystemColors.GrayText : Color.DarkOrange;
        cancelButton.Enabled = !saving && (editor.Changed || editing is not null);
        saveButton.Enabled = !saving && editing is null;
        routeStatus.Text = services.Routing.Active
            ? "Браузеры: работают через Router, пока туннель подключён."
            : "Браузеры: маршрут через Router включится после подключения.";
    }

    private void UpdateSearchSource()
    {
        var fromGateway = controller.GatewaySuffixes;
        gatewaySuffixes.Text = fromGateway.Count > 0
            ? "Из текущего сеанса: " + string.Join(", ", fromGateway)
            : "Шлюз не передал суффиксы поиска";
        RefreshState();
    }

    private void CancelChanges()
    {
        if (editing is not null)
        {
            NewSite();
            settingsNote.Text = "Правка отменена.";
            return;
        }

        if (!editor.Changed)
        {
            return;
        }

        editor.Revert();
        ChangedDraft();
        settingsNote.Text = "Изменения черновика отменены.";
    }

    // ---- Rules ----

    private int? SelectedIndex()
    {
        var row = table.SelectedRows.Count > 0 ? table.SelectedRows[0].Index : -1;
        return row >= 0 && row < shown.Count ? shown[row] : null;
    }

    private void SelectRule()
    {
        if (SelectedIndex() is not { } index)
        {
            settingsNote.Text = "Выберите доступ в списке.";
            return;
        }

        var rule = editor.Draft.Sites[index];
        editing = index;
        domain.Text = rule.Domain;
        tree.Checked = rule.Scope == SiteScope.Tree;
        ports.Text = editor.Draft.PortsOf(rule).Label;
        shortName.Checked = rule.Alias is not null;
        editBox.Visible = true;
        table.Enabled = editButton.Enabled = deleteButton.Enabled = false;
        settingsNote.Text = string.Empty;
        RefreshState();
        domain.Focus();
    }

    private void NewSite()
    {
        editing = null;
        domain.Text = string.Empty;
        ports.Text = "*";
        tree.Checked = false;
        shortName.Checked = false;
        editBox.Visible = false;
        table.Enabled = editButton.Enabled = deleteButton.Enabled = true;
        RefreshState();
    }

    private void PickPurpose()
    {
        if (purpose.SelectedIndex <= 0)
        {
            return;
        }

        if (purpose.SelectedIndex == 1)
        {
            ports.Text = "*";
        }
        else
        {
            var port = AccessPurpose.Named[purpose.SelectedIndex - 2].Port.ToString(CultureInfo.InvariantCulture);
            var current = ports.Text.Trim();
            var list = current is "*" or "" ? [] : current.Split(',').Select(part => part.Trim()).ToList();
            if (!list.Contains(port))
            {
                ports.Text = string.Join(", ", list.Append(port));
            }
        }

        purpose.SelectedIndex = 0;
    }

    private void EditRule()
    {
        if (editing is not { } index)
        {
            return;
        }

        editor.SetLists(beforeLogin.Text, suffixes.Text);
        if (editor.Edit(index, domain.Text, tree.Checked, ports.Text, shortName.Checked) is { } error)
        {
            settingsNote.Text = error;
            return;
        }

        settingsNote.Text = string.Empty;
        ChangedDraft(index);
    }

    private void RemoveRule()
    {
        if (editing is not null || SelectedIndex() is not { } index)
        {
            return;
        }

        editor.SetLists(beforeLogin.Text, suffixes.Text);
        editor.Remove(index);
        ChangedDraft();
    }

    // ---- Add ----

    private async Task ParseAsync()
    {
        var text = address.Text;
        ClearPreview();
        editor.SetLists(beforeLogin.Text, suffixes.Text);
        if (text.Trim().Length == 0 || System.Text.Encoding.UTF8.GetByteCount(text) > 32768)
        {
            preview.Text = "Вставьте до 64 адресов (32 КБ).";
            return;
        }

        var id = ++request;
        var known = controller.GatewaySuffixes.Concat(editor.Draft.SearchDomains ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);
        var payload = new JsonObject { ["text"] = text, ["suffixes"] = new JsonArray([.. known.Select(suffix => (JsonNode)suffix)]) };
        preview.Text = "Разбираем адреса…";
        var result = await services.Scripts.RunAsync("rules_windows.py", ["preview"], payload.ToJsonString(), TimeSpan.FromSeconds(50)).ConfigureAwait(true);
        if (id != request || text != address.Text)
        {
            return;
        }

        JsonObject? root = null;
        try
        {
            root = JsonNode.Parse(result.Output) as JsonObject;
        }
        catch (JsonException)
        {
            // Shown below.
        }

        var rows = root is null ? [] : PreviewRow.FromJson(root);
        if (rows.Count == 0)
        {
            preview.Text = root?["message"]?.GetValue<string>() ?? (result.Succeeded ? "Нет адресов." : "Разбор не запустился. Переустановите Router, если это повторяется.");
            return;
        }

        parsedText = text;
        ShowPreview(rows);
    }

    private void ShowPreview(IReadOnlyList<PreviewRow> rows)
    {
        items.Clear();
        previewList.SuspendLayout();
        previewList.Controls.Clear();
        var covered = 0;
        foreach (var row in rows)
        {
            if (row.Host is null)
            {
                previewList.Controls.Add(new Label { Text = "✕ " + row.Error, AutoSize = true, MaximumSize = new Size(Width0 - 30, 0), ForeColor = Color.Firebrick, Margin = new Padding(4) });
                continue;
            }

            var (cover, note, offerShort) = editor.Describe(row);
            var item = new PreviewItem(row, cover, offerShort, this);
            if (cover is not null)
            {
                covered++;
            }

            items.Add(item);
            previewList.Controls.Add(item.View(note));
        }

        previewList.ResumeLayout();
        previewTitle.Text = "Найдено: " + rows.Count.ToString(CultureInfo.InvariantCulture)
            + (covered > 0 ? " · уже разрешено: " + covered.ToString(CultureInfo.InvariantCulture) : string.Empty);
        previewBox.Visible = true;
        preview.Text = string.Empty;
        UpdatePreviewCount();
    }

    private void UpdatePreviewCount()
    {
        var count = items.Count(item => item.Selected);
        addButton.Text = "Добавить " + count.ToString(CultureInfo.InvariantCulture);
        addButton.Enabled = count > 0;
    }

    private void ClearPreview()
    {
        request++;
        parsedText = null;
        items.Clear();
        previewList.Controls.Clear();
        previewBox.Visible = false;
        preview.Text = string.Empty;
    }

    private void AddPreview()
    {
        if (parsedText != address.Text)
        {
            ClearPreview();
            return;
        }

        if (editing is not null)
        {
            settingsNote.Text = "Сначала завершите правку: «Готово» или «Отмена».";
            return;
        }

        editor.SetLists(beforeLogin.Text, suffixes.Text);
        string summary;
        try
        {
            var picks = new List<PreviewPick>();
            foreach (var item in items.Where(item => item.Selected))
            {
                picks.Add(item.Pick() ?? throw new FormatException("Выберите полное имя из найденных."));
            }

            summary = editor.Add(picks);
        }
        catch (FormatException error)
        {
            settingsNote.Text = error.Message;
            return;
        }

        ChangedDraft();
        address.Text = string.Empty;
        ClearPreview();
        settingsNote.Text = summary;
        address.Focus();
    }

    private async Task CheckAddressAsync()
    {
        var text = address.Text.Trim();
        if (text.Length == 0 || text.Contains('\n', StringComparison.Ordinal) || text.Length > 2048)
        {
            preview.Text = "Для проверки укажите один адрес.";
            return;
        }

        var id = ++request;
        preview.Text = "Проверяем соединение…";
        var payload = new JsonObject { ["text"] = text, ["suffixes"] = new JsonArray([.. controller.GatewaySuffixes.Select(suffix => (JsonNode)suffix)]) };
        var result = await services.Scripts.RunAsync("rules_windows.py", ["preview"], payload.ToJsonString(), TimeSpan.FromSeconds(50)).ConfigureAwait(true);
        if (id != request)
        {
            return;
        }

        PreviewRow? row = null;
        try
        {
            row = JsonNode.Parse(result.Output) is JsonObject root ? PreviewRow.FromJson(root).FirstOrDefault() : null;
        }
        catch (JsonException)
        {
            // Shown below.
        }

        if (row?.Host is not { } host)
        {
            preview.Text = row?.Error ?? "Проверка не завершена.";
            return;
        }

        await ProbeAsync(host, row.Port, id).ConfigureAwait(true);
    }

    private async Task ProbeAsync(string host, int port, int id)
    {
        if (controller.Snapshot.Phase != ConnectionPhase.Connected)
        {
            preview.Text = "Подключитесь, чтобы проверить доступность через туннель.";
            return;
        }

        preview.Text = "Проверяем соединение…";
        var text = await TunnelProbe.ConnectAsync(host, port).ConfigureAwait(true);
        if (id == request)
        {
            preview.Text = text;
        }
    }

    // ---- File menu ----

    /// <summary>Rule files usually come by mail or chat and land in «Загрузки»; the dialog starts there, not in Router's own folder.</summary>
    private static string Downloads() => WindowsPaths.Downloads;

    private void Import()
    {
        if (editing is not null)
        {
            settingsNote.Text = "Сначала завершите правку доступа.";
            return;
        }

        using var dialog = new OpenFileDialog { Filter = "JSON (*.json)|*.json|Все файлы (*.*)|*.*", InitialDirectory = Downloads() };
        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            ImportFile(dialog.FileName);
        }
    }

    /// <summary>«Импорт…» after the file is chosen; the window tests call it with a file.</summary>
    internal void ImportFile(string path)
    {
        byte[] data;
        try
        {
            var file = new FileInfo(path);
            data = file.Length > AccessEditor.ImportLimit ? [] : File.ReadAllBytes(file.FullName);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            settingsNote.Text = "Не удалось прочитать профиль рабочих сайтов.";
            return;
        }

        editor.SetLists(beforeLogin.Text, suffixes.Text);
        var before = editor.Draft.Clone();
        var note = editor.Import(data);
        var changed = !editor.Draft.Equals(before);
        if (changed)
        {
            ChangedDraft();
        }

        services.Log.Write("sites", "import " + Path.GetFileName(path) + " (" + data.Length + " bytes): " + note + " Rules now: " + editor.Draft.Sites.Count);
        settingsNote.Text = note;
    }

    private void Export()
    {
        editor.SetLists(beforeLogin.Text, suffixes.Text);
        using var dialog = new SaveFileDialog { FileName = "work-rules.json", Filter = "JSON (*.json)|*.json", InitialDirectory = Downloads() };
        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        try
        {
            File.WriteAllBytes(dialog.FileName, editor.Export());
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            settingsNote.Text = "Не удалось записать файл.";
        }
    }

    private void UndoSites()
    {
        if (editing is not null)
        {
            settingsNote.Text = "Сначала завершите правку доступа.";
            return;
        }

        try
        {
            editor.Replace(WorkProfile.Load(WindowsPaths.PreviousWorkSites));
            if (editor.Draft.Sites.Count == 0)
            {
                throw new FileNotFoundException();
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or FormatException)
        {
            editor.Replace(LoadSaved());
            settingsNote.Text = "Предыдущая версия правил отсутствует.";
            return;
        }

        ChangedDraft();
        settingsNote.Text = "Предыдущие правила загружены в черновик. Проверьте и сохраните.";
    }

    private static readonly TimeSpan SaveLimit = TimeSpan.FromSeconds(120);

    internal static string SaveText(ScriptResult result) =>
        result.Output.Length > 0 ? result.Output
        : result.TimedOut ? "Не сохранено: Check Point не ответил за 2 минуты. Повторите сохранение."
        : result.Code == -1 && result.Error.Length == 0 ? "Не сохранено: движок Router не запустился. Переустановите Router."
        : "Не сохранено: ошибка движка. Подробности в журнале (Диагностика → «Сохранить и открыть логи…»).";

    private async Task SaveAsync()
    {
        if (editing is not null)
        {
            settingsNote.Text = "Завершите правку кнопкой «Готово» или отмените её.";
            return;
        }

        editor.SetLists(beforeLogin.Text, suffixes.Text);
        PersistDraft();
        if (editor.Draft.Sites.Count == 0)
        {
            settingsNote.Text = "Добавьте хотя бы один доступ.";
            return;
        }

        var temporary = Path.Combine(WindowsPaths.DataDirectory, "draft-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            Directory.CreateDirectory(WindowsPaths.DataDirectory);
            File.WriteAllText(temporary, editor.Draft.ToJson(indented: true));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            settingsNote.Text = "Не удалось сохранить черновик.";
            return;
        }

        saving = true;
        RefreshState();
        // The first save asks Check Point for the gateway name; its signature check can be slow.
        settingsNote.Text = "Сохраняем. Первое сохранение сверяет имя шлюза с Check Point и может занять до минуты.";
        ScriptResult result;
        try
        {
            result = await services.Scripts.RunAsync("rules_windows.py", ["save", temporary], null, SaveLimit).ConfigureAwait(true);
        }
        finally
        {
            saving = false;
            try
            {
                File.Delete(temporary);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                // A stale draft copy holds no secrets.
            }
        }

        settingsNote.Text = SaveText(result);
        services.Log.Write("sites", result.Succeeded ? "saved"
            : result.TimedOut ? "save timed out"
            : "save refused: " + (result.Output.Length > 0 ? result.Output : result.ErrorLine));
        if (result.Succeeded)
        {
            editor.Saved();
            try
            {
                File.Delete(WindowsPaths.WorkSitesDraft);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                // The draft matches the saved profile and is ignored next time.
            }

            Saved?.Invoke(this, EventArgs.Empty);
        }

        RefreshState();
    }

    /// <summary>One row of the preview with its controls.</summary>
    private sealed class PreviewItem
    {
        private readonly PreviewRow row;
        private readonly WorkRule? covered;
        private readonly bool offerShort;
        private readonly AccessWindow owner;
        private readonly CheckBox check = new() { AutoSize = true, Margin = new Padding(4, 6, 2, 0) };
        private readonly ComboBox hostChoice = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 270 };
        private readonly ComboBox purpose = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 170 };
        private readonly CheckBox alias = new() { AutoSize = true, Margin = new Padding(8, 6, 0, 0) };
        private readonly List<int?> ports = [];

        public PreviewItem(PreviewRow row, WorkRule? covered, bool offerShort, AccessWindow owner)
        {
            this.row = row;
            this.covered = covered;
            this.offerShort = offerShort;
            this.owner = owner;
        }

        public bool Selected => check.Checked && check.Enabled;

        private bool CanNarrowInheritedRule => covered is not null && covered.Domain != row.Host;

        public Control View(string? note)
        {
            Control host;
            if (row.Choices.Count > 1)
            {
                hostChoice.Items.Add("Выберите полное имя");
                foreach (var choice in row.Choices)
                {
                    hostChoice.Items.Add(choice);
                }

                hostChoice.SelectedIndex = 0;
                hostChoice.SelectedIndexChanged += (_, _) =>
                {
                    check.Checked = hostChoice.SelectedIndex > 0;
                    owner.UpdatePreviewCount();
                };
                host = hostChoice;
            }
            else
            {
                host = new Label { Text = (row.Tree ? "*." : string.Empty) + row.Host, AutoSize = false, Width = 270, Height = 26, TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true };
            }

            // All ports is the default; one port is an explicit narrower choice.
            purpose.Items.Add(AccessPurpose.AnyPort);
            ports.Add(null);
            foreach (var (title, port) in AccessPurpose.Choices(row.Port, row.Scheme))
            {
                purpose.Items.Add(title);
                ports.Add(port);
            }

            purpose.SelectedIndex = 0;
            purpose.SelectedIndexChanged += (_, _) =>
            {
                if (CanNarrowInheritedRule)
                {
                    check.Enabled = purpose.SelectedIndex > 0;
                    check.Checked = check.Enabled;
                }

                owner.UpdatePreviewCount();
            };
            check.Checked = covered is null && row.Choices.Count == 1;
            check.CheckedChanged += (_, _) => owner.UpdatePreviewCount();

            var line = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 2, 0, 0) };
            line.Controls.AddRange([check, host, purpose]);
            if (offerShort)
            {
                alias.Text = "Короткое имя: " + (row.Alias ?? WorkRule.FirstLabel(row.Host!));
                alias.Checked = row.Alias is not null;
                line.Controls.Add(alias);
            }

            if (covered is not null)
            {
                check.Enabled = false;
                purpose.Enabled = CanNarrowInheritedRule;
                alias.Enabled = false;
            }

            if (note is null)
            {
                return line;
            }

            var detail = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(26, 0, 0, 4) };
            detail.Controls.Add(new Label { Text = note, AutoSize = true, ForeColor = SystemColors.GrayText, Margin = new Padding(0, 6, 8, 0) });
            if (covered is not null)
            {
                var probe = new Button { Text = "Проверить подключение", AutoSize = true, Font = new Font("Segoe UI", 8.5f) };
                probe.Click += async (_, _) => await owner.ProbeAsync(row.Host!, row.Port, ++owner.request).ConfigureAwait(true);
                detail.Controls.Add(probe);
            }

            var column = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Margin = new Padding(0) };
            column.Controls.AddRange([line, detail]);
            return column;
        }

        /// <summary>Null if the row has several names and none is chosen.</summary>
        public PreviewPick? Pick()
        {
            var host = row.Host!;
            if (row.Choices.Count > 1)
            {
                if (hostChoice.SelectedIndex <= 0)
                {
                    return null;
                }

                host = row.Choices[hostChoice.SelectedIndex - 1];
            }

            return new PreviewPick(row, host, ports[purpose.SelectedIndex], offerShort && alias.Checked);
        }
    }
}
