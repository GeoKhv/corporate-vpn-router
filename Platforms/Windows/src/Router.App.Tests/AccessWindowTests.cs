using System.Text.Json.Nodes;
using Router.Core.Connection;
using Router.Core.Settings;
using Router.Core.Tests.Fakes;
using Router.Windows;
using static Router.App.Tests.Ui;

namespace Router.App.Tests;

/// <summary>
/// «Доступы» as a person uses it: open the window, import a file, look at the table.
/// A rule counts as imported only when its row is on screen. Version 0.2.2 reported a
/// successful import while the table stayed empty, so every check here is made on the
/// window itself, and a picture of each step is kept.
/// </summary>
[Collection("data folder")]
public class AccessWindowTests
{
    /// <summary>Two rules added by hand with «Добавить доступ», as on the PC where import failed.</summary>
    private static readonly JsonObject TypedByHand = Profile(
        [Rule("superset.corp.example"), Rule("owa.example"), Rule("db.corp.example", alias: "db")],
        []);

    /// <summary>A profile exported from Router on macOS: 16 rules, short names and names before login.</summary>
    private static readonly JsonObject FromMac = Profile(
        [
            Rule("corp.example", "tree"),
            Rule("owa.example", "tree"),
            Rule("superset.corp.example"),
            Rule("master1.corp.example", alias: "master1"),
            Rule("admin.testrwa.example", "tree"),
            Rule("testrwa.example"),
            Rule("log1.corp.example", alias: "log1"),
            Rule("kafka.corp.example", tcp: [9092]),
            Rule("pg.corp.example", tcp: [5432], alias: "pg"),
            Rule("git.corp.example", tcp: [22, 443], alias: "git"),
            Rule("grafana.corp.example"),
            Rule("jira.example"),
            Rule("wiki.example"),
            Rule("k8s.corp.example", tcp: [6443]),
            Rule("redis.corp.example", tcp: [6379]),
            Rule("db2.corp.example", alias: "db"),
        ],
        ["idp.example", "mypc.example", "my.example"]);

    [Fact]
    public void Imported_rules_appear_in_the_table_next_to_the_ones_typed_by_hand()
    {
        WithWindow(TypedByHand, window =>
        {
            var table = Table(window);
            Assert.Equal(["superset.corp.example", "owa.example", "db.corp.example"], Rows(table));
            Shot(window, "access-01-typed-by-hand");

            window.ImportFile(Write("rules-from-mac.json", FromMac));

            var rows = Rows(table);
            Assert.Equal(17, rows.Count);
            Assert.Equal(rows.Count, rows.Distinct().Count());
            Assert.Contains("superset.corp.example", rows);
            Assert.Contains("db.corp.example", rows);
            Assert.Contains("*.owa.example", rows);
            Assert.Contains("*.corp.example", rows);
            Assert.Contains("redis.corp.example", rows);
            AssertOnScreen(window, table);

            // The short name «db» stays with the rule typed by hand.
            Assert.Equal("db", Alias(table, "db.corp.example"));
            Assert.Equal("—", Alias(table, "db2.corp.example"));

            var note = Find<Label>(window, label => label.Text.StartsWith("Правил в файле: 16.", StringComparison.Ordinal));
            Assert.Contains("Добавлено: 14, обновлено: 1", note.Text, StringComparison.Ordinal);
            AssertInside(window, note);
            AssertInside(window, Find<Button>(window, button => button.Text == "Сохранить"));
            Assert.True(Answers(window));
            Shot(window, "access-02-imported");
        });

        // Closing and opening «Доступы» again shows the same rules: the draft is kept.
        WithWindow(TypedByHand, window =>
        {
            var table = Table(window);
            Assert.Equal(17, Rows(table).Count);
            AssertOnScreen(window, table);
            Shot(window, "access-03-reopened");
        }, keepDraft: true);
    }

    [Fact]
    public void A_file_exported_from_router_imports_the_same_way()
    {
        var exported = new JsonObject
        {
            ["kind"] = "work-rules",
            ["sites"] = FromMac["sites"]!.DeepClone(),
            ["ports"] = new JsonArray(443),
            ["searchDomains"] = new JsonArray("corp.example"),
        };

        WithWindow(TypedByHand, window =>
        {
            window.ImportFile(Write("work-rules.json", exported));

            Assert.Equal(17, Rows(Table(window)).Count);
            AssertOnScreen(window, Table(window));
            Shot(window, "access-04-router-export");
        });
    }

    [Fact]
    public void A_file_saved_with_a_byte_order_mark_imports()
    {
        WithWindow(TypedByHand, window =>
        {
            var path = Path.Combine(WindowsPaths.DataDirectory, "rules-notepad.json");
            File.WriteAllText(path, FromMac.ToJsonString(), new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            window.ImportFile(path);

            Assert.Equal(17, Rows(Table(window)).Count);
        });
    }

    [Fact]
    public void Importing_the_same_file_again_adds_nothing()
    {
        WithWindow(TypedByHand, window =>
        {
            var file = Write("rules-from-mac.json", FromMac);
            window.ImportFile(file);
            var once = Rows(Table(window));

            window.ImportFile(file);

            Assert.Equal(once, Rows(Table(window)));
            Assert.Contains(Texts(window).Split('\n'), text => text == "Правил в файле: 16. Все они уже есть в списке.");
        });
    }

    /// <summary>
    /// Version 0.2.8 on a real Windows desktop: the file gave db2.corp.example the short name
    /// «db», the import showed it, and «Сохранить» was refused by the engine without naming the rule.
    /// </summary>
    [Fact]
    public void A_short_name_the_engine_refuses_is_left_out_at_import_and_named()
    {
        WithWindow(Profile([Rule("superset.corp.example")], []), window =>
        {
            window.ImportFile(Write("rules-from-mac.json", FromMac));

            var table = Table(window);
            Assert.Equal(16, Rows(table).Count);
            Assert.Equal("—", Alias(table, "db2.corp.example"));
            Assert.Equal("pg", Alias(table, "pg.corp.example"));
            var note = Find<Label>(window, label => label.Text.StartsWith("Правил в файле: 16.", StringComparison.Ordinal));
            Assert.Contains("Добавлены без короткого имени: db2.corp.example (db).", note.Text, StringComparison.Ordinal);
            AssertInside(window, note);
            AssertOnScreen(window, table);
            Shot(window, "access-06-short-name-left-out");
        });
    }

    [Theory]
    [InlineData("empty.json", """{"version":2,"sites":[],"beforeLogin":[],"ports":[443]}""", "В файле нет правил. Список не изменён.")]
    [InlineData("export-empty.json", """{"kind":"work-rules","sites":[],"ports":[443],"searchDomains":[]}""", "В файле нет правил. Список не изменён.")]
    [InlineData("garbage.json", "это не json", "Не удалось прочитать профиль рабочих сайтов.")]
    public void A_file_without_rules_leaves_the_table_as_it_was_and_says_so(string name, string content, string expected)
    {
        WithWindow(TypedByHand, window =>
        {
            var path = Path.Combine(WindowsPaths.DataDirectory, name);
            File.WriteAllText(path, content);

            window.ImportFile(path);

            Assert.Equal(["superset.corp.example", "owa.example", "db.corp.example"], Rows(Table(window)));
            AssertOnScreen(window, Table(window));
            var note = Find<Label>(window, label => label.Text == expected);
            AssertInside(window, note);
            Shot(window, "access-05-" + Path.GetFileNameWithoutExtension(name));
        });
    }

    // ---- Window ----

    private static void WithWindow(JsonObject saved, Action<AccessWindow> test, bool keepDraft = false)
    {
        var data = WindowsPaths.DataDirectory;
        if (!keepDraft && Directory.Exists(data))
        {
            Directory.Delete(data, recursive: true);
        }

        Directory.CreateDirectory(data);
        File.WriteAllText(WindowsPaths.WorkSites, saved.ToJsonString());
        Run(() =>
        {
            var layout = new EngineLayout(data);
            var scripts = new EngineScripts(layout);
            var log = new DiagnosticLog(WindowsPaths.Log);
            using var routing = new BrowserRouting(WindowsPaths.WorkSites, WindowsPaths.ProxyRestore, scripts, log);
            var services = new TrayServices(routing, WindowsPaths.WorkSites, log, new CheckPointReport(layout), scripts, new AppSettings(WindowsPaths.Settings));
            using var controller = new ConnectionController(new ConnectionServices(new FakeEngine(), new FakeOfficialClient(), new MemoryLoginBook(), new MemoryPasswords(), new CountingSound(), new FakeBrowser()));
            using var window = new AccessWindow(services, controller);
            window.ShowAndActivate();
            Pump();
            test(window);
            Assert.True(Answers(window), "«Доступы» stopped answering");
            window.Dispose();
        });
    }

    private static DataGridView Table(Control window) => Find<DataGridView>(window, _ => true);

    private static List<string> Rows(DataGridView table) =>
        [.. table.Rows.Cast<DataGridViewRow>().Select(row => (string)row.Cells[0].Value!)];

    private static string Alias(DataGridView table, string host) =>
        (string)table.Rows.Cast<DataGridViewRow>().Single(row => (string)row.Cells[0].Value! == host).Cells[2].Value!;

    /// <summary>The table is in the window, shows its first rows and paints their text.</summary>
    private static void AssertOnScreen(Form window, DataGridView table)
    {
        AssertInside(window, table);
        Assert.True(table.DisplayedRowCount(false) >= Math.Min(table.Rows.Count, 4), $"only {table.DisplayedRowCount(false)} of {table.Rows.Count} rows are visible");
        var body = new Rectangle(0, table.ColumnHeadersHeight, table.Width, table.Height - table.ColumnHeadersHeight);
        Assert.True(Ink(table, body) > 150 * Math.Min(table.Rows.Count, 4) / 4, "the table paints no rows");
    }

    // ---- Files ----

    private static string Write(string name, JsonObject content)
    {
        var path = Path.Combine(WindowsPaths.DataDirectory, name);
        File.WriteAllText(path, content.ToJsonString());
        return path;
    }

    private static JsonObject Profile(JsonObject[] sites, string[] beforeLogin) => new()
    {
        ["version"] = 2,
        ["sites"] = new JsonArray([.. sites]),
        ["beforeLogin"] = new JsonArray([.. beforeLogin.Select(name => (JsonNode)name)]),
        ["ports"] = new JsonArray(443),
    };

    private static JsonObject Rule(string domain, string scope = "exact", string? alias = null, int[]? tcp = null)
    {
        var rule = new JsonObject { ["domain"] = domain, ["scope"] = scope, ["tcp"] = tcp is null ? "*" : new JsonArray([.. tcp.Select(port => (JsonNode)port)]) };
        if (alias is not null)
        {
            rule["alias"] = alias;
        }

        return rule;
    }
}
