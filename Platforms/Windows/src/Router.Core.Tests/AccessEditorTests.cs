using System.Text;
using System.Text.Json.Nodes;
using Router.Core.Sites;

namespace Router.Core.Tests;

public class AccessEditorTests
{
    private static WorkProfile Profile(string json) => WorkProfile.Parse(Encoding.UTF8.GetBytes(json));

    private static WorkProfile Basic() => Profile("""{"version":1,"sites":[{"domain":"corp.example","scope":"tree"}],"beforeLogin":["vpn.corp.example"],"ports":[443]}""");

    private static PreviewRow Row(string host, int port = 443, string scheme = "https", bool tree = false, string? alias = null) =>
        new(host, [host], tree, alias, scheme, port, null);

    [Fact]
    public void Preview_rows_come_from_the_parser_output()
    {
        var rows = PreviewRow.FromJson(JsonNode.Parse("""{"rows":[{"host":"db.corp.example","port":5432,"scheme":"postgresql","assumed":true,"tree":false},{"error":"Нужно рабочее DNS-имя."},{"host":"jira.a.example","port":443,"scheme":"https","tree":false,"choices":["jira.a.example","jira.b.example"],"alias":"jira"}]}""")!.AsObject());

        Assert.Equal(3, rows.Count);
        Assert.Equal(5432, rows[0].Port);
        Assert.Equal("Нужно рабочее DNS-имя.", rows[1].Error);
        Assert.Equal(2, rows[2].Choices.Count);
        Assert.Equal("jira", rows[2].Alias);
    }

    [Fact]
    public void A_name_already_covered_is_described_and_not_added_again()
    {
        var editor = new AccessEditor(Profile("""{"version":2,"sites":[{"domain":"corp.example","scope":"tree","tcp":"*"}],"beforeLogin":[],"ports":[443]}"""));
        var row = Row("wiki.corp.example");

        var (covered, note, offer) = editor.Describe(row);

        Assert.Equal("corp.example", covered!.Domain);
        Assert.Equal("уже есть: *.corp.example", note);
        Assert.False(offer);
        Assert.Equal("Новых правил нет.", editor.Add([new PreviewPick(row, row.Host!, null, false)]));
        Assert.False(editor.Changed);
    }

    [Fact]
    public void A_rule_limited_to_some_ports_does_not_count_as_covering_all_ports()
    {
        var editor = new AccessEditor(Basic());

        Assert.Null(editor.Describe(Row("wiki.corp.example")).Covered);
    }

    [Fact]
    public void A_narrower_port_on_a_covered_name_adds_an_exact_rule()
    {
        var editor = new AccessEditor(Basic());
        var row = Row("db.corp.example", 5432, "postgresql");

        var summary = editor.Add([new PreviewPick(row, row.Host!, 5432, ShortName: true)]);

        Assert.Equal("Добавлено: 1", summary);
        Assert.Equal(new WorkRule("db.corp.example", SiteScope.Exact, TcpPorts.Of([5432]), "db"), editor.Draft.Sites[^1]);
        Assert.Equal(2, editor.Draft.Version);
        Assert.Equal("1 изменение не сохранено", editor.StateText());
    }

    [Fact]
    public void Same_name_gets_its_ports_extended()
    {
        var editor = new AccessEditor(Profile("""{"version":2,"sites":[{"domain":"git.example","scope":"exact","tcp":[443]}],"beforeLogin":[],"ports":[443]}"""));
        var row = Row("git.example", 22, "ssh");

        Assert.Equal("дополнены порты: 1", editor.Add([new PreviewPick(row, row.Host!, 22, false)]));
        Assert.Equal(TcpPorts.Of([22, 443]), editor.Draft.Sites[0].Tcp);
    }

    [Fact]
    public void Names_before_login_and_taken_short_names_are_refused()
    {
        var editor = new AccessEditor(Profile("""{"version":2,"sites":[{"domain":"git.a.example","scope":"exact","alias":"git"}],"beforeLogin":["vpn.example"],"ports":[443]}"""));

        Assert.Throws<FormatException>(() => editor.Add([new PreviewPick(Row("vpn.example"), "vpn.example", null, false)]));
        var error = Assert.Throws<FormatException>(() => editor.Add([new PreviewPick(Row("git.b.example"), "git.b.example", null, true)]));
        Assert.Equal("Алиас уже занят.", error.Message);
        Assert.False(editor.Changed);
    }

    [Fact]
    public void Edit_checks_name_ports_and_uniqueness()
    {
        var editor = new AccessEditor(Profile("""{"version":1,"sites":[{"domain":"a.example","scope":"exact"},{"domain":"b.example","scope":"exact"}],"beforeLogin":[],"ports":[443]}"""));

        Assert.Equal("Введите полное DNS-имя. Маску задайте флажком «С поддоменами».", editor.Edit(0, "*.a.example", false, "*", false));
        Assert.Equal("Укажите TCP-порты через запятую или *.", editor.Edit(0, "a.example", false, "ssh", false));
        Assert.Equal("Имя или короткое имя уже используется в другом доступе.", editor.Edit(0, "b.example", false, "*", false));
        Assert.Null(editor.Edit(0, "A.Example", true, "443", true));
        // The profile's own ports stay implicit, as on macOS.
        Assert.Equal(new WorkRule("a.example", SiteScope.Tree, null, "a"), editor.Draft.Sites[0]);
        Assert.Equal(2, editor.Draft.Version);
    }

    [Fact]
    public void Lists_count_as_one_change_each()
    {
        var editor = new AccessEditor(Basic());
        editor.SetLists("vpn.corp.example, login.example", "corp.example");

        Assert.Equal(["vpn.corp.example", "login.example"], editor.Draft.BeforeLogin);
        Assert.Equal(["corp.example"], editor.Draft.SearchDomains!);
        Assert.Equal("2 изменения не сохранены", editor.StateText());
        editor.SetLists("vpn.corp.example", string.Empty);
        Assert.Null(editor.Draft.SearchDomains);
        Assert.Equal("Все изменения сохранены", editor.StateText());
    }

    [Fact]
    public void Draft_file_is_used_only_for_the_profile_it_was_made_from()
    {
        var path = Path.Combine(Path.GetTempPath(), "cvr-draft-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var editor = new AccessEditor(Basic());
            editor.SetLists("vpn.corp.example", "corp.example");
            editor.WriteDraft(path);

            Assert.Equal(editor.Draft, AccessEditor.ReadDraft(path, Basic()));
            Assert.Null(AccessEditor.ReadDraft(path, Profile("""{"version":1,"sites":[{"domain":"other.example","scope":"tree"}],"beforeLogin":[],"ports":[443]}""")));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Saved_makes_the_draft_the_new_base()
    {
        var editor = new AccessEditor(Basic());
        editor.Remove(0);
        Assert.True(editor.Changed);

        editor.Saved();

        Assert.False(editor.Changed);
        Assert.Equal("Все изменения сохранены", editor.StateText());
    }
}
