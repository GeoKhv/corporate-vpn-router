using System.Text;
using Router.Core.Connection;
using Router.Core.Protocol;
using Router.Core.Settings;
using Router.Core.Tests.Fakes;
using Router.Windows;

namespace Router.App.Tests;

/// <summary>
/// The real window on a real Windows desktop. Versions up to 0.2.2 sized the window to its
/// contents: on the gateway's questions it kept re-measuring itself, stopped painting, left
/// copies of the «Код + пароль» row behind, moved the buttons and never showed the input
/// field. These tests walk the window through every state many times and check that nothing
/// moves, nothing overlaps, every row exists once and the window keeps answering.
/// With CVR_WINDOW_SHOTS set, each state is also saved as a picture for a person to look at.
/// </summary>
public class MainWindowLayoutTests
{
    private const string Fingerprint = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    /// <summary>One sign-in as the engine sends it, from «Подключить» to the tunnel and back.</summary>
    private static readonly (string Name, string[] Lines)[] Script =
    [
        ("01-connecting", ["""{"stage":"verifying_gateway"}"""]),
        ("02-gateway-checked", ["""{"stage":"gateway_dns_verified"}"""]),
        ("03-trust", ["{\"request\":\"trust\",\"prompt\":\"vpn.corp.example (192.0.2.10)\\nSHA-256 CA: " + Fingerprint + "\"}"]),
        ("04-login", ["""{"request":"username","prompt":"Логин","site":"vpn.corp.example","pin":"ab","realm":"otp"}"""]),
        ("05-code", ["""{"request":"secret","prompt":"Введите код из SMS","factor":"otp"}"""]),
        ("06-password", ["""{"request":"secret","prompt":"password:","factor":"password"}"""]),
        ("07-ambiguous", ["""{"request":"secret","prompt":"password:","factor":"ambiguous_after_otp"}"""]),
        ("08-other-ca", ["""{"request":"gateway_fingerprint","prompt":"Для vpn.corp.example нужен другой удостоверяющий центр. Введите SHA-256 сертификата CA шлюза из доверенного канала ИТ. Если его нет, отмените вход."}"""]),
        ("09-authenticated", ["""{"stage":"authenticated"}"""]),
        ("10-connected", ["""{"stage":"connected","socks_port":1090}"""]),
        ("11-failed", ["""{"stage":"failed","code":"OFFICIAL_CLIENT_MISSING"}"""]),
    ];

    [Fact]
    public void Every_state_keeps_one_layout_and_the_window_keeps_answering()
    {
        RunInWindow(window =>
        {
            var size = window.ClientSize;
            // Rows of the window never move; inside the question box parts follow each other.
            var places = All(window).Where(control => control.Parent == window).ToDictionary(control => control, control => control.Bounds);
            for (var round = 0; round < 25; round++)
            {
                window.Render(Idle());
                Pump();
                foreach (var (name, snapshot) in Snapshots())
                {
                    window.Render(snapshot);
                    Pump();

                    var where = $"round {round}, state {name}";
                    Assert.True(Answers(window), "the window stopped answering at " + where);
                    Assert.Equal(size, window.ClientSize);
                    foreach (var (control, bounds) in places)
                    {
                        Assert.True(bounds == control.Bounds, $"{Describe(control)} moved from {bounds} to {control.Bounds} at {where}");
                    }

                    AssertNoOverlap(window, where);
                    Ui.AssertTextFits(window, where);
                    Assert.True(All(window).OfType<Button>().Count(button => Shown(button) && button.Text == "Отменить вход") <= 1, "two «Отменить вход» at " + where);
                    if (name is "05-code" or "06-password")
                    {
                        Assert.DoesNotContain(StatusTexts.TrustNote, Texts(window), StringComparison.Ordinal);
                    }

                    if (name == "11-failed")
                    {
                        // The reason of the failure, not a note about Check Point, is what the window says.
                        Assert.Contains(snapshot.Note, Texts(window), StringComparison.Ordinal);
                    }
                    if (round == 0)
                    {
                        Shot(window, name);
                    }
                }
            }
        });
    }

    [Fact]
    public void Each_row_exists_once()
    {
        RunInWindow(window =>
        {
            foreach (var (_, snapshot) in Snapshots().Concat(Snapshots()))
            {
                window.Render(snapshot);
                Pump();
            }

            foreach (var text in new[] { "Код + пароль", "Ключ доступа в браузере", "Доступы…", "Диагностика…" })
            {
                Assert.Single(All(window), control => control.Text == text);
            }
        });
    }

    [Theory]
    [InlineData("""{"request":"username","prompt":"Логин","site":"vpn.corp.example","pin":"ab","realm":"otp"}""")]
    [InlineData("""{"request":"secret","prompt":"Введите код из SMS","factor":"otp"}""")]
    [InlineData("""{"request":"secret","prompt":"password:","factor":"password"}""")]
    [InlineData("""{"request":"gateway_fingerprint","prompt":"Введите SHA-256 сертификата CA шлюза."}""")]
    public void A_question_that_needs_text_shows_a_field_to_type_in(string request)
    {
        RunInWindow(window =>
        {
            window.Render(Answered(request));
            Pump();

            var field = Find<TextBox>(window, box => box.PlaceholderText != "Рабочий логин");
            Assert.True(field.Enabled);
            AssertInside(window, field);
            AssertInside(window, Find<Button>(window, button => button.Text is "Продолжить" or "Подтвердить"));
            AssertInside(window, Find<Button>(window, button => button.Text == "Отменить вход"));
        });
    }

    [Fact]
    public void The_gateway_binding_question_explains_itself_and_groups_the_fingerprint()
    {
        RunInWindow(window =>
        {
            window.Render(Snapshots().Single(state => state.Name == "03-trust").Snapshot);
            Pump();

            AssertInside(window, Find<Label>(window, label => label.Text == "Подтвердите привязку к шлюзу"));
            AssertInside(window, Find<Button>(window, button => button.Text == "Подтвердить"));
            Assert.DoesNotContain(Fingerprint, Texts(window), StringComparison.Ordinal);
            Assert.Contains("9f86d081 884c7d65", Texts(window), StringComparison.Ordinal);
            Assert.Contains(StatusTexts.TrustNote, Texts(window), StringComparison.Ordinal);
        });
    }

    [Fact]
    public void The_activity_line_counts_and_warns_when_the_gateway_is_silent()
    {
        RunInWindow(window =>
        {
            var now = new DateTime(2026, 12, 11, 18, 0, 0, DateTimeKind.Utc);
            window.Now = () => now;
            window.Render(Snapshots().First().Snapshot);
            Pump();

            now = now.AddSeconds(10);
            window.ShowActivity();
            Assert.Contains("Идёт подключение · 0:10", window.ActivityText, StringComparison.Ordinal);
            Assert.False(window.ActivityWarns);

            now = now.AddSeconds(35);
            window.ShowActivity();
            Assert.Contains("Шлюз не отвечает 0:45", window.ActivityText, StringComparison.Ordinal);
            Assert.Contains("через 1:15", window.ActivityText, StringComparison.Ordinal);
            Assert.True(window.ActivityWarns);
            Shot(window, "12-silent-gateway");

            window.Render(Snapshots().Skip(1).First().Snapshot);
            Pump();
            Assert.False(window.ActivityWarns);

            window.Render(Idle());
            Pump();
            Assert.Equal(string.Empty, window.ActivityText);
        });
    }

    [Fact]
    public void A_snapshot_from_another_thread_is_drawn_on_the_window_thread()
    {
        RunInWindow(window =>
        {
            var trust = Snapshots().Single(state => state.Name == "03-trust").Snapshot;
            var worker = new Thread(() => window.Render(trust));
            worker.Start();
            worker.Join();
            Pump();

            AssertInside(window, Find<Button>(window, button => button.Text == "Подтвердить"));
        });
    }

    // ---- Script ----

    private static IEnumerable<(string Name, ConnectionSnapshot Snapshot)> Snapshots()
    {
        var machine = new ConnectionMachine(new MemoryLoginBook(), new MemoryPasswords());
        machine.Begin();
        foreach (var (name, lines) in Script)
        {
            if (name == "09-authenticated")
            {
                // A fresh attempt, so a question left unanswered does not hold the next stage.
                machine = new ConnectionMachine(new MemoryLoginBook(), new MemoryPasswords());
                machine.Begin();
            }

            foreach (var line in lines)
            {
                machine.Apply(EngineProtocol.Parse(Encoding.UTF8.GetBytes(line))!);
            }

            yield return (name, machine.Snapshot);
        }
    }

    private static ConnectionSnapshot Idle() => new ConnectionMachine(new MemoryLoginBook(), new MemoryPasswords()).Snapshot;

    private static ConnectionSnapshot Answered(string request)
    {
        var machine = new ConnectionMachine(new MemoryLoginBook(), new MemoryPasswords());
        machine.Begin();
        machine.Apply(EngineProtocol.Parse(Encoding.UTF8.GetBytes(request))!);
        Assert.NotNull(machine.Snapshot.Prompt);
        return machine.Snapshot;
    }

    // ---- Window ----

    private static void RunInWindow(Action<MainWindow> test)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            var folder = Directory.CreateTempSubdirectory("cvr-window-");
            try
            {
                Application.EnableVisualStyles();
                var controller = new ConnectionController(new ConnectionServices(new FakeEngine(), new FakeOfficialClient(), new MemoryLoginBook(), new MemoryPasswords(), new CountingSound(), new FakeBrowser()));
                var sync = new CheckPointSync(new EngineScripts(new EngineLayout(folder.FullName)));
                using var window = new MainWindow(controller, new AppSettings(Path.Combine(folder.FullName, "settings.json")), sync, Path.Combine(folder.FullName, "work-sites.json"));
                window.Show();
                Pump();
                test(window);
                Assert.True(Answers(window), "the window stopped processing messages");
            }
            catch (Exception error)
            {
                failure = error;
            }
            finally
            {
                folder.Delete(recursive: true);
            }
        })
        {
            IsBackground = true,
        };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(120)), "the window thread hung");
        if (failure is not null)
        {
            throw new Xunit.Sdk.XunitException(failure.ToString());
        }
    }

    /// <summary>Lets the window lay out and paint, as it would between two messages.</summary>
    private static void Pump()
    {
        for (var i = 0; i < 6; i++)
        {
            Application.DoEvents();
            Thread.Sleep(5);
        }
    }

    /// <summary>A posted call runs within a second: the window is not stuck.</summary>
    private static bool Answers(Control window)
    {
        var answered = false;
        window.BeginInvoke(() => answered = true);
        var until = DateTime.UtcNow.AddSeconds(1);
        while (!answered && DateTime.UtcNow < until)
        {
            Application.DoEvents();
            Thread.Sleep(5);
        }

        return answered;
    }

    private static void Shot(Form window, string name)
    {
        if (Environment.GetEnvironmentVariable("CVR_WINDOW_SHOTS") is not { Length: > 0 } folder)
        {
            return;
        }

        Directory.CreateDirectory(folder);
        using var picture = new Bitmap(window.Width, window.Height);
        window.DrawToBitmap(picture, new Rectangle(Point.Empty, window.Size));
        picture.Save(Path.Combine(folder, name + ".png"), System.Drawing.Imaging.ImageFormat.Png);
    }

    // ---- Checks ----

    /// <summary>Every shown text fits its box: nothing ends in «…» or is cut by the box.</summary>
    private static void AssertNoOverlap(Control parent, string where)
    {
        var shown = parent.Controls.Cast<Control>().Where(Shown).ToList();
        for (var i = 0; i < shown.Count; i++)
        {
            Assert.True(new Rectangle(Point.Empty, parent.ClientSize).Contains(shown[i].Bounds), $"{Describe(shown[i])} sticks out of {Describe(parent)} at {where}");
            for (var j = i + 1; j < shown.Count; j++)
            {
                Assert.False(shown[i].Bounds.IntersectsWith(shown[j].Bounds), $"{Describe(shown[i])} overlaps {Describe(shown[j])} at {where}");
            }

            AssertNoOverlap(shown[i], where);
        }
    }

    private static void AssertInside(Form window, Control control)
    {
        Assert.True(Shown(control), Describe(control) + " is hidden");
        var bounds = window.RectangleToClient(control.RectangleToScreen(control.ClientRectangle));
        Assert.True(window.ClientRectangle.Contains(bounds), $"{Describe(control)} at {bounds} is outside the window {window.ClientRectangle}");
    }

    private static string Describe(Control control) => $"{control.GetType().Name} «{control.Text}»";

    private static T Find<T>(Control root, Func<T, bool> match)
        where T : Control =>
        All(root).OfType<T>().Where(Shown).Single(match);

    private static IEnumerable<Control> All(Control root) =>
        root.Controls.Cast<Control>().SelectMany(child => All(child).Prepend(child));

    private static string Texts(Control root) =>
        string.Join("\n", All(root).Where(Shown).Select(control => control.Text));

    private static bool Shown(Control control)
    {
        for (var current = control; current is not null; current = current.Parent)
        {
            if (!current.Visible)
            {
                return false;
            }
        }

        return true;
    }
}
