using Router.Core.Connection;
using Router.Core.Settings;
using Router.Core.Tests.Fakes;
using Router.Windows;
using static Router.App.Tests.Ui;

namespace Router.App.Tests;

/// <summary>
/// A whole sign-in through the main window, typed as a person types: login, «Подключить»,
/// the gateway's questions, code and password. The engine must get exactly what was typed,
/// the window must show each question once, keep its layout and never show a secret.
/// </summary>
public class SignInTests
{
    [Fact]
    public void Login_code_and_password_reach_the_engine_exactly_as_typed()
    {
        Run(() =>
        {
            var folder = Directory.CreateTempSubdirectory("cvr-signin-");
            var engine = new FakeEngine();
            var sitesPath = Path.Combine(folder.FullName, "work-sites.json");
            File.WriteAllText(sitesPath, """{"version":2,"sites":[{"domain":"superset.corp.example","scope":"exact","tcp":"*"}],"beforeLogin":[],"ports":[443]}""");
            using var controller = new ConnectionController(
                new ConnectionServices(engine, new FakeOfficialClient(), new MemoryLoginBook(), new MemoryPasswords(), new CountingSound(), new FakeBrowser()),
                SynchronizationContext.Current);
            var sync = new CheckPointSync(new EngineScripts(new EngineLayout(folder.FullName)));
            using var window = new MainWindow(controller, new AppSettings(Path.Combine(folder.FullName, "settings.json")), sync, sitesPath);
            controller.Changed += (_, snapshot) => window.Render(snapshot);
            window.Show();
            Pump();
            var size = window.ClientSize;
            var count = All(window).Count();
            void Check(string step)
            {
                Assert.True(Answers(window), "the window stopped answering at " + step);
                Assert.Equal(size, window.ClientSize);
                Assert.Equal(count, All(window).Count());
                AssertNoOverlap(window, step);
                AssertTextFits(window, step);
                Assert.True(All(window).OfType<Button>().Count(button => Shown(button) && button.Text == "Отменить вход") <= 1, "two «Отменить вход» at " + step);
                foreach (var text in new[] { "Код + пароль", "Ключ доступа в браузере", "Доступы…", "Диагностика…" })
                {
                    Assert.Single(All(window), control => control.Text == text);
                }

                Shot(window, "signin-" + step);
            }

            // Login, then Enter, as on the keyboard.
            var login = Find<TextBox>(window, box => box.PlaceholderText == "Рабочий логин");
            AssertInside(window, login);
            Type(login, "ivanov");
            Assert.Equal("ivanov", login.Text);
            Check("01-login-typed");
            PressEnter(login);

            engine.Emit("""{"stage":"verifying_gateway"}""");
            engine.Emit("""{"stage":"gateway_dns_verified"}""");
            Until(() => controller.Snapshot.Note.Contains("Адрес шлюза подтверждён", StringComparison.Ordinal), "the gateway step on screen");
            Check("02-connecting");

            // The login typed before connecting answers the gateway by itself.
            engine.Emit("""{"request":"username","prompt":"Логин","site":"vpn.corp.example","pin":"ab","realm":"otp"}""");
            Assert.Equal("\"ivanov\"", Wait(engine.NextReplyAsync()));

            // The code: a field, typed digits, Enter.
            engine.Emit("""{"request":"secret","prompt":"Введите код из SMS","factor":"otp"}""");
            Until(() => All(window).OfType<TextBox>().Any(box => Shown(box) && box.PlaceholderText != "Рабочий логин"), "the code field");
            var field = Find<TextBox>(window, box => box.PlaceholderText != "Рабочий логин");
            AssertInside(window, field);
            Check("03-code-asked");
            Type(field, "123456");
            Assert.True(field.UseSystemPasswordChar);
            Check("04-code-typed");
            PressEnter(field);
            Assert.Equal("\"123456\"", Wait(engine.NextReplyAsync()));
            Assert.Equal(string.Empty, field.Text);

            // The password: typed and sent with the button.
            engine.Emit("""{"request":"secret","prompt":"password:","factor":"password"}""");
            Until(() => All(window).OfType<Label>().Any(label => Shown(label) && label.Text == "Рабочий пароль"), "the password question");
            field = Find<TextBox>(window, box => box.PlaceholderText != "Рабочий логин");
            Type(field, "Pa ss\"1");
            Check("05-password-typed");
            Click(Find<Button>(window, button => button.Text == "Продолжить"));
            Assert.Equal("\"Pa ss\\u00221\"", Wait(engine.NextReplyAsync()));
            Assert.Equal(string.Empty, field.Text);
            Assert.DoesNotContain("123456", Texts(window), StringComparison.Ordinal);
            Assert.DoesNotContain("Pa ss", Texts(window), StringComparison.Ordinal);

            engine.Emit("""{"stage":"authenticated"}""");
            engine.Emit("""{"stage":"connected","socks_port":1090}""");
            Until(() => All(window).OfType<Button>().Any(button => Shown(button) && button.Text == "Отключить рабочий туннель"), "«Подключено» on screen");
            Assert.Equal(ConnectionPhase.Connected, controller.Snapshot.Phase);
            Assert.DoesNotContain(All(window).OfType<TextBox>(), box => Shown(box) && box.Text.Length > 0);
            Check("06-connected");

            Click(Find<Button>(window, button => button.Text == "Отключить рабочий туннель"));
            Until(() => All(window).OfType<Button>().Any(button => Shown(button) && button.Text == "Подключить"), "«Подключить» again");
            Check("07-disconnected");
            window.Dispose();
            folder.Delete(recursive: true);
        });
    }
}
