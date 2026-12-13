using Router.Core.Browser;
using Router.Core.Engine;
using Router.Core.Feedback;
using Router.Core.Logins;
using Router.Core.Official;
using Router.Core.Passwords;

namespace Router.Core.Connection;

/// <summary>What a login attempt needs from the operating system. Windows implementations live in Router.Windows.</summary>
public sealed record ConnectionServices(
    IEngineLauncher Launcher,
    IOfficialClient Official,
    ILoginBook Logins,
    IPasswordStore Passwords,
    IConnectionSound Sound,
    IBrowserLauncher Browser);
