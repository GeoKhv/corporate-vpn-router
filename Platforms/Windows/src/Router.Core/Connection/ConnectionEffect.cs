namespace Router.Core.Connection;

/// <summary>Work the state machine asks for. The controller performs it.</summary>
public abstract record ConnectionEffect
{
    /// <summary>Answers may be secrets: never printed.</summary>
    public sealed override string ToString() => GetType().Name;
}

public sealed record SendReply(string Value) : ConnectionEffect;

public sealed record CheckOfficialClient(bool CheckPort) : ConnectionEffect;

public sealed record CloseOfficialClient(bool CheckPort) : ConnectionEffect;

/// <summary>Opens the gateway's sign-in page in the default browser and answers with the browser's path.</summary>
public sealed record OpenBrowser(Uri Address) : ConnectionEffect;

public sealed record StopEngine : ConnectionEffect
{
    public static StopEngine Instance { get; } = new();
}

public sealed record PlayConnectedSound : ConnectionEffect
{
    public static PlayConnectedSound Instance { get; } = new();
}
