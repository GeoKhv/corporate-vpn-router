using Router.Core.Protocol;

namespace Router.Core.Connection;

public enum ConnectionPhase
{
    Idle,
    Connecting,
    AwaitingInput,
    Connected,
    Stopping,
    Failed,
}

public enum InputMode
{
    /// <summary>Only a button, for example a confirmation.</summary>
    None,
    Text,

    /// <summary>Masked field. Every gateway challenge is shown this way.</summary>
    Secret,
}

/// <summary>A question the user answers in the window.</summary>
public sealed record PromptRequest(
    RequestKind Kind,
    string Title,
    string? Detail,
    string? Placeholder,
    InputMode Input,
    string SubmitLabel,
    bool CanRemember = false);

/// <summary>Everything the window shows. Immutable: a new value means a change.</summary>
public sealed record ConnectionSnapshot(
    ConnectionPhase Phase,
    string Title,
    string Note,
    bool CanConnect,
    PromptRequest? Prompt = null,
    string? FailureCode = null)
{
    public bool CanDisconnect => Phase is ConnectionPhase.Connecting or ConnectionPhase.AwaitingInput or ConnectionPhase.Connected;
}
