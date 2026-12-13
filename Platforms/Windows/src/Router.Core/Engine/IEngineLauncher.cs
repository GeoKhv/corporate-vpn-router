namespace Router.Core.Engine;

/// <summary>Options of one login attempt.</summary>
public sealed record EngineStartOptions(bool BrowserLogin = false);

/// <summary>Starts session.py. Implementations wrap every start failure in <see cref="EngineStartException"/>.</summary>
public interface IEngineLauncher
{
    IEngineProcess Start(EngineStartOptions options);
}

/// <summary>A running engine: its stdout, its stdin and its exit.</summary>
public interface IEngineProcess : IDisposable
{
    /// <summary>The engine's stdout. Reads return 0 once the engine is gone.</summary>
    Stream Output { get; }

    /// <summary>The engine's stdin, for answers only.</summary>
    Stream Input { get; }

    /// <summary>Completes with the exit code.</summary>
    Task<int> Exited { get; }

    /// <summary>Stops the engine and its workers. Safe to call more than once.</summary>
    void Terminate();
}

/// <summary>The engine could not be started at all.</summary>
public sealed class EngineStartException : Exception
{
    public EngineStartException()
        : this("ENGINE_START_FAILED")
    {
    }

    public EngineStartException(string code)
        : base(code) => Code = code;

    public EngineStartException(string code, Exception innerException)
        : base(code, innerException) => Code = code;

    public string Code { get; }
}
