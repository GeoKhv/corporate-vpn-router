namespace Router.Core.Protocol;

/// <summary>The engine and the window disagree on the wire format. The attempt cannot go on.</summary>
public sealed class ProtocolException : Exception
{
    public ProtocolException()
        : this("PROTOCOL_ERROR")
    {
    }

    public ProtocolException(string code)
        : base(code) => Code = code;

    public ProtocolException(string code, Exception innerException)
        : base(code, innerException) => Code = code;

    /// <summary>Stable code for diagnostics, for example <c>ENGINE_OUTPUT_TOO_LONG</c>.</summary>
    public string Code { get; }
}
