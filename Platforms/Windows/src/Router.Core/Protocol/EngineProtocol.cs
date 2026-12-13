using System.Buffers;
using System.Collections.Frozen;
using System.Text;
using System.Text.Json;

namespace Router.Core.Protocol;

/// <summary>
/// The only place that knows the wire format of session.py: one JSON object per line
/// on its stdout, and one JSON string per line on its stdin for each request.
/// </summary>
public static class EngineProtocol
{
    /// <summary>session.py reads at most this many bytes per answer, newline included.</summary>
    public const int MaxReplyBytes = 8192;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly FrozenDictionary<string, RequestKind> Kinds = new Dictionary<string, RequestKind>(StringComparer.Ordinal)
    {
        ["username"] = RequestKind.Username,
        ["secret"] = RequestKind.Secret,
        ["challenge"] = RequestKind.Challenge,
        ["trust"] = RequestKind.Trust,
        ["gateway_fingerprint"] = RequestKind.GatewayFingerprint,
        ["switch_official"] = RequestKind.SwitchOfficial,
        ["check_official_gui"] = RequestKind.CheckOfficialGui,
        ["close_official_gui"] = RequestKind.CloseOfficialGui,
        ["browser"] = RequestKind.Browser,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>Reads one line. Returns null for anything that is not a known message object.</summary>
    public static EngineMessage? Parse(ReadOnlyMemory<byte> line)
    {
        JsonElement root;
        try
        {
            using var document = JsonDocument.Parse(line);
            root = document.RootElement.Clone();
        }
        catch (JsonException)
        {
            return null;
        }

        if (root.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        if (TryText(root, "transport_event", out var transport))
        {
            return new TransportEventMessage(transport, root);
        }

        if (TryText(root, "request", out var request))
        {
            var kind = Kinds.GetValueOrDefault(request, RequestKind.Unknown);
            return new EngineRequest(kind, request, TryText(root, "prompt", out var prompt) ? prompt : string.Empty, root);
        }

        if (root.TryGetProperty("identity", out var identity))
        {
            return identity.ValueKind == JsonValueKind.String ? new IdentityMessage(identity.GetString()!, root) : null;
        }

        return TryText(root, "stage", out var stage) ? new StageMessage(stage, root) : null;
    }

    /// <summary>Encodes one answer as a JSON string line, the only form the engine accepts.</summary>
    public static byte[] EncodeReply(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        try
        {
            // The JSON writer would silently replace a broken character; an answer is sent exactly or not at all.
            _ = StrictUtf8.GetByteCount(value);
        }
        catch (EncoderFallbackException error)
        {
            throw new ProtocolException("REPLY_NOT_TEXT", error);
        }

        var buffer = new ArrayBufferWriter<byte>(value.Length + 8);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStringValue(value);
        }

        if (buffer.WrittenCount + 1 > MaxReplyBytes)
        {
            throw new ProtocolException("REPLY_TOO_LONG");
        }

        var line = new byte[buffer.WrittenCount + 1];
        buffer.WrittenSpan.CopyTo(line);
        line[^1] = (byte)'\n';
        return line;
    }

    private static bool TryText(JsonElement root, string name, out string value)
    {
        if (root.TryGetProperty(name, out var element) && element.ValueKind == JsonValueKind.String)
        {
            value = element.GetString()!;
            return true;
        }

        value = string.Empty;
        return false;
    }
}
