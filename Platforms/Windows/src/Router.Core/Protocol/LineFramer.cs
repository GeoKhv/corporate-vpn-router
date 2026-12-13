namespace Router.Core.Protocol;

/// <summary>
/// Splits the engine's stdout into lines. Python on Windows writes "\r\n", so a
/// trailing carriage return is dropped. A line longer than the limit stops the
/// attempt, as on macOS, instead of growing memory without bound.
/// </summary>
public sealed class LineFramer
{
    public const int DefaultLimit = 65536;

    private readonly int limit;
    private byte[] buffer = new byte[4096];
    private int length;

    public LineFramer(int limit = DefaultLimit)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        this.limit = limit;
    }

    /// <summary>Adds a chunk and returns every line it completed, without the line ending.</summary>
    public IReadOnlyList<byte[]> Push(ReadOnlySpan<byte> chunk)
    {
        var lines = new List<byte[]>();
        while (!chunk.IsEmpty)
        {
            var end = chunk.IndexOf((byte)'\n');
            Append(end < 0 ? chunk : chunk[..end]);
            if (end < 0)
            {
                break;
            }

            var size = length > 0 && buffer[length - 1] == (byte)'\r' ? length - 1 : length;
            lines.Add(buffer.AsSpan(0, size).ToArray());
            length = 0;
            chunk = chunk[(end + 1)..];
        }

        return lines;
    }

    private void Append(ReadOnlySpan<byte> part)
    {
        if (length + part.Length > limit)
        {
            throw new ProtocolException("ENGINE_OUTPUT_TOO_LONG");
        }

        if (length + part.Length > buffer.Length)
        {
            Array.Resize(ref buffer, Math.Min(limit, Math.Max(buffer.Length * 2, length + part.Length)));
        }

        part.CopyTo(buffer.AsSpan(length));
        length += part.Length;
    }
}
