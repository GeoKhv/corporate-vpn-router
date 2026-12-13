namespace Router.Core.Sites;

/// <summary>The TCP ports of one rule: any port ("*") or a list. The same as TCPPorts on macOS.</summary>
public sealed class TcpPorts : IEquatable<TcpPorts>
{
    public const int MaxPorts = 32;

    private TcpPorts(bool any, int[] ports)
    {
        IsAny = any;
        Ports = ports;
    }

    public static TcpPorts Any { get; } = new(any: true, []);

    public bool IsAny { get; }

    public IReadOnlyList<int> Ports { get; }

    /// <summary>"*" or "443, 22", as typed in the edit box.</summary>
    public string Label => IsAny ? "*" : string.Join(", ", Ports);

    /// <summary>Sorted and without repeats, as the macOS editor writes a changed rule.</summary>
    public static TcpPorts Of(IEnumerable<int> ports) => new(any: false, [.. ports.Distinct().Order()]);

    /// <summary>The list as read from a file, in its order.</summary>
    public static TcpPorts Exactly(IEnumerable<int> ports) => new(any: false, [.. ports]);

    /// <summary>Parses "*" or comma-separated ports. Null if the text is not 1–32 valid ports.</summary>
    public static TcpPorts? Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var raw = text.Trim();
        if (raw == "*")
        {
            return Any;
        }

        var tokens = raw.Split(',');
        var ports = new List<int>();
        foreach (var token in tokens)
        {
            if (!int.TryParse(token.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535)
            {
                return null;
            }

            ports.Add(port);
        }

        return ports.Count is >= 1 and <= MaxPorts ? Of(ports) : null;
    }

    /// <summary>True if every port of <paramref name="other"/> is allowed here.</summary>
    public bool Covers(TcpPorts other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return IsAny || (!other.IsAny && other.Ports.All(Ports.Contains));
    }

    public bool Equals(TcpPorts? other) =>
        other is not null && IsAny == other.IsAny && Ports.SequenceEqual(other.Ports);

    public override bool Equals(object? obj) => Equals(obj as TcpPorts);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(IsAny);
        foreach (var port in Ports)
        {
            hash.Add(port);
        }

        return hash.ToHashCode();
    }

    public override string ToString() => Label;
}
