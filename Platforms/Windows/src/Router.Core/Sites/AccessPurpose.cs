using System.Globalization;

namespace Router.Core.Sites;

/// <summary>What a TCP port is for, as shown in «Доступы». The same texts as AccessPurpose on macOS.</summary>
public static class AccessPurpose
{
    public static IReadOnlyList<(string Name, int Port)> Named { get; } =
        [("Веб", 443), ("Веб", 80), ("SSH", 22), ("Kubernetes", 6443), ("Postgres", 5432), ("Redis", 6379), ("Kafka", 9092)];

    public const string AnyPort = "Все порты (*)";

    public const string AnyTcp = "Любой TCP";

    /// <summary>"Веб · 443". The scheme only refines nonstandard ports.</summary>
    public static string Label(int port, string scheme = "")
    {
        ArgumentNullException.ThrowIfNull(scheme);
        var number = port.ToString(CultureInfo.InvariantCulture);
        if (port == 6443)
        {
            return "Kubernetes · 6443";
        }

        switch (scheme)
        {
            case "https" or "http":
                return "Веб · " + number;
            case "ssh":
                return "SSH · " + number;
            case "postgresql":
                return "Postgres · " + number;
            case "redis":
                return "Redis · " + number;
        }

        foreach (var (name, known) in Named)
        {
            if (known == port)
            {
                return name + " · " + number;
            }
        }

        return "TCP · " + number;
    }

    /// <summary>The «Для чего» column: "Любой TCP" or "Веб 443, SSH 22".</summary>
    public static string Label(TcpPorts ports)
    {
        ArgumentNullException.ThrowIfNull(ports);
        return ports.IsAny
            ? AnyTcp
            : string.Join(", ", ports.Ports.Order().Select(port => Label(port).Replace(" · ", " ", StringComparison.Ordinal)));
    }

    /// <summary>The choices of a preview row: the detected purpose first or in place of the standard one.</summary>
    public static IReadOnlyList<(string Title, int Port)> Choices(int detected, string scheme)
    {
        var options = Named.Select(item => (Title: Label(item.Port), item.Port)).ToList();
        var found = (Title: Label(detected, scheme), Port: detected);
        var index = options.FindIndex(item => item.Port == detected);
        if (index >= 0)
        {
            options[index] = found;
        }
        else
        {
            options.Insert(0, found);
        }

        return options;
    }
}
