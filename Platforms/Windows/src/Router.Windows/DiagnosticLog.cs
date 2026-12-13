using System.Globalization;
using System.Text;

namespace Router.Windows;

/// <summary>
/// A small local log for support: connection states, failure codes and engine crashes.
/// Never passwords, codes or answers: callers pass only those. Kept under 512 KB
/// with one previous file.
/// </summary>
public sealed class DiagnosticLog
{
    private const long Limit = 512 * 1024;
    private readonly string path;
    private readonly Lock gate = new();

    public DiagnosticLog(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        this.path = path;
    }

    public string Path => path;

    public void Write(string source, string message)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(message);
        var line = string.Create(CultureInfo.InvariantCulture, $"{DateTime.UtcNow:yyyy-MM-ddTHH:mm:ss.fffZ} {source}: {message.ReplaceLineEndings(" ")}{Environment.NewLine}");
        lock (gate)
        {
            try
            {
                Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
                if (File.Exists(path) && new FileInfo(path).Length > Limit)
                {
                    File.Move(path, path + ".1", overwrite: true);
                }

                File.AppendAllText(path, line, Encoding.UTF8);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                // Logging must never break a connection.
            }
        }
    }
}
