using System.Drawing.Drawing2D;
using Router.Core.Connection;

namespace Router.App;

/// <summary>The app icon with a small state dot: none when idle, amber while connecting, green when connected, red on error.</summary>
internal sealed class TrayIcons : IDisposable
{
    private readonly Icon idle;
    private readonly Icon connecting;
    private readonly Icon connected;
    private readonly Icon failed;

    public TrayIcons()
    {
        var size = SystemInformation.SmallIconSize;
        using var stream = typeof(TrayIcons).Assembly.GetManifestResourceStream("Router.App.Router.ico")!;
        idle = new Icon(stream, size);
        connecting = WithDot(idle, Amber);
        connected = WithDot(idle, Green);
        failed = WithDot(idle, Red);
    }

    private static Color Amber => Color.FromArgb(245, 166, 35);

    private static Color Green => Color.FromArgb(46, 204, 64);

    private static Color Red => Color.FromArgb(231, 76, 60);

    /// <summary>The dot colour of a state, gray when idle.</summary>
    public static Color ColorOf(ConnectionPhase phase) => phase switch
    {
        ConnectionPhase.Connected => Green,
        ConnectionPhase.Connecting or ConnectionPhase.AwaitingInput or ConnectionPhase.Stopping => Amber,
        ConnectionPhase.Failed => Red,
        _ => Color.FromArgb(150, 150, 150),
    };

    public static Color ColorOf(Router.Core.Diagnostics.CheckHealth health) => health switch
    {
        Router.Core.Diagnostics.CheckHealth.Ready => Green,
        Router.Core.Diagnostics.CheckHealth.Waiting => Amber,
        Router.Core.Diagnostics.CheckHealth.Error => Red,
        _ => Color.FromArgb(150, 150, 150),
    };

    public static Icon Application()
    {
        using var stream = typeof(TrayIcons).Assembly.GetManifestResourceStream("Router.App.Router.ico")!;
        return new Icon(stream);
    }

    public Icon For(ConnectionPhase phase) => phase switch
    {
        ConnectionPhase.Connected => connected,
        ConnectionPhase.Connecting or ConnectionPhase.AwaitingInput or ConnectionPhase.Stopping => connecting,
        ConnectionPhase.Failed => failed,
        _ => idle,
    };

    public void Dispose()
    {
        idle.Dispose();
        connecting.Dispose();
        connected.Dispose();
        failed.Dispose();
    }

    private static Icon WithDot(Icon source, Color color)
    {
        using var bitmap = source.ToBitmap();
        using (var graphics = Graphics.FromImage(bitmap))
        {
            graphics.SmoothingMode = SmoothingMode.AntiAlias;
            var dot = Math.Max(6, bitmap.Width / 2);
            var area = new Rectangle(bitmap.Width - dot, bitmap.Height - dot, dot - 1, dot - 1);
            using var fill = new SolidBrush(color);
            using var edge = new Pen(Color.White, Math.Max(1f, bitmap.Width / 16f));
            graphics.FillEllipse(fill, area);
            graphics.DrawEllipse(edge, area);
        }

        var handle = bitmap.GetHicon();
        try
        {
            using var temporary = Icon.FromHandle(handle);
            return (Icon)temporary.Clone();
        }
        finally
        {
            _ = DestroyIcon(handle);
        }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool DestroyIcon(nint handle);
}
