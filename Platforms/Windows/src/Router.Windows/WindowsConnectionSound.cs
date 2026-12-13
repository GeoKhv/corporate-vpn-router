using System.Runtime.InteropServices;
using Router.Core.Feedback;

namespace Router.Windows;

/// <summary>The system notification sound, the Windows counterpart of "Glass" on macOS.</summary>
public sealed partial class WindowsConnectionSound(Func<bool> enabled) : IConnectionSound
{
    private const uint SystemAsterisk = 0x40;
    private readonly Func<bool> enabled = enabled ?? throw new ArgumentNullException(nameof(enabled));

    public void PlayConnected()
    {
        if (enabled())
        {
            _ = MessageBeep(SystemAsterisk);
        }
    }

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool MessageBeep(uint type);
}
