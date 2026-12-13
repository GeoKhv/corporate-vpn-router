using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Router.App.Tests;

/// <summary>Drives real windows on their own UI thread, types into them and takes pictures.</summary>
internal static class Ui
{
    private const int WmChar = 0x0102;
    private const int WmKeyDown = 0x0100;
    private const int VkReturn = 0x0D;

    /// <summary>Runs before any test: the windows keep their data in a scratch folder, never in a real profile.</summary>
    [ModuleInitializer]
    internal static void UseScratchData() =>
        Environment.SetEnvironmentVariable("CVR_DATA_DIR", Path.Combine(Path.GetTempPath(), "cvr-window-tests-" + Environment.ProcessId));

    public static void Run(Action test)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                Application.EnableVisualStyles();
                SynchronizationContext.SetSynchronizationContext(new WindowsFormsSynchronizationContext());
                test();
            }
            catch (Exception error)
            {
                failure = error;
            }
        })
        {
            IsBackground = true,
        };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(120)), "the window thread hung");
        if (failure is not null)
        {
            throw new Xunit.Sdk.XunitException(failure.ToString());
        }
    }

    /// <summary>Lets windows lay out and paint, as between two messages.</summary>
    public static void Pump(int rounds = 6)
    {
        for (var i = 0; i < rounds; i++)
        {
            Application.DoEvents();
            Thread.Sleep(5);
        }
    }

    /// <summary>Waits for a task while the window keeps working.</summary>
    public static T Wait<T>(Task<T> task)
    {
        var until = DateTime.UtcNow.AddSeconds(10);
        while (!task.IsCompleted && DateTime.UtcNow < until)
        {
            Application.DoEvents();
            Thread.Sleep(5);
        }

        Assert.True(task.IsCompleted, "nothing arrived in 10 s");
        return task.GetAwaiter().GetResult();
    }

    /// <summary>Lets the window work until the condition holds, at most 10 s.</summary>
    public static void Until(Func<bool> condition, string what)
    {
        var until = DateTime.UtcNow.AddSeconds(10);
        while (!condition() && DateTime.UtcNow < until)
        {
            Application.DoEvents();
            Thread.Sleep(5);
        }

        Assert.True(condition(), "never happened: " + what);
        Pump();
    }

    /// <summary>A posted call runs within a second: the window is not stuck.</summary>
    public static bool Answers(Control window)
    {
        var answered = false;
        window.BeginInvoke(() => answered = true);
        var until = DateTime.UtcNow.AddSeconds(1);
        while (!answered && DateTime.UtcNow < until)
        {
            Application.DoEvents();
            Thread.Sleep(5);
        }

        return answered;
    }

    /// <summary>Types as the keyboard does: one character message per letter, through the message loop.</summary>
    public static void Type(Control field, string text)
    {
        foreach (var letter in text)
        {
            PostMessage(field.Handle, WmChar, letter, 0);
        }

        Pump();
    }

    public static void PressEnter(Control field)
    {
        field.Focus();
        PostMessage(field.Handle, WmKeyDown, VkReturn, 0);
        Pump();
    }

    public static void Click(Button button)
    {
        Assert.True(Shown(button) && button.Enabled, Describe(button) + " cannot be pressed");
        button.PerformClick();
        Pump();
    }

    public static void Shot(Form window, string name)
    {
        if (Environment.GetEnvironmentVariable("CVR_WINDOW_SHOTS") is not { Length: > 0 } folder)
        {
            return;
        }

        Directory.CreateDirectory(folder);
        using var picture = new Bitmap(window.Width, window.Height);
        window.DrawToBitmap(picture, new Rectangle(Point.Empty, window.Size));
        picture.Save(Path.Combine(folder, name + ".png"), System.Drawing.Imaging.ImageFormat.Png);
    }

    /// <summary>How many dark (text) pixels the control paints in the given part of itself.</summary>
    public static int Ink(Control control, Rectangle part)
    {
        using var picture = new Bitmap(control.Width, control.Height);
        control.DrawToBitmap(picture, new Rectangle(Point.Empty, control.Size));
        var count = 0;
        for (var y = Math.Max(0, part.Top); y < Math.Min(picture.Height, part.Bottom); y++)
        {
            for (var x = Math.Max(0, part.Left); x < Math.Min(picture.Width, part.Right); x++)
            {
                var pixel = picture.GetPixel(x, y);
                if (pixel.R + pixel.G + pixel.B < 300)
                {
                    count++;
                }
            }
        }

        return count;
    }

    public static void AssertInside(Form window, Control control)
    {
        Assert.True(Shown(control), Describe(control) + " is hidden");
        var bounds = window.RectangleToClient(control.RectangleToScreen(control.ClientRectangle));
        Assert.True(window.ClientRectangle.Contains(bounds), $"{Describe(control)} at {bounds} is outside the window {window.ClientRectangle}");
    }

    public static void AssertNoOverlap(Control parent, string where)
    {
        var shown = parent.Controls.Cast<Control>().Where(Shown).ToList();
        for (var i = 0; i < shown.Count; i++)
        {
            Assert.True(new Rectangle(Point.Empty, parent.ClientSize).Contains(shown[i].Bounds), $"{Describe(shown[i])} sticks out of {Describe(parent)} at {where}");
            for (var j = i + 1; j < shown.Count; j++)
            {
                Assert.False(shown[i].Bounds.IntersectsWith(shown[j].Bounds), $"{Describe(shown[i])} overlaps {Describe(shown[j])} at {where}");
            }

            AssertNoOverlap(shown[i], where);
        }
    }

    public static string Describe(Control control) => $"{control.GetType().Name} «{control.Text}»";

    public static T Find<T>(Control root, Func<T, bool> match)
        where T : Control =>
        All(root).OfType<T>().Where(Shown).Single(match);

    public static IEnumerable<Control> All(Control root) =>
        root.Controls.Cast<Control>().SelectMany(child => All(child).Prepend(child));

    public static string Texts(Control root) =>
        string.Join("\n", All(root).Where(Shown).Select(control => control.Text));

    public static bool Shown(Control control)
    {
        for (var current = control; current is not null; current = current.Parent)
        {
            if (!current.Visible)
            {
                return false;
            }
        }

        return true;
    }

    [DllImport("user32.dll", EntryPoint = "PostMessageW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessage(IntPtr window, int message, nint wParam, nint lParam);

    /// <summary>Every shown label and button caption fits its box: nothing is cut to «…».</summary>
    public static void AssertTextFits(Control window, string where)
    {
        foreach (var label in All(window).OfType<Label>().Where(label => Shown(label) && label.Text.Length > 0 && label is not LinkLabel && !label.AutoSize))
        {
            var needed = TextRenderer.MeasureText(label.Text, label.Font, new Size(label.Width, int.MaxValue), TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl);
            Assert.True(needed.Width <= label.Width && needed.Height <= label.Height, $"«{label.Text}» needs {needed} but has {label.Size} at {where}");
        }

        // A button cut to «Забы…» was missed in 0.2.11: button captions are measured too.
        foreach (var button in All(window).OfType<Button>().Where(button => Shown(button) && button.Text.Length > 0))
        {
            var needed = TextRenderer.MeasureText(button.Text, button.Font).Width + 12;
            Assert.True(needed <= button.Width, $"button «{button.Text}» needs {needed} px but has {button.Width} at {where}");
        }
    }
}
