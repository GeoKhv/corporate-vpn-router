using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using Router.Core.Engine;

namespace Router.Windows;

/// <summary>
/// Starts <c>python.exe -I -B -u session.py</c> without a console window and with a
/// minimal environment, as the macOS app does.
/// </summary>
public sealed class PythonEngineLauncher : IEngineLauncher
{
    /// <summary>Variables Python and the engine need on Windows. Everything else is dropped.</summary>
    private static readonly string[] PassedVariables =
        ["SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "USERNAME", "TEMP", "TMP"];

    private readonly EngineLayout layout;
    private readonly DiagnosticLog? log;

    /// <param name="log">Receives the engine's stderr: crashes only, never answers or passwords.</param>
    public PythonEngineLauncher(EngineLayout layout, DiagnosticLog? log = null)
    {
        ArgumentNullException.ThrowIfNull(layout);
        this.layout = layout;
        this.log = log;
    }

    /// <summary>The same minimal environment for every bundled Python process.</summary>
    public static void UseMinimalEnvironment(ProcessStartInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        info.Environment.Clear();
        foreach (var name in PassedVariables)
        {
            if (Environment.GetEnvironmentVariable(name) is { Length: > 0 } value)
            {
                info.Environment[name] = value;
            }
        }

        info.Environment["PATH"] = Environment.SystemDirectory;
        // For the first line of engine.log.
        info.Environment["ROUTER_VERSION"] = System.Reflection.CustomAttributeExtensions
            .GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(System.Reflection.Assembly.GetEntryAssembly() ?? typeof(PythonEngineLauncher).Assembly)
            ?.InformationalVersion ?? string.Empty;
    }

    public IEngineProcess Start(EngineStartOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!File.Exists(layout.Python) || !File.Exists(layout.Session))
        {
            throw new EngineStartException("ENGINE_FILES_MISSING");
        }

        var info = new ProcessStartInfo(layout.Python)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            WorkingDirectory = layout.EngineDirectory,
        };
        foreach (var argument in (string[])["-I", "-B", "-u", layout.Session])
        {
            info.ArgumentList.Add(argument);
        }

        if (options.BrowserLogin)
        {
            info.ArgumentList.Add("--browser");
        }

        UseMinimalEnvironment(info);

        var process = new Process { StartInfo = info };
        try
        {
            process.Start();
        }
        catch (Win32Exception error)
        {
            process.Dispose();
            throw new EngineStartException("ENGINE_START_FAILED", error);
        }

        // The engine keeps stderr for crashes only. Drain it so it never blocks.
        var sink = log;
        process.ErrorDataReceived += (_, line) =>
        {
            if (line.Data is { Length: > 0 } text)
            {
                sink?.Write("engine", text);
            }
        };
        process.BeginErrorReadLine();
        return new PythonEngineProcess(process);
    }

    private sealed class PythonEngineProcess : IEngineProcess
    {
        private readonly Process process;
        private int stopping;

        public PythonEngineProcess(Process process)
        {
            this.process = process;
            Exited = WaitAsync();
        }

        public Stream Output => process.StandardOutput.BaseStream;

        public Stream Input => process.StandardInput.BaseStream;

        public Task<int> Exited { get; }

        /// <summary>
        /// Asks the engine to stop as SIGTERM does on macOS: it then closes the session
        /// at the gateway. Ends the process tree if it is still running a few seconds
        /// later. Its workers also sit in Job Objects that close with it.
        /// </summary>
        public void Terminate()
        {
            if (Interlocked.Exchange(ref stopping, 1) == 1)
            {
                return;
            }

            ConsoleBreak.Interrupt(process);
            _ = Task.Run(async () =>
            {
                using var grace = new CancellationTokenSource(TimeSpan.FromSeconds(6));
                try
                {
                    await process.WaitForExitAsync(grace.Token).ConfigureAwait(false);
                }
                catch (Exception error) when (error is OperationCanceledException or InvalidOperationException)
                {
                    Kill();
                }
            });
        }

        private void Kill()
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch (Exception error) when (error is InvalidOperationException or Win32Exception)
            {
                // Already gone.
            }
        }

        public void Dispose()
        {
            Kill();
            process.Dispose();
        }

        private async Task<int> WaitAsync()
        {
            await process.WaitForExitAsync().ConfigureAwait(false);
            return process.ExitCode;
        }
    }
}
