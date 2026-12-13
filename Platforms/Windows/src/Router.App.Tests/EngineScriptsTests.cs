using Router.Windows;

namespace Router.App.Tests;

/// <summary>
/// The browser router starts the moment the tunnel comes up. Version 0.2.10 threw there,
/// before any process ran, and Router closed itself on a real Windows desktop.
/// </summary>
public class EngineScriptsTests
{
    [Fact]
    public void A_helper_script_starts_without_redirected_output()
    {
        var root = Directory.CreateTempSubdirectory("cvr-scripts-");
        try
        {
            var layout = new EngineLayout(root.FullName);
            Directory.CreateDirectory(Path.GetDirectoryName(layout.Python)!);
            Directory.CreateDirectory(layout.EngineDirectory);
            // Any small program stands in for python.exe: what matters is that it is started.
            File.Copy(Path.Combine(Environment.SystemDirectory, "where.exe"), layout.Python);
            File.WriteAllText(Path.Combine(layout.EngineDirectory, "http_router.py"), "");

            using var process = new EngineScripts(layout).Start("http_router.py", []);

            Assert.NotNull(process);
            Assert.True(process.WaitForExit(10_000));
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }
}
