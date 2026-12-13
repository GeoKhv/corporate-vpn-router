namespace Router.Windows;

/// <summary>Where the bundled Python runtime and the engine live inside the install folder.</summary>
public sealed record EngineLayout(string Root)
{
    public string Python => Path.Combine(Root, "Runtime", "python.exe");

    public string EngineDirectory => Path.Combine(Root, "Engine");

    public string Session => Path.Combine(EngineDirectory, "session.py");

    public static EngineLayout BesideApplication() => new(AppContext.BaseDirectory);
}
