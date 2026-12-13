using Router.Core.Browser;

namespace Router.Core.Tests.Fakes;

internal sealed class FakeBrowser : IBrowserLauncher
{
    public List<Uri> Opened { get; } = [];

    public string? Path { get; set; } = @"C:\Program Files\Google\Chrome\Application\chrome.exe";

    public string? Open(Uri address)
    {
        Opened.Add(address);
        return Path;
    }
}
