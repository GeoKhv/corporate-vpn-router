namespace Router.Core.Browser;

/// <summary>Opens the gateway's sign-in page for a browser (SAML) login.</summary>
public interface IBrowserLauncher
{
    /// <summary>Opens the address in the default browser. Returns the browser's executable path, or null if nothing opened.</summary>
    string? Open(Uri address);
}
