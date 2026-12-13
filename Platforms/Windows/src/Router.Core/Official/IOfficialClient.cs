namespace Router.Core.Official;

/// <summary>The signed Check Point client that has to step aside before Router signs in.</summary>
public interface IOfficialClient
{
    /// <summary>Answer to <c>check_official_gui</c>: can the client be handed over safely.</summary>
    bool IsCompatible(bool checkPort);

    /// <summary>Answer to <c>close_official_gui</c>: closes the idle client and waits until it is gone.</summary>
    Task<bool> CloseIfIdleAsync(bool checkPort, CancellationToken cancellationToken);
}
