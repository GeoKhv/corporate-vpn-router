using Router.Core.Feedback;
using Router.Core.Official;

namespace Router.Core.Tests.Fakes;

internal sealed class FakeOfficialClient(bool compatible = true, bool closes = true) : IOfficialClient
{
    public bool IsCompatible(bool checkPort) => compatible;

    public Task<bool> CloseIfIdleAsync(bool checkPort, CancellationToken cancellationToken) => Task.FromResult(closes);
}

internal sealed class CountingSound : IConnectionSound
{
    private int played;

    public int Played => Volatile.Read(ref played);

    public void PlayConnected() => Interlocked.Increment(ref played);
}
