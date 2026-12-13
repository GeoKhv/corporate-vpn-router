using System.Runtime.CompilerServices;
using Router.Core.Protocol;

namespace Router.Core.Engine;

/// <summary>Typed view of one engine process: messages in, answers out.</summary>
public sealed class EngineChannel
{
    private readonly IEngineProcess process;

    public EngineChannel(IEngineProcess process)
    {
        ArgumentNullException.ThrowIfNull(process);
        this.process = process;
    }

    /// <summary>
    /// Yields messages until the engine closes stdout. Lines that are not messages are
    /// skipped. Throws <see cref="ProtocolException"/> when a line exceeds the limit.
    /// </summary>
    public async IAsyncEnumerable<EngineMessage> ReadAsync([EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var framer = new LineFramer();
        var chunk = new byte[8192];
        while (true)
        {
            var count = await process.Output.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
            if (count == 0)
            {
                yield break;
            }

            foreach (var line in framer.Push(chunk.AsSpan(0, count)))
            {
                if (EngineProtocol.Parse(line) is { } message)
                {
                    yield return message;
                }
            }
        }
    }

    /// <summary>Writes one answer line.</summary>
    public async Task ReplyAsync(string value, CancellationToken cancellationToken = default)
    {
        var line = EngineProtocol.EncodeReply(value);
        await process.Input.WriteAsync(line, cancellationToken).ConfigureAwait(false);
        await process.Input.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
