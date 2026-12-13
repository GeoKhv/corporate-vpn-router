using System.Text;
using System.Threading.Channels;
using Router.Core.Engine;

namespace Router.Core.Tests.Fakes;

/// <summary>A scripted engine: the test writes its stdout lines and reads its answers.</summary>
internal sealed class FakeEngine : IEngineProcess, IEngineLauncher
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);
    private readonly QueueStream output = new();
    private readonly LineSink input = new();
    private readonly TaskCompletionSource<int> exited = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int terminated;

    public Stream Output => output;

    public Stream Input => input;

    public Task<int> Exited => exited.Task;

    public int Terminated => Volatile.Read(ref terminated);

    public int Starts { get; private set; }

    public IEngineProcess Start(EngineStartOptions options)
    {
        Starts++;
        return this;
    }

    /// <summary>Writes a line the way Python does on Windows, with "\r\n".</summary>
    public void Emit(string json) => output.Enqueue(Encoding.UTF8.GetBytes(json + "\r\n"));

    public void EmitRaw(byte[] bytes) => output.Enqueue(bytes);

    public Task<string> NextReplyAsync() => input.NextAsync().WaitAsync(Timeout);

    public void Exit(int code)
    {
        output.Complete();
        exited.TrySetResult(code);
    }

    public void Terminate()
    {
        Interlocked.Increment(ref terminated);
        Exit(1);
    }

    public void Dispose()
    {
    }

    private sealed class QueueStream : Stream
    {
        private readonly Channel<byte[]> chunks = Channel.CreateUnbounded<byte[]>();
        private ReadOnlyMemory<byte> current;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public void Enqueue(byte[] chunk) => chunks.Writer.TryWrite(chunk);

        public void Complete() => chunks.Writer.TryComplete();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            while (current.IsEmpty)
            {
                if (!await chunks.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    return 0;
                }

                chunks.Reader.TryRead(out var next);
                current = next;
            }

            var count = Math.Min(buffer.Length, current.Length);
            current[..count].CopyTo(buffer);
            current = current[count..];
            return count;
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class LineSink : Stream
    {
        private readonly Channel<string> lines = Channel.CreateUnbounded<string>();
        private readonly List<byte> pending = [];

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public Task<string> NextAsync() => lines.Reader.ReadAsync().AsTask();

        public override void Write(byte[] buffer, int offset, int count)
        {
            foreach (var value in buffer.AsSpan(offset, count))
            {
                if (value == (byte)'\n')
                {
                    lines.Writer.TryWrite(Encoding.UTF8.GetString([.. pending]));
                    pending.Clear();
                }
                else
                {
                    pending.Add(value);
                }
            }
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.ToArray(), 0, buffer.Length);
            return ValueTask.CompletedTask;
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
