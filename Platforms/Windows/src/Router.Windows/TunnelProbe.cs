using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Router.Windows;

/// <summary>
/// «Проверить подключение» in «Доступы»: opens one TCP connection to a work host
/// through the tunnel's SOCKS5 on 127.0.0.1:1090 and closes it. The name is resolved
/// by the corporate DNS inside the tunnel; nothing is sent to the host.
/// </summary>
public static class TunnelProbe
{
    public static async Task<string> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(host);
        var name = Encoding.ASCII.GetBytes(host);
        if (name.Length is 0 or > 255 || port is < 1 or > 65535)
        {
            return "Неверный адрес.";
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        using var client = new TcpClient();
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, 1090, limit.Token).ConfigureAwait(false);
            var stream = client.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, limit.Token).ConfigureAwait(false);
            var greeting = new byte[2];
            await stream.ReadExactlyAsync(greeting, limit.Token).ConfigureAwait(false);
            if (greeting[0] != 5 || greeting[1] != 0)
            {
                return "SOCKS туннеля не ответил.";
            }

            var request = new byte[7 + name.Length];
            request[0] = 5;
            request[1] = 1;
            request[3] = 3;
            request[4] = (byte)name.Length;
            name.CopyTo(request, 5);
            request[5 + name.Length] = (byte)(port >> 8);
            request[6 + name.Length] = (byte)port;
            await stream.WriteAsync(request, limit.Token).ConfigureAwait(false);
            var reply = new byte[2];
            await stream.ReadExactlyAsync(reply, limit.Token).ConfigureAwait(false);
            return reply[1] switch
            {
                0 => $"{host}:{port} — соединение через туннель установлено.",
                2 => $"{host}:{port} — правила Router не разрешают этот адрес или порт.",
                3 or 4 => $"{host}:{port} — сеть или узел недоступны из туннеля.",
                5 => $"{host}:{port} — узел отклонил соединение.",
                _ => $"{host}:{port} — SOCKS не смог подключить этот адрес (код {reply[1]}).",
            };
        }
        catch (OperationCanceledException)
        {
            return $"{host}:{port} — истекло время ожидания.";
        }
        catch (Exception error) when (error is SocketException or IOException)
        {
            return "Туннель не отвечает. Подключитесь и повторите проверку.";
        }
    }
}
