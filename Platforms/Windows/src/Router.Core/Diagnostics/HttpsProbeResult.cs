using System.Globalization;

namespace Router.Core.Diagnostics;

/// <summary>The curl result of «Проверить HTTPS», read as HTTPSProbeResult on macOS.</summary>
/// <param name="ExitCode">curl's exit code; -2 is a timeout, -3 means curl could not run.</param>
/// <param name="Output">"%{http_code} %{ssl_verify_result}".</param>
public sealed record HttpsProbeResult(int ExitCode, string Output)
{
    public int? HttpStatus => Field(0);

    public int? TlsVerify => Field(1);

    public bool Reachable =>
        // curl 63: the response-body limit was reached after the headers.
        ExitCode is 0 or 63 && TlsVerify == 0 && HttpStatus is >= 100 and <= 599;

    public string Reason
    {
        get
        {
            if (Reachable)
            {
                return "TLS проверен, ответ HTTP " + HttpStatus!.Value.ToString(CultureInfo.InvariantCulture);
            }

            if (TlsVerify is { } verify && verify != 0)
            {
                return "сертификат TLS не прошёл проверку (" + verify.ToString(CultureInfo.InvariantCulture) + ")";
            }

            return ExitCode switch
            {
                5 or 6 => "имя адреса не разрешилось",
                7 => "не удалось установить соединение",
                28 or -2 => "истекло время ожидания ответа",
                35 or 51 or 58 or 59 or 60 or 77 => "ошибка проверки или согласования TLS",
                97 => "SOCKS не смог подключить этот адрес",
                -3 => "curl.exe не найден в Windows",
                _ => "проверка не завершилась (код " + ExitCode.ToString(CultureInfo.InvariantCulture) + ")",
            };
        }
    }

    private int? Field(int index)
    {
        var fields = Output.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        return fields.Length == 2 && int.TryParse(fields[index], NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ? value : null;
    }
}
