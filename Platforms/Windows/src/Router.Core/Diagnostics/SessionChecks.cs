using System.Globalization;
using Router.Core.Protocol;

namespace Router.Core.Diagnostics;

public enum CheckHealth
{
    Idle,
    Waiting,
    Ready,
    Error,
}

/// <summary>One row of «Проверки текущего сеанса».</summary>
/// <param name="Current">False for a result of an earlier session, shown as «ранее:».</param>
public sealed record CheckFinding(string Name, CheckHealth Health, string Text, DateTime Checked, bool Current);

/// <summary>
/// The checks of the diagnostics window, filled from the engine's stages exactly as
/// the macOS menu does (MenuBeta.swift, mark). Not thread-safe: the controller
/// serializes calls.
/// </summary>
public sealed class SessionChecks
{
    public const string Gateway = "Шлюз и pin";
    public const string Authorization = "Авторизация";
    public const string Tunnel = "VPN-туннель";
    public const string Socks = "SOCKS5 · 1090";
    public const string Dns = "DNS в туннеле";
    public const string Https = "HTTPS одного сайта";

    public static IReadOnlyList<string> Names { get; } = [Gateway, Authorization, Tunnel, Socks, Dns, Https];

    private readonly Dictionary<string, CheckFinding> findings = [];
    private readonly TimeProvider clock;
    private int sentDns = -1;
    private int receivedDns = -1;

    public SessionChecks(TimeProvider? clock = null) => this.clock = clock ?? TimeProvider.System;

    /// <summary>Suffixes the gateway sent for short names, from <c>socks_starting</c>.</summary>
    public IReadOnlyList<string> GatewaySuffixes { get; private set; } = [];

    /// <summary>Tunnel counters of the last <c>traffic</c> stage.</summary>
    public IReadOnlyDictionary<string, int> Counters { get; private set; } = new Dictionary<string, int>();

    /// <summary>Changes on every update, so the window knows when to redraw.</summary>
    public int Version { get; private set; }

    public IReadOnlyList<CheckFinding> Findings =>
        [.. Names.Select(name => findings.TryGetValue(name, out var finding) ? finding : new CheckFinding(name, CheckHealth.Idle, "не проверялось", DateTime.MinValue, Current: false))];

    /// <summary>A new attempt: what was found so far is history.</summary>
    public void Begin()
    {
        foreach (var (name, finding) in findings.ToList())
        {
            findings[name] = finding with { Current = false };
        }

        sentDns = receivedDns = -1;
        Version++;
    }

    public void Observe(EngineMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message is not StageMessage stage)
        {
            return;
        }

        switch (stage.Stage)
        {
            case "verifying_gateway":
                Mark(Gateway, CheckHealth.Waiting, "проверяется");
                break;
            case "ipsec_connected":
                Mark(Tunnel, CheckHealth.Ready, "IPsec выдал адрес и DNS");
                break;
            case "gateway_verified":
                Mark(Gateway, CheckHealth.Ready, "TLS и pin проверены");
                Mark(Authorization, CheckHealth.Waiting, "ожидание входа");
                break;
            case "browser_returned":
                Mark(Authorization, CheckHealth.Waiting, "ответ браузера получен");
                break;
            case "authenticated":
                Mark(Authorization, CheckHealth.Ready, "шлюз принял вход");
                break;
            case "ssl_dataplane_connected":
                Mark(Tunnel, CheckHealth.Waiting, "TLS открыт, ожидаем SLIM");
                break;
            case "socks_starting":
                GatewaySuffixes = Strings(stage, "search_domains");
                Mark(Tunnel, CheckHealth.Ready, "получены адрес и DNS");
                Mark(Socks, CheckHealth.Waiting, "проверяется");
                break;
            case "connected":
                Mark(Socks, CheckHealth.Ready, "проверены ответ и владелец");
                break;
            case "traffic":
                Traffic(stage);
                break;
            case "failed":
                var code = stage.Text("code") ?? "UNKNOWN";
                var failed = new[] { Gateway, Authorization, Tunnel }.FirstOrDefault(name => !IsReady(name)) ?? Socks;
                Mark(failed, CheckHealth.Error, code);
                break;
        }
    }

    /// <summary>The connection was up and the tunnel closed.</summary>
    public void TunnelLost() => Mark(Tunnel, CheckHealth.Error, "потеряно соединение");

    public void MarkHttps(CheckHealth health, string text) => Mark(Https, health, text);

    private bool IsReady(string name) => findings.TryGetValue(name, out var finding) && finding.Current && finding.Health == CheckHealth.Ready;

    private void Traffic(StageMessage stage)
    {
        var counters = new Dictionary<string, int>(StringComparer.Ordinal);
        if (stage.Body.TryGetProperty("counters", out var values) && values.ValueKind == System.Text.Json.JsonValueKind.Object)
        {
            foreach (var value in values.EnumerateObject())
            {
                if (value.Value.ValueKind == System.Text.Json.JsonValueKind.Number && value.Value.TryGetInt32(out var number))
                {
                    counters[value.Name] = number;
                }
            }
        }

        Counters = counters;
        var sent = counters.GetValueOrDefault("out_dns");
        var received = counters.GetValueOrDefault("in_dns");
        if (sent != sentDns || received != receivedDns)
        {
            sentDns = sent;
            receivedDns = received;
            Mark(Dns, received > 0 ? CheckHealth.Ready : sent > 0 ? CheckHealth.Waiting : CheckHealth.Idle,
                string.Create(CultureInfo.InvariantCulture, $"запросов {sent}, ответов {received}"));
        }
        else
        {
            Version++;
        }
    }

    private void Mark(string name, CheckHealth health, string text)
    {
        findings[name] = new CheckFinding(name, health, text, clock.GetLocalNow().DateTime, Current: true);
        Version++;
    }

    private static string[] Strings(StageMessage stage, string name) =>
        stage.Body.TryGetProperty(name, out var list) && list.ValueKind == System.Text.Json.JsonValueKind.Array
            ? [.. list.EnumerateArray().Where(item => item.ValueKind == System.Text.Json.JsonValueKind.String).Select(item => item.GetString()!)]
            : [];
}
