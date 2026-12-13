using Router.Core.Protocol;

namespace Router.Core.Connection;

/// <summary>Turns an engine request into the question shown in the window.</summary>
internal static class Prompts
{
    private static readonly string[] BarePasswordPrompts = ["password:", "password", "пароль:", "пароль"];

    public static PromptRequest For(EngineRequest request) => request.Kind switch
    {
        RequestKind.Username => new(request.Kind, "Логин", null, "Логин", InputMode.Text, "Продолжить"),
        RequestKind.Trust => new(request.Kind, "Подтвердите привязку к шлюзу", Readable(request.Prompt), null, InputMode.None, "Подтвердить"),
        RequestKind.GatewayFingerprint => new(request.Kind, "Другой удостоверяющий центр", request.Prompt, "SHA-256", InputMode.Text, "Продолжить"),
        RequestKind.Secret or RequestKind.Challenge => Secret(request),
        _ => throw new ArgumentOutOfRangeException(nameof(request), request.Name, "Not a question for the user."),
    };

    /// <summary>The note above a question: what it is for, instead of the step that led to it.</summary>
    public static string? NoteFor(RequestKind kind) => kind switch
    {
        RequestKind.Trust => StatusTexts.TrustNote,
        RequestKind.GatewayFingerprint => StatusTexts.OtherCaNote,
        _ => null,
    };

    /// <summary>
    /// Splits long unbroken runs, such as a SHA-256 in hex, into groups of eight. A word wider
    /// than the window cannot wrap, and the window must never have to grow for one.
    /// </summary>
    public static string Readable(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return System.Text.RegularExpressions.Regex.Replace(text, "[0-9A-Fa-f:]{24,}", match =>
        {
            var hex = match.Value.Replace(":", string.Empty, StringComparison.Ordinal);
            return string.Join(' ', Enumerable.Range(0, (hex.Length + 7) / 8).Select(i => hex.Substring(i * 8, Math.Min(8, hex.Length - (i * 8)))));
        });
    }

    private static PromptRequest Secret(EngineRequest request)
    {
        var (title, placeholder) = request.Text("factor") switch
        {
            "ambiguous_after_otp" => ("После кода Indeed пришёл запрос «password:». Тип ответа не подтверждён. Если не уверены, отмените вход.", "Ответ вручную"),
            "otp" => ("Одноразовый код", "Код"),
            "otp_retry" => ("Введите новый одноразовый код", "Код"),
            "password" => ("Рабочий пароль", "Пароль"),
            _ => FromPrompt(request.Prompt.Trim()),
        };
        return new(request.Kind, title, null, placeholder, InputMode.Secret, "Продолжить");
    }

    private static (string Title, string Placeholder) FromPrompt(string prompt)
    {
        if (BarePasswordPrompts.Contains(prompt.ToLowerInvariant()))
        {
            return ("Пароль", "Пароль");
        }

        return prompt.Length == 0 ? ("Введите ответ", "Ответ") : (prompt, "Ответ");
    }
}
