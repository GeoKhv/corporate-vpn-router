namespace Router.Core.Passwords;

/// <summary>A saved work password and the exact question it answered.</summary>
public sealed record SavedPassword(string Password, string Prompt, int Ordinal)
{
    public override string ToString() => nameof(SavedPassword);
}

public enum SecretKind
{
    Unknown,
    Password,
    Code,
}

/// <summary>
/// Which gateway question a saved password may answer. A port of PasswordAttempt in
/// Sources/MenuBeta.swift: only an explicit password factor at the same position with
/// the same prompt, never a code, a repeat or an unclear question.
/// </summary>
public sealed class PasswordAttempt
{
    private readonly string transport;
    private string? passwordPrompt;
    private string? previous;
    private bool uncertain;

    public PasswordAttempt(string transport)
    {
        ArgumentNullException.ThrowIfNull(transport);
        this.transport = transport;
    }

    public int Ordinal { get; private set; }

    public SecretKind LastKind { get; private set; }

    public bool Retrying { get; private set; }

    public bool SentSaved { get; private set; }

    public SavedPassword? PasswordToStore { get; private set; }

    public bool CanRemember => LastKind == SecretKind.Password && !uncertain && passwordPrompt is not null;

    /// <summary>Returns the saved password to send, or null to ask the user.</summary>
    public string? Question(string prompt, bool secret, string? factor, Func<SavedPassword?> read)
    {
        ArgumentNullException.ThrowIfNull(prompt);
        ArgumentNullException.ThrowIfNull(read);
        if (secret && factor == "otp_retry" && Ordinal == 1 && LastKind == SecretKind.Code && !uncertain)
        {
            Retrying = true;
            return null;
        }

        Ordinal++;
        var text = prompt.Trim().ToLowerInvariant();
        Retrying = previous == text;
        previous = text;
        var password = secret && factor == "password" && transport is "ssl" or "ipsec";
        LastKind = password ? SecretKind.Password : factor == "otp" ? SecretKind.Code : SecretKind.Unknown;
        if (Retrying || Ordinal > 2 || LastKind == SecretKind.Unknown || (password && passwordPrompt is not null))
        {
            uncertain = true;
            PasswordToStore = null;
        }

        if (!password || uncertain)
        {
            return null;
        }

        var identity = transport + "/" + prompt;
        passwordPrompt = identity;
        if (read() is not { } saved || saved.Ordinal != Ordinal || saved.Prompt != identity || saved.Password.Length == 0)
        {
            return null;
        }

        SentSaved = true;
        return saved.Password;
    }

    /// <summary>The user typed the password and asked to remember it.</summary>
    public void Typed(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (!CanRemember || passwordPrompt is null || value.Length == 0)
        {
            return;
        }

        PasswordToStore = new SavedPassword(value, passwordPrompt, Ordinal);
    }
}
