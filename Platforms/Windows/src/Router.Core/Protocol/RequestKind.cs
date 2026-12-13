namespace Router.Core.Protocol;

/// <summary>What the engine asks the window for. Names follow <c>{"request": ...}</c> in session.py.</summary>
public enum RequestKind
{
    /// <summary>A request this version does not know. The attempt is stopped.</summary>
    Unknown,

    /// <summary><c>username</c>: the login for the saved site, pin and realm.</summary>
    Username,

    /// <summary><c>secret</c>: a password or a one-time code.</summary>
    Secret,

    /// <summary><c>challenge</c>: another gateway question. Shown masked as well.</summary>
    Challenge,

    /// <summary><c>trust</c>: confirm the first binding to the gateway CA.</summary>
    Trust,

    /// <summary><c>gateway_fingerprint</c>: SHA-256 of another CA, typed from a trusted channel.</summary>
    GatewayFingerprint,

    /// <summary><c>switch_official</c>: the official VPN is connected and must be switched off.</summary>
    SwitchOfficial,

    /// <summary><c>check_official_gui</c>: can the official client be handed over safely.</summary>
    CheckOfficialGui,

    /// <summary><c>close_official_gui</c>: close the idle official client.</summary>
    CloseOfficialGui,

    /// <summary><c>browser</c>: open the sign-in page in a browser.</summary>
    Browser,
}
