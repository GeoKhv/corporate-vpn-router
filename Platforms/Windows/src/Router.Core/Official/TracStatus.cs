namespace Router.Core.Official;

/// <summary>Reads <c>trac info</c>. A port of OfficialGUI.allSitesIdle in Sources/OfficialGUI.swift.</summary>
public static class TracStatus
{
    /// <summary>True only when every listed site has exactly one status and it is Idle.</summary>
    public static bool AllSitesIdle(string output)
    {
        ArgumentNullException.ThrowIfNull(output);
        bool inSite = false, seenIdle = false;
        foreach (var line in output.Split('\n'))
        {
            var field = line.Trim();
            var key = field.ToLowerInvariant();
            if (key.StartsWith("conn ", StringComparison.Ordinal) || key.StartsWith("conn\t", StringComparison.Ordinal))
            {
                if ((inSite && !seenIdle) || !field.EndsWith(':'))
                {
                    return false;
                }

                inSite = true;
                seenIdle = false;
            }
            else if (key.StartsWith("status:", StringComparison.Ordinal))
            {
                if (!inSite || seenIdle || field[7..].Trim() != "Idle")
                {
                    return false;
                }

                seenIdle = true;
            }
        }

        return inSite && seenIdle;
    }
}
