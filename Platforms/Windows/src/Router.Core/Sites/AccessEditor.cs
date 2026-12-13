using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Router.Core.Sites;

/// <summary>One parsed line of «Добавить доступ» (Selective/analyze.py preview).</summary>
public sealed record PreviewRow(string? Host, IReadOnlyList<string> Choices, bool Tree, string? Alias, string Scheme, int Port, string? Error)
{
    public static IReadOnlyList<PreviewRow> FromJson(JsonObject result)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (result["rows"] is not JsonArray rows)
        {
            return [];
        }

        var parsed = new List<PreviewRow>();
        foreach (var node in rows.OfType<JsonObject>())
        {
            if (node["host"]?.GetValue<string>() is { } host && node["port"] is JsonValue port && port.TryGetValue<int>(out var number))
            {
                var choices = node["choices"] is JsonArray list ? list.Select(choice => choice!.GetValue<string>()).ToList() : [host];
                parsed.Add(new PreviewRow(host, choices, node["tree"]?.GetValue<bool>() == true, node["alias"]?.GetValue<string>(),
                    node["scheme"]?.GetValue<string>() ?? "tcp", number, null));
            }
            else
            {
                parsed.Add(new PreviewRow(null, [], false, null, "tcp", 0, node["error"]?.GetValue<string>() ?? "Неизвестный формат"));
            }
        }

        return parsed;
    }
}

/// <summary>What the user picked for one preview row.</summary>
/// <param name="Host">The full name, chosen when the row had several.</param>
/// <param name="Port">Null for «Все порты (*)».</param>
public sealed record PreviewPick(PreviewRow Row, string Host, int? Port, bool ShortName);

/// <summary>
/// The «Доступы» draft: the saved profile, the edited copy and every rule of the
/// macOS editor (WorkSites.swift). No UI and no I/O except the draft file.
/// </summary>
public sealed class AccessEditor
{
    public const int ImportLimit = 128 * 1024;

    public AccessEditor(WorkProfile saved, WorkProfile? draft = null)
    {
        ArgumentNullException.ThrowIfNull(saved);
        Base = saved.Clone();
        Draft = (draft ?? saved).Clone();
    }

    /// <summary>The profile on disk when the editor opened or last saved.</summary>
    public WorkProfile Base { get; private set; }

    public WorkProfile Draft { get; private set; }

    public bool Changed => !Draft.Equals(Base);

    /// <summary>Reads work-sites-draft.json ({"base", "profile"}, PendingWork on macOS) if it belongs to this profile.</summary>
    public static WorkProfile? ReadDraft(string path, WorkProfile saved)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(saved);
        try
        {
            if (JsonNode.Parse(File.ReadAllBytes(path)) is not JsonObject root || root["base"] is not JsonObject basis || root["profile"] is not JsonObject profile)
            {
                return null;
            }

            return WorkProfile.From(basis).Equals(saved) ? WorkProfile.From(profile) : null;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or FormatException)
        {
            return null;
        }
    }

    public void WriteDraft(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        var root = new JsonObject { ["base"] = Base.ToJsonObject(), ["profile"] = Draft.ToJsonObject() };
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var temporary = path + ".tmp";
        File.WriteAllText(temporary, root.ToJsonString());
        File.Move(temporary, path, overwrite: true);
    }

    /// <summary>After a successful save the draft is the new base.</summary>
    public void Saved() => Base = Draft.Clone();

    public void Revert() => Draft = Base.Clone();

    public void Replace(WorkProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        Draft = profile.Clone();
    }

    /// <summary>Rules added or changed, rules removed, and one each for the two lists.</summary>
    public int ChangeCount()
    {
        var count = Draft.Sites.Count(rule => !Base.Sites.Contains(rule))
            + Base.Sites.Count(old => !Draft.Sites.Any(rule => rule.Domain == old.Domain));
        if (!Draft.BeforeLogin.SequenceEqual(Base.BeforeLogin))
        {
            count++;
        }

        if (!(Draft.SearchDomains ?? []).SequenceEqual(Base.SearchDomains ?? []) || (Draft.SearchDomains is null) != (Base.SearchDomains is null))
        {
            count++;
        }

        return count == 0 && Changed ? 1 : count;
    }

    public string StateText()
    {
        var count = ChangeCount();
        if (count == 0)
        {
            return "Все изменения сохранены";
        }

        var word = count % 10 == 1 && count % 100 != 11
            ? "изменение не сохранено"
            : count % 10 is >= 2 and <= 4 && count % 100 is not (>= 12 and <= 14) ? "изменения не сохранены" : "изменений не сохранено";
        return count.ToString(CultureInfo.InvariantCulture) + " " + word;
    }

    /// <summary>«Доступ до входа» and «Свои суффиксы»: names separated by commas or spaces.</summary>
    public void SetLists(string beforeLogin, string suffixes)
    {
        ArgumentNullException.ThrowIfNull(beforeLogin);
        ArgumentNullException.ThrowIfNull(suffixes);
        Draft.BeforeLogin.Clear();
        Draft.BeforeLogin.AddRange(Names(beforeLogin));
        var own = Names(suffixes).ToList();
        Draft.SearchDomains = own.Count == 0 ? null : own;
    }

    public void Remove(int index)
    {
        if (index >= 0 && index < Draft.Sites.Count)
        {
            Draft.Sites.RemoveAt(index);
        }
    }

    /// <summary>«Готово» in «Правка доступа». Returns the error text, or null.</summary>
    public string? Edit(int index, string name, bool tree, string portsText, bool shortName)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(portsText);
        if (index < 0 || index >= Draft.Sites.Count)
        {
            return "Выберите доступ в списке.";
        }

        var host = name.Trim().ToLowerInvariant();
        if (!WorkProfile.IsHostname(host))
        {
            return "Введите полное DNS-имя. Маску задайте флажком «С поддоменами».";
        }

        if (TcpPorts.Parse(portsText) is not { } ports)
        {
            return "Укажите TCP-порты через запятую или *.";
        }

        var previous = Draft.Sites[index];
        var alias = shortName ? (host == previous.Domain ? previous.Alias ?? WorkRule.FirstLabel(host) : WorkRule.FirstLabel(host)) : null;
        var row = new WorkRule(host, tree ? SiteScope.Tree : SiteScope.Exact, ports, alias);
        if (Draft.BeforeLogin.Contains(host)
            || Draft.Sites.Where((_, other) => other != index).Any(rule => rule.Domain == host || (row.Alias is not null && rule.Alias == row.Alias)))
        {
            return "Имя или короткое имя уже используется в другом доступе.";
        }

        if (previous.Tcp is null && ports.Equals(TcpPorts.Of(Draft.Ports)))
        {
            row = row with { Tcp = null };
        }

        Draft.Sites[index] = row;
        Draft.Version = 2;
        return null;
    }

    /// <summary>The note and the state of one preview row.</summary>
    public (WorkRule? Covered, string? Note, bool OfferShortName) Describe(PreviewRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (row.Host is null)
        {
            return (null, null, false);
        }

        var rule = new WorkRule(row.Host, row.Tree ? SiteScope.Tree : SiteScope.Exact, TcpPorts.Any, row.Alias);
        var covered = row.Choices.Count == 1 ? Draft.Covers(rule) : null;
        string? note = null;
        if (covered is not null)
        {
            note = "уже есть: " + covered.Display;
        }
        else if (row.Choices.Count == 1 && Draft.Sites.FirstOrDefault(site => site.Domain == row.Host && site.Scope == rule.Scope) is { } existing)
        {
            note = "Будут дополнены порты правила (" + AccessPurpose.Label(Draft.PortsOf(existing)) + ")";
        }

        var offer = covered is null && ((!row.Tree && row.Host.Contains('.', StringComparison.Ordinal)) || row.Alias is not null);
        return (covered, note, offer);
    }

    /// <summary>«Добавить N». Returns the summary; throws <see cref="FormatException"/> with the text for the user.</summary>
    public string Add(IEnumerable<PreviewPick> picks)
    {
        ArgumentNullException.ThrowIfNull(picks);
        var next = Draft.Clone();
        var added = new List<string>();
        var extended = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var pick in picks)
        {
            var host = pick.Host;
            var tcp = pick.Port is { } port ? TcpPorts.Of([port]) : TcpPorts.Any;
            var alias = pick.ShortName ? pick.Row.Alias ?? WorkRule.FirstLabel(host) : null;
            var row = new WorkRule(host, pick.Row.Tree ? SiteScope.Tree : SiteScope.Exact, tcp, alias);
            if (next.Covers(row) is { } cover && (cover.Domain == host || tcp.IsAny))
            {
                continue;
            }

            if (next.BeforeLogin.Contains(row.Domain))
            {
                throw new FormatException("Имя исключено для доступа до входа.");
            }

            var index = next.Sites.FindIndex(rule => rule.Domain == row.Domain);
            if (index >= 0)
            {
                // Same name and coverage: add the port to that rule. Changing the coverage stays explicit.
                var existing = next.Sites[index];
                if (existing.Scope != row.Scope
                    && !(row.Alias is not null && existing.Alias is null && next.Covers(row with { Alias = null }) is not null))
                {
                    throw new FormatException("Для " + row.Domain + " уже есть правило с другим охватом. Измените его явно.");
                }

                var merged = existing;
                var have = next.PortsOf(existing);
                if (tcp.IsAny && !have.IsAny)
                {
                    merged = merged with { Tcp = TcpPorts.Any };
                    next.Version = 2;
                }
                else if (!have.IsAny && !tcp.IsAny && !have.Covers(tcp))
                {
                    var all = TcpPorts.Of(have.Ports.Concat(tcp.Ports));
                    if (all.Ports.Count > TcpPorts.MaxPorts)
                    {
                        throw new FormatException("В правиле " + row.Domain + " получилось больше 32 TCP-портов.");
                    }

                    merged = merged with { Tcp = all };
                    next.Version = 2;
                }

                if (alias is not null && merged.Alias is null)
                {
                    if (next.Sites.Any(rule => rule.Alias == alias))
                    {
                        throw new FormatException("Алиас уже занят.");
                    }

                    merged = merged with { Alias = alias };
                    next.Version = 2;
                }

                next.Sites[index] = merged;
                if (!added.Contains(row.Domain))
                {
                    extended.Add(row.Domain);
                }

                continue;
            }

            if (alias is not null && next.Sites.Any(rule => rule.Alias == alias))
            {
                throw new FormatException("Алиас уже занят.");
            }

            if (next.Sites.Count >= WorkProfile.MaxSites)
            {
                throw new FormatException("В списке может быть до 256 доступов.");
            }

            next.Sites.Add(row);
            next.Version = 2;
            added.Add(row.Domain);
        }

        Draft = next;
        var summary = new List<string>();
        if (added.Count > 0)
        {
            summary.Add("Добавлено: " + added.Count.ToString(CultureInfo.InvariantCulture));
        }

        if (extended.Count > 0)
        {
            summary.Add("дополнены порты: " + extended.Count.ToString(CultureInfo.InvariantCulture));
        }

        return summary.Count == 0 ? "Новых правил нет." : string.Join(" · ", summary);
    }

    /// <summary>«Импорт…»: rules, one shared exact rule or a whole profile. Returns the note.</summary>
    public const string ImportEmpty = "В файле нет правил. Список не изменён.";

    /// <summary>
    /// Import adds to the list instead of replacing it: new names are added, a name already in
    /// the list takes the imported rule, the lists before login and the suffixes are joined.
    /// A file without rules changes nothing. The rules apply after «Сохранить».
    /// </summary>
    private string Merge(WorkProfile incoming)
    {
        if (incoming.Sites.Count == 0)
        {
            return ImportEmpty;
        }

        var next = Draft.Clone();
        next.Version = Math.Max(next.Version, incoming.Version);
        foreach (var host in incoming.BeforeLogin.Where(host => !next.BeforeLogin.Contains(host)))
        {
            next.BeforeLogin.Add(host);
        }

        int added = 0, updated = 0;
        var withoutShortName = new List<string>();
        foreach (var rule in incoming.Sites)
        {
            var index = next.Sites.FindIndex(old => old.Domain == rule.Domain);
            var imported = rule;
            if (rule.Alias is { } alias)
            {
                if (next.Sites.Any(old => old.Domain != rule.Domain && old.Alias == alias))
                {
                    // A short name taken by another rule stays with that rule.
                    imported = rule with { Alias = null };
                }
                else if (!WorkRule.ShortNameAllowed(rule.Domain, alias, next.BeforeLogin))
                {
                    // The engine would refuse it at «Сохранить»: left out now, and the note names it.
                    imported = rule with { Alias = null };
                    withoutShortName.Add(rule.Domain + " (" + alias + ")");
                }
            }

            if (index < 0)
            {
                if (next.Sites.Count >= WorkProfile.MaxSites)
                {
                    return $"В списке уже {WorkProfile.MaxSites} правил. Список не изменён.";
                }

                next.Sites.Add(imported);
                added++;
            }
            else if (next.Sites[index] != imported)
            {
                next.Sites[index] = imported;
                updated++;
            }
        }

        var suffixes = (next.SearchDomains ?? []).Concat(incoming.SearchDomains ?? []).Distinct(StringComparer.Ordinal).ToList();
        next.SearchDomains = suffixes.Count == 0 ? null : suffixes;

        // A name added to «до входа» may take the short name of a rule already in the list.
        for (var i = 0; i < next.Sites.Count; i++)
        {
            if (next.Sites[i] is { Alias: { } alias } rule && !WorkRule.ShortNameAllowed(rule.Domain, alias, next.BeforeLogin))
            {
                next.Sites[i] = rule with { Alias = null };
                withoutShortName.Add(rule.Domain + " (" + alias + ")");
            }
        }

        var dropped = withoutShortName.Count == 0
            ? string.Empty
            : " Короткое имя должно совпадать с началом адреса и не относиться к адресу до входа. Добавлены без короткого имени: " + string.Join(", ", withoutShortName) + ".";
        if (next.Equals(Draft))
        {
            return ImportedNote(incoming.Sites.Count, 0, 0) + dropped;
        }

        if (added + updated > 0 && next.Version < 2 && next.Sites.Any(rule => rule.Tcp is not null || rule.Alias is not null))
        {
            next.Version = 2;
        }

        Draft = next;
        return ImportedNote(incoming.Sites.Count, added, updated) + dropped;
    }

    public static string ImportedNote(int inFile, int added, int updated) =>
        added + updated == 0
            ? $"Правил в файле: {inFile}. Все они уже есть в списке."
            : $"Правил в файле: {inFile}. Добавлено: {added}, обновлено: {updated}. Нажмите «Сохранить», чтобы применить.";

    public string Import(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        const string Unreadable = "Не удалось прочитать профиль рабочих сайтов.";
        if (data.Length > ImportLimit)
        {
            return Unreadable;
        }

        // Notepad and some mail clients save UTF-8 with a byte order mark; the JSON is the same.
        if (data.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]))
        {
            data = data[3..];
        }

        try
        {
            if (JsonNode.Parse(data) is not JsonObject root)
            {
                return Unreadable;
            }

            switch (root["kind"]?.GetValue<string>())
            {
                case "work-rules":
                {
                    var incoming = new WorkProfile { Version = 2 };
                    incoming.Sites.AddRange(root["sites"]!.AsArray().Select(row => WorkProfile.RuleFrom(row!.AsObject())));
                    incoming.SearchDomains = [.. root["searchDomains"]?.AsArray().Select(item => item!.GetValue<string>()) ?? []];
                    incoming.Ports.Clear();
                    incoming.Ports.AddRange(root["ports"]?.AsArray().Select(port => port!.GetValue<int>()) ?? [443]);
                    return Merge(incoming);
                }

                case "exact-tcp-rule":
                {
                    var next = Draft.Clone();
                    next.MergeExactRule(
                        root["domain"]!.GetValue<string>(),
                        [.. root["ports"]!.AsArray().Select(port => port!.GetValue<int>())],
                        root["shortName"]!.GetValue<bool>());
                    Draft = next;
                    return "В черновике изменено одно точное правило. Проверьте адрес и порты, затем сохраните список.";
                }

                default:
                    return Merge(WorkProfile.From(root));
            }
        }
        catch (FormatException error) when (error.Message != "profile format" && error.Message.Any(char.IsLetter) && error.Message.Any(c => c is >= 'А' and <= 'я'))
        {
            return error.Message;
        }
        catch (Exception error) when (error is JsonException or FormatException or InvalidOperationException or NullReferenceException or KeyNotFoundException)
        {
            return Unreadable;
        }
    }

    /// <summary>«Экспорт…»: PortableRules {kind, sites, ports, searchDomains}.</summary>
    public byte[] Export()
    {
        var root = new JsonObject
        {
            ["kind"] = "work-rules",
            ["sites"] = new JsonArray([.. Draft.Sites.Select(rule => (JsonNode)WorkProfile.RuleJson(rule))]),
            ["ports"] = new JsonArray([.. Draft.Ports.Select(port => (JsonNode)port)]),
            ["searchDomains"] = new JsonArray([.. (Draft.SearchDomains ?? []).Select(host => (JsonNode)host)]),
        };
        return JsonSerializer.SerializeToUtf8Bytes(root, new JsonSerializerOptions { WriteIndented = true });
    }

    private static IEnumerable<string> Names(string text) =>
        text.ToLowerInvariant().Split([',', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
}
