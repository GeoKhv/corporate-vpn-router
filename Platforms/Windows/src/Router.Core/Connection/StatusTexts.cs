using System.Collections.Frozen;

namespace Router.Core.Connection;

/// <summary>User-facing texts. The same wording as the macOS menu where the meaning is the same.</summary>
public static class StatusTexts
{
    public const string Disconnected = "Отключено";
    public const string SyncTitle = "Синхронизация с Check Point";
    public const string SyncDone = "Готово: шлюз запомнен. Check Point больше запускать не нужно.\nНажмите «Продолжить»: Router отключит Check Point и откроет вход.";
    public const string Connecting = "Подключение";
    public const string AwaitingLogin = "Ожидание входа";
    public const string OpeningTunnel = "Открытие туннеля";
    public const string Connected = "Подключено";
    public const string Stopping = "Отключение";
    public const string Error = "Ошибка";
    public const string StartError = "Ошибка запуска";

    public const string StartNote = "Проверка шлюза и ранее принятого pin Check Point.";
    public const string StartFailed = "Не удалось запустить встроенный runtime.";
    public const string ConnectedNote = "SOCKS5h доступен на 127.0.0.1:1090.";
    public const string TunnelClosed = "Туннель закрыт.";
    public const string AnswerSent = "Ответ отправлен. Ждём шлюз.";
    public const string TrustNote = "Router впервые подключается к этому шлюзу с этого компьютера. Проверьте имя шлюза и нажмите «Подтвердить». Больше этот вопрос не появится.";
    public const string OtherCaNote = "Шлюз предъявил сертификат другого удостоверяющего центра. Введите его SHA-256 из доверенного канала ИТ или отмените вход.";
    public const string LoginNotSaved = "Шлюз принял вход, но сохранить логин не удалось.";
    public const string SavedPasswordSent = "Пароль отправлен. Ждём ответа шлюза.";
    public const string PasswordNotSaved = "Вход подтверждён. Сохранить пароль в диспетчере учётных данных не удалось.";
    public const string PasswordForgotten = "Пароль удалён. Введите его при следующем входе.";
    public const string PasswordForgetFailed = "Автоподстановка отключена. Не удалось удалить запись из диспетчера учётных данных.";
    public const string NoSavedAccount = "Сохранённого входа нет.";
    public const string SwitchingTitle = "Переключение на Router";
    public const string SwitchingNote = "Router отключает Check Point и готовит вход.";
    public const string UnknownRequest = "Неизвестный запрос шлюза.";
    public const string MissingProfile = "Не указан профиль входа.";
    public const string BrowserUnsupported = "Шлюз запросил вход в браузере, но выбран вход с кодом и паролем.";
    public const string BrowserTitle = "Вход в браузере";
    public const string BrowserNote = "Завершите вход в открывшемся браузере. После этого Router продолжит подключение автоматически.";
    public const string BrowserAddressRefused = "Шлюз прислал неожиданный адрес для входа в браузере. Подключение остановлено.";
    public const string AttemptEnded = "Попытка входа завершилась.";

    /// <summary>The attempt was stopped because one preparation step made no progress.</summary>
    public static string Stalled(string step, TimeSpan limit)
    {
        var minutes = Math.Max(1, (int)Math.Round(limit.TotalMinutes));
        var where = string.IsNullOrWhiteSpace(step) ? string.Empty : " Шаг: «" + step.Trim().TrimEnd('…', '.') + "».";
        return $"Подключение остановлено: {minutes} мин. без ответа от шлюза или Check Point.{where} Нажмите «Подключить» ещё раз. Если повторится, пришлите журналы (Диагностика → «Сохранить и открыть логи…»).";
    }

    public static readonly FrozenDictionary<string, string> StageNotes = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["gateway_dns_lookup"] = "Ищем IPv4-адрес шлюза Check Point через DNS…",
        ["gateway_dns_retry"] = "DNS не вернул адрес шлюза. Повторяем запрос автоматически…",
        ["gateway_dns_verified"] = "Адрес шлюза подтверждён. Проверяем сертификат…",
        ["gateway_anchor_verified"] = "Подлинность шлюза проверена. Подготовка входа…",
        ["gateway_capabilities"] = "Получение способов входа от проверенного шлюза…",
        ["transport_preflight"] = "Автоматический выбор способа подключения к шлюзу…",
        ["ipsec_negotiating"] = "Подготовка IPsec и проверка сертификата шлюза…",
        ["ipsec_gateway_verified"] = "Шлюз IPsec проверен. Ответьте на запросы входа.",
        ["official_handoff"] = "Проверка состояния официального Check Point…",
        ["gateway_recheck"] = "Проверяем шлюз перед входом…",
        ["gateway_verified"] = "Введите данные, которые запросит Check Point, в этом окне.",
        ["authenticated"] = "Ожидаем готовность туннеля и корпоративный DNS.",
        ["ssl_dataplane_connected"] = "TLS открыт, ожидаем готовность туннеля.",
        ["socks_starting"] = "Получены адрес и DNS. Проверяем SOCKS…",
    }.ToFrozenDictionary(StringComparer.Ordinal);

    private static readonly FrozenDictionary<string, string> Failures = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["TRUST_SOURCE_NOT_PORTED"] = "Проверка шлюза на этой системе не поддерживается. Подключение остановлено.",
        ["OFFICIAL_CLIENT_MISSING"] = "Не найден клиент Check Point Endpoint Security. Router проверяет шлюз по его настройкам: установите клиент и подключитесь им один раз.",
        ["OFFICIAL_CLIENT_AMBIGUOUS"] = "Найдено несколько установок Check Point. Router не выбирает между ними. Подключение остановлено.",
        ["OFFICIAL_SIGNATURE_INVALID"] = "Подпись клиента Check Point не прошла проверку. Подключение остановлено.",
        ["OFFICIAL_PIN_MISSING"] = "Клиент Check Point ещё не подтверждал этот шлюз. Подключитесь им один раз и примите отпечаток.",
        ["OFFICIAL_PIN_MISMATCH"] = "Отпечаток шлюза не совпадает с подтверждённым в Check Point. Вход заблокирован.",
        ["OFFICIAL_SERVICE_NOT_STARTED"] = "Служба Check Point не запущена.",
        ["INVALID_DOMAINS"] = "Список доступов пуст или повреждён. Откройте «Доступы…» и сохраните список.",
        ["BROWSER_PORT_UNAVAILABLE"] = "Порт возврата 7779 занят другим приложением. Освободите его или выберите код и пароль.",
        ["BROWSER_LOCAL_UNAVAILABLE"] = "Не удалось подготовить браузерный вход: порт занят или клиент Check Point не прошёл проверку. Официальный VPN сохранён. Можно выбрать код и пароль.",
        ["BROWSER_NOT_ADVERTISED"] = "Шлюз не предлагает браузерный вход. Можно войти с кодом и паролем.",
        ["BROWSER_REALM_AMBIGUOUS"] = "Шлюз предлагает несколько браузерных профилей. Выбор не определён. Можно использовать код и пароль.",
        ["BROWSER_CAPABILITY_UNKNOWN"] = "Не удалось проверить возможности браузерного входа. Проверьте сеть или выберите код и пароль.",
        ["IDP_REALM_NOT_FOUND"] = "Возможности браузерного входа не определены.",
        ["BROWSER_TIMEOUT"] = "За три минуты Router не получил подтверждение из браузера. Нажмите «Подключить» и завершите вход в новой вкладке.",
        ["BROWSER_PROOF_REJECTED"] = "Шлюз отклонил ответ браузера для этой попытки.",
        ["IPSEC_BROWSER_UNSUPPORTED"] = "Для этого шлюза используйте «Код + пароль». Браузерный вход через IPsec пока не поддерживается.",
        ["SITE_SAN_MISMATCH"] = "Сертификат шлюза не подтверждает имя сайта Check Point или его текущий IP. Для входа через Router уточните у ИТ DNS-имя для TLS или попросите добавить имя сайта в сертификат. Вход остановлен до отправки учётных данных.",
        ["OFFICIAL_GATEWAY_OBJECT_UNCONFIRMED"] = "Check Point не подтвердил, что сертификат принадлежит активному шлюзу выбранного сайта. Используйте штатный Check Point.",
        ["GATEWAY_CN_UNSUPPORTED"] = "Не удалось сопоставить имя в сертификате шлюза с записью доверия Check Point. Уточните у ИТ сертификат для этого сайта.",
        ["DNS_SAN_VERIFIER_UNAVAILABLE"] = "Среда TLS не поддерживает обязательную проверку DNS-имени в сертификате. Переустановите Router.",
        ["GATEWAY_DNS_TIMEOUT"] = "Истекло время ожидания DNS. Windows не получила IPv4-адрес шлюза Check Point. Проверьте сеть. Если включён другой VPN, переподключите его и повторите вход.",
        ["GATEWAY_DNS_UNRESOLVED"] = "DNS Windows не смог определить IPv4-адрес шлюза Check Point. Проверьте сеть и имя сайта в Check Point. Если включён другой VPN, проверьте его подключение.",
        ["SITE_ADDRESS_MISMATCH"] = "Адрес шлюза из Check Point отсутствует в ответе DNS. Проверьте выбранный сайт и его адрес в штатном клиенте.",
        ["APPROVED_GATEWAY_MISMATCH"] = "Шлюз или его сертификат отличается от заранее проверенной конфигурации. Вход заблокирован; подтвердите изменение у владельца конфигурации.",
        ["APPROVED_GATEWAY_INVALID"] = "Проверенная конфигурация шлюза повреждена. Вход заблокирован; переустановите Router.",
        ["OFFICIAL_INFO_TIMEOUT"] = "Служба Check Point не ответила за отведённое время. Сохраните отчёт: Диагностика → «Сохранить и открыть логи…»; в нём есть проверка клиента Check Point.",
        ["OFFICIAL_INFO_FAILED"] = "Check Point не вернул состояние рабочего подключения. Проверьте готовность штатного клиента и повторите вход.",
        ["OFFICIAL_SITE_MISSING"] = "Check Point не сообщил рабочее подключение. Проверьте его настройку в штатном клиенте.",
        ["OFFICIAL_SITE_FORMAT_UNSUPPORTED"] = "Router не смог однозначно определить сайт и IPv4-шлюз из профиля Check Point. Штатный VPN можно оставить включённым. Сохраните отчёт: Диагностика → «Сохранить и открыть логи…», и передайте файл целиком.",
        ["OFFICIAL_SITE_AMBIGUOUS"] = "В Check Point несколько сайтов. Для первого входа нужен выбор сайта и его подтверждённая привязка. Подключитесь один раз в Check Point к своему сайту.",
        ["SELECTED_SITE_MISSING"] = "Выбранный сайт отсутствует в настройках Check Point. Повторите подключение и выберите настроенный адрес из инструкции ИТ.",
        ["INVALID_SITE_SELECTION"] = "Не удалось прочитать выбор сайта. Повторите подключение и выберите сайт заново.",
        ["OFFICIAL_CONNECT_ASSIGNED_SITE"] = "Для первой привязки подключитесь в штатном Check Point к сайту из инструкции ИТ, затем повторите вход здесь.",
        ["OFFICIAL_OTHER_SITE_ACTIVE"] = "В Check Point активен другой сайт. Его подключение сохранено. Для входа в Router используйте ранее привязанный сайт.",
        ["OFFICIAL_SELECTION_CHANGED"] = "Сайт или его состояние изменились во время подключения. Вход остановлен; проверьте выбранный сайт Check Point.",
        ["ALTERNATE_CA_NOT_CONFIRMED"] = "Отпечаток CA другого шлюза не подтверждён. Сверьте SHA-256 с ИТ. Привязка не сохранена.",
        ["OFFICIAL_STATE_UNKNOWN"] = "Check Point не сообщил однозначное состояние рабочего VPN. Вход остановлен до проверки клиента.",
        ["MFA_REPEAT_STOPPED"] = "Вход остановлен. После кода снова пришёл тот же запрос. Не повторяйте ввод. Проверьте способ входа или используйте Passkey.",
        ["OFFICIAL_VPN_NOT_IDLE"] = "Отключите официальный VPN.",
        ["SOCKS_PORT_OCCUPIED"] = "Порт 1090 занят.",
        ["OFFICIAL_GUI_HANDOFF_FAILED"] = "Не удалось штатно закрыть клиент Check Point.",
        ["OFFICIAL_DISCONNECT_FAILED"] = "Официальный VPN не подтвердил отключение. Повторите переключение.",
        ["TimeoutError"] = "Шлюз не ответил вовремя. Возможности входа не проверены.",
        ["ConnectionRefusedError"] = "Шлюз недоступен. Возможности входа не проверены.",
        ["SSL_SESSION_REFUSED"] = "После авторизации шлюз закрыл SSL-сеанс до готовности SOCKS.",
        ["SSL_HELLO_TIMEOUT"] = "Шлюз не подтвердил готовность SSL-туннеля.",
        ["IPSEC_FAILED"] = "Не удалось установить IPsec-туннель. Причина записана в журнал: Диагностика → «Сохранить и открыть логи…».",
        ["IPSEC_TRANSPORT_LOST"] = "Соединение IPsec закрылось.",
        ["IPSEC_START_TIMEOUT"] = "Шлюз не подтвердил готовность IPsec вовремя.",
        ["IPSEC_CONTROL_INVALID"] = "IPsec вернул неподтверждённые данные. Подключение остановлено.",
        ["IPSEC_REQUIRED"] = "Шлюз сейчас принимает подключение только через IPsec (код 205), а модуль IPsec (cvr-ipsec.exe) не найден в установке. Переустановите Router. Код не запрошен, официальный клиент Check Point не тронут.",
        ["IPSEC_PACKET_INVALID"] = "IPsec передал повреждённый пакет. Подключение остановлено.",
        ["TRANSPORT_PREFLIGHT_INVALID"] = "Не удалось определить способ подключения к шлюзу.",
        ["TRANSPORT_LOST"] = "Соединение потеряно. Для восстановления войдите снова.",
        ["SSLCertVerificationError"] = "Ошибка проверки сертификата шлюза.",
        ["SAVED_SITE_OR_PIN_CHANGED"] = "Изменилась привязка к шлюзу. Вход заблокирован.",
        ["AUTHENTICATION_REJECTED"] = "Шлюз отклонил вход. Перед новой попыткой проверьте способ входа и состояние учётной записи.",
    }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>The note of the Check Point check before the first login, checkpointNotice on macOS.</summary>
    public static string? CheckPointNotice(string? state, string? code) => state switch
    {
        "missing" => "Check Point Endpoint Security не найден. Router берёт из него адрес шлюза. Установите Check Point или обратитесь в ИТ.",
        "attention" => code switch
        {
            "OFFICIAL_SIGNATURE_INVALID" => "Check Point не прошёл проверку подписи. Переустановите Check Point Endpoint Security.",
            "UNTRUSTED_OFFICIAL_FILE" or "UNTRUSTED_OFFICIAL_DIRECTORY" => "Файлы Check Point не прошли проверку. Переустановите Check Point Endpoint Security.",
            "SAVED_SITE_OR_PIN_CHANGED" => "Сайт в Check Point не совпадает с запомненным шлюзом. Выберите в Check Point прежний сайт.",
            "OFFICIAL_CLIENT_AMBIGUOUS" => Failures["OFFICIAL_CLIENT_AMBIGUOUS"],
            { } known when Failures.TryGetValue(known, out var text) && !known.StartsWith("BROWSER", StringComparison.Ordinal) => text,
            _ => $"Check Point требует внимания ({code}). Подробности в «Диагностике».",
        },
        _ => null,
    };

    public static string Failure(string code, int? serverCode, IReadOnlyList<string>? serverWords = null)
    {
        var text = Failures.TryGetValue(code, out var known) ? known : $"Подключение закрыто ({code}).";
        if (code == "AUTHENTICATION_REJECTED")
        {
            // The gateway's own reason, filtered by the engine to words from a fixed list.
            var words = serverWords is { Count: > 0 } ? string.Join(' ', serverWords) : null;
            return (words, serverCode) switch
            {
                ({ } said, { } number) => $"{text} Ответ шлюза (код {number}): «{said}».",
                ({ } said, null) => $"{text} Ответ шлюза: «{said}».",
                (null, { } number) => $"{text} Код шлюза: {number}.",
                _ => text,
            };
        }

        return code == "SSL_SESSION_REFUSED" && serverCode is { } gateway ? $"{text} Код шлюза: {gateway}." : text;
    }

    public static string UnexpectedExit(int exitCode) => $"Сеанс неожиданно завершился (код {exitCode}).";
}
