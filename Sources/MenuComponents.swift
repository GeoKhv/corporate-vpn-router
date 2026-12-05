import AppKit
import CryptoKit

func gatewaySetupMessage(_ code: String) -> String? {
    ["SITE_SAN_MISMATCH": "Сертификат шлюза не подтверждает имя сайта Check Point или его текущий IP. Для входа через Router уточните у ИТ DNS-имя для TLS или попросите добавить имя сайта в сертификат. Вход остановлен до отправки учётных данных.",
     "OFFICIAL_GATEWAY_OBJECT_UNCONFIRMED": "Check Point не подтвердил, что сертификат принадлежит активному шлюзу выбранного сайта. Используйте штатный Check Point.",
     "GATEWAY_CN_UNSUPPORTED": "Не удалось сопоставить имя в сертификате шлюза с записью доверия Check Point. Уточните у ИТ сертификат для этого сайта.",
     "DNS_SAN_VERIFIER_UNAVAILABLE": "Среда TLS не поддерживает обязательную проверку DNS-имени в сертификате. Откройте приложение со штатным встроенным рантаймом.",
     "SYSTEM_DNS_ADDRESS_CONFLICT": "DNS другого подключения использует адрес рабочего адаптера Router. Рабочее подключение остановлено.",
     "SYSTEM_DNS_UNKNOWN": "Не удалось проверить DNS macOS. Проверьте сеть и повторите подключение.",
     "GATEWAY_DNS_TIMEOUT": "Истекло время ожидания DNS. Mac не получил IPv4-адрес шлюза Check Point. Проверьте сеть. Если включён другой VPN, переподключите его и повторите вход.",
     "GATEWAY_DNS_UNRESOLVED": "DNS macOS не смог определить IPv4-адрес шлюза Check Point. Проверьте сеть и имя сайта в Check Point. Если включён другой VPN, проверьте его подключение.",
     "SITE_ADDRESS_MISMATCH": "Адрес шлюза из Check Point отсутствует в ответе DNS. Проверьте выбранный сайт и его адрес в штатном клиенте.",
     "HELPER_SESSION_PENDING": "Помощник ещё завершает предыдущий сеанс. Дождитесь подтверждения очистки.",
     "HELPER_UNAVAILABLE": "Установленный помощник маршрутов временно не отвечает. Повторите проверку без прав администратора; macOS перезапускает службу после сбоя.",
     "APPROVED_GATEWAY_MISMATCH": "Шлюз или его сертификат отличается от заранее проверенной конфигурации. Вход заблокирован; подтвердите изменение у владельца конфигурации.",
     "APPROVED_GATEWAY_INVALID": "Проверенная конфигурация шлюза повреждена. Вход заблокирован; восстановите приложение из проверенного архива.",
     "HELPER_UPDATE_REQUIRED": "Нажмите «Обновить помощник маршрутов…» в этом окне и подтвердите запрос macOS.",
     "HELPER_POLICY_APPROVAL_REQUIRED": "Помощник не подтвердил правила рабочего профиля. Откройте «Доступы…», проверьте список рабочих адресов и разрешения помощника.",
     "OFFICIAL_INFO_TIMEOUT": "Служба Check Point не ответила за отведённое время. Выполните проверку службы из меню Router.",
     "CHECKPOINT_START_NOT_AUTHORIZED": "Служба Check Point не запущена. Обновите разрешения помощника маршрутов, чтобы Router мог запустить её автоматически.",
     "CHECKPOINT_INSTALLATION_CHANGED": "Не удалось подтвердить установку и подпись службы Check Point. Проверьте штатный клиент.",
     "CHECKPOINT_SERVICE_DISABLED": "Системная служба Check Point отключена. Проверьте настройки с администратором Mac.",
     "CHECKPOINT_SERVICE_STATE_UNKNOWN": "Не удалось проверить состояние службы Check Point в macOS. Откройте проверку службы в меню Router.",
     "CHECKPOINT_BOOTSTRAP_FAILED": "macOS не удалось загрузить службу Check Point. Откройте проверку службы в меню Router.",
     "CHECKPOINT_SERVICE_STILL_UNAVAILABLE": "Служба Check Point зарегистрирована в macOS, но ещё не отвечает. Откройте проверку службы в меню Router.",
     "OFFICIAL_SERVICE_NOT_STARTED": "Check Point сообщил, что его служба недоступна. Это не означает, что VPN должен быть подключён. Выполните «Проверить службу Check Point» в меню Router; простой перезапуск окна может не восстановить службу.",
     "OFFICIAL_INFO_FAILED": "Check Point не вернул состояние рабочего подключения. Проверьте готовность штатного клиента и повторите вход.",
     "OFFICIAL_SITE_MISSING": "Check Point не сообщил рабочее подключение. Проверьте его настройку в штатном клиенте.",
     "OFFICIAL_SITE_FORMAT_UNSUPPORTED": "Router не смог однозначно определить сайт и IPv4-шлюз из профиля Check Point. Штатный VPN можно оставить включённым. Откройте «Диагностика…» → «Сохранить и открыть логи…». Для разбора достаточно передать полученный файл целиком.",
     "OFFICIAL_SITE_AMBIGUOUS": "В Check Point несколько сайтов. Для первого входа нужен выбор сайта и его подтверждённая привязка. Сохраните отчёт в «Диагностике» для подготовки профиля.",
     "SELECTED_SITE_MISSING": "Выбранный сайт отсутствует в настройках Check Point. Повторите подключение и выберите настроенный адрес из инструкции ИТ.",
     "INVALID_SITE_SELECTION": "Не удалось прочитать выбор сайта. Повторите подключение и выберите сайт заново.",
     "OFFICIAL_CONNECT_ASSIGNED_SITE": "Для первой привязки подключитесь в штатном Check Point к сайту из инструкции ИТ, затем повторите вход здесь.",
     "OFFICIAL_OTHER_SITE_ACTIVE": "В Check Point активен другой сайт. Его подключение сохранено. Для входа в Router используйте ранее привязанный сайт.",
     "OFFICIAL_SELECTION_CHANGED": "Сайт или его состояние изменились во время подключения. Вход остановлен; проверьте выбранный сайт Check Point.",
     "ALTERNATE_CA_NOT_CONFIRMED": "Отпечаток CA другого шлюза не подтверждён. Сверьте SHA-256 с ИТ. Привязка не сохранена.",
     "OFFICIAL_STATE_UNKNOWN": "Check Point не сообщил однозначное состояние рабочего VPN. Вход остановлен до проверки клиента."][code]
}

enum Health: String {
    case idle, waiting, ready, error
    var color: NSColor {
        switch self {
        case .idle: return .systemGray
        case .waiting: return .systemYellow
        case .ready: return .systemGreen
        case .error: return .systemRed
        }
    }
    var menuTitle: String {
        switch self {
        case .idle: return "VPN выкл."
        case .waiting: return "VPN вход"
        case .ready: return "VPN вкл."
        case .error: return "VPN сбой"
        }
    }
    func dot() -> NSImage {
        let img = NSImage(size: NSSize(width: 14, height: 14), flipped: false) { bounds in
            self.color.setFill()
            NSBezierPath(ovalIn: bounds.insetBy(dx: 2, dy: 2)).fill()
            NSColor.labelColor.withAlphaComponent(0.35).setStroke()
            NSBezierPath(ovalIn: bounds.insetBy(dx: 2, dy: 2)).stroke()
            return true
        }
        img.isTemplate = false
        return img
    }
}

final class RouterWindow: NSWindow {
    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        if event.modifierFlags.intersection(.deviceIndependentFlagsMask) == .command,
           event.charactersIgnoringModifiers?.lowercased() == "w" {
            performClose(nil)
            return true
        }
        return super.performKeyEquivalent(with: event)
    }
}

struct LoginScope: Codable, Equatable {
    let site: String
    let pin: String
    let realm: String
    var method: String? = nil // nil is the original OTP profile
}

struct LocalAccount: Codable {
    let scope: LoginScope
    let username: String
}

struct AccountBook {
    let url: URL
    var accounts: [LocalAccount] {
        (try? JSONDecoder().decode([LocalAccount].self, from: Data(contentsOf: url))) ?? []
    }
    func set(_ username: String?, for scope: LoginScope) throws {
        var records = accounts.filter { $0.scope != scope }
        if let username { records.append(LocalAccount(scope: scope, username: username)) }
        try JSONFile.write(records, to: url)
    }
}

// AppKit retains its native secure field editor. Only one bullet-sized region
// inside that editor receives a temporary, non-accessible drawing overlay.
final class InlineSecureField: NSSecureTextField {
    private var overlay: SecureCharacterOverlay?
    private var timer: Timer?
    private var selectionObserver: NSObjectProtocol?
    var echoEnabled = true

    func hideEcho() {
        timer?.invalidate(); timer = nil
        overlay?.removeFromSuperview(); overlay = nil
        if let selectionObserver { NotificationCenter.default.removeObserver(selectionObserver) }
        selectionObserver = nil
    }
    func showTypedCharacter(event: NSEvent?) {
        hideEcho()
        guard echoEnabled, window?.isKeyWindow == true,
              let event, event.type == .keyDown,
              ![51,117,114].contains(event.keyCode),
              event.modifierFlags.intersection([.command,.control,.function]).isEmpty,
              let typed = event.characters, !typed.isEmpty,
              !typed.unicodeScalars.contains(where:{CharacterSet.controlCharacters.contains($0)}),
              let editor = currentEditor() as? NSTextView, !editor.hasMarkedText(),
              editor.selectedRange().length == 0, editor.selectedRange().location > 0,
              let layout = editor.layoutManager, let container = editor.textContainer else { return }
        let text = editor.string as NSString
        let range = text.rangeOfComposedCharacterSequence(at:editor.selectedRange().location-1)
        let character = text.substring(with:range)
        guard character.decomposedStringWithCanonicalMapping.contains(typed.decomposedStringWithCanonicalMapping) else { return }
        layout.ensureLayout(for:container)
        let glyphs = layout.glyphRange(forCharacterRange:range, actualCharacterRange:nil)
        var rect = layout.boundingRect(forGlyphRange:glyphs, in:container)
        rect.origin.x += editor.textContainerOrigin.x
        rect.origin.y += editor.textContainerOrigin.y
        guard rect.width > 0 else { return }
        let view = SecureCharacterOverlay(frame:rect)
        view.character = character; view.font = editor.font ?? .systemFont(ofSize:13)
        view.background = editor.backgroundColor
        view.foreground = editor.textColor ?? .textColor
        editor.addSubview(view); overlay = view
        selectionObserver = NotificationCenter.default.addObserver(forName:NSTextView.didChangeSelectionNotification, object:editor, queue:.main) { [weak self] _ in self?.hideEcho() }
        timer = Timer.scheduledTimer(withTimeInterval:1, repeats:false) { [weak self] _ in self?.hideEcho() }
    }
}

private final class SecureCharacterOverlay: NSView {
    var character = "", font = NSFont.systemFont(ofSize:13)
    var background = NSColor.textBackgroundColor, foreground = NSColor.textColor
    override var isFlipped: Bool { true }
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
    override func draw(_ dirtyRect: NSRect) {
        background.setFill(); bounds.fill()
        let size = (character as NSString).size(withAttributes:[.font:font])
        let scale = min(1, bounds.width / max(size.width,1))
        NSGraphicsContext.saveGraphicsState()
        let transform = AffineTransform(scale:scale)
        (transform as NSAffineTransform).concat()
        (character as NSString).draw(at:NSPoint(x:0,y:(bounds.height/scale-size.height)/2),
                                    withAttributes:[.font:font,.foregroundColor:foreground])
        NSGraphicsContext.restoreGraphicsState()
    }
}

struct Finding {
    let health: Health
    let text: String
    let checked: Date
}

func makeColumn(_ views: [NSView], spacing: CGFloat = 10) -> NSStackView {
    let column = NSStackView(views: views)
    column.orientation = .vertical
    column.alignment = .leading
    column.spacing = spacing
    return column
}

func attachColumn(_ column: NSStackView, to window: NSWindow, footer: NSView? = nil) {
    let content = NSView()
    window.contentView = content
    column.translatesAutoresizingMaskIntoConstraints = false
    content.addSubview(column)
    var constraints = [
        column.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
        column.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 22),
        column.trailingAnchor.constraint(lessThanOrEqualTo: content.trailingAnchor, constant: -22)
    ]
    if let footer {
        footer.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(footer)
        constraints += [footer.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 22),
                        footer.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -22),
                        footer.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -12),
                        column.bottomAnchor.constraint(lessThanOrEqualTo: footer.topAnchor, constant: -12)]
    } else { constraints.append(column.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -18)) }
    NSLayoutConstraint.activate(constraints)
}

// A probe describes one endpoint, not the health of every corporate website.
struct HTTPSProbeResult {
    let exitCode: Int32
    let httpStatus: Int?
    let tlsVerify: Int?
    init(exitCode: Int32, output: String) {
        self.exitCode = exitCode
        let fields = output.split(whereSeparator: { $0.isWhitespace })
        httpStatus = fields.count == 2 ? Int(fields[0]) : nil
        tlsVerify = fields.count == 2 ? Int(fields[1]) : nil
    }
    var reachable: Bool {
        // curl 63: the configured response-body limit was reached after headers.
        (exitCode == 0 || exitCode == 63) && tlsVerify == 0 &&
            httpStatus.map { (100...599).contains($0) } == true
    }
    var reason: String {
        if reachable { return "TLS проверен, ответ HTTP \(httpStatus!)" }
        if let tlsVerify, tlsVerify != 0 { return "сертификат TLS не прошёл проверку (\(tlsVerify))" }
        switch exitCode {
        case 5, 6: return "имя адреса не разрешилось"
        case 7: return "не удалось установить соединение"
        case 28, -2: return "истекло время ожидания ответа"
        case 35, 51, 58, 59, 60, 77: return "ошибка проверки или согласования TLS"
        case 97: return "SOCKS не смог подключить этот адрес"
        default: return "проверка не завершилась (код \(exitCode))"
        }
    }
    var metrics: [String:Any] {
        var result: [String:Any] = ["curlExit": Int(exitCode), "reachable": reachable, "method": "GET"]
        if let httpStatus { result["httpStatus"] = httpStatus }
        if let tlsVerify { result["tlsVerify"] = tlsVerify }
        return result
    }
}
func copyReportFile(_ url: URL, to pasteboard: NSPasteboard = .general) -> Bool {
    guard url.isFileURL, (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true else { return false }
    pasteboard.clearContents()
    return pasteboard.writeObjects([url as NSURL])
}

// The work password, saved only after the gateway accepted it, one per
// gateway profile and login, sealed on this Mac (SealedPasswords). The
// gateway's prompt and the password's place among the questions are kept
// with it.
struct SavedPassword: Equatable {
    let password: String
    var prompt: String? = nil
    var ordinal: Int? = nil
}
protocol PasswordStore: AnyObject {
    func read(_ scope: LoginScope, _ user: String) -> SavedPassword?
    func save(_ saved: SavedPassword, for scope: LoginScope, _ user: String) -> Bool
    func remove(_ scope: LoginScope, _ user: String)
}
func passwordKey(_ scope: LoginScope, _ user: String) -> String {
    [scope.site, scope.pin, scope.realm, user].joined(separator: "\n")
}
// The key that seals saved passwords. In the app it lives in the Secure Enclave:
// the file keeps only a wrapped reference that works on this Mac alone, and no
// system dialog is ever shown (unlike the login Keychain, whose access list is
// tied to the ad hoc signature and asks again after every update).
protocol PasswordSealKey {
    var publicKey: P256.KeyAgreement.PublicKey { get }
    var stored: Data { get }
    func sharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret
}
struct EnclaveSealKey: PasswordSealKey {
    let key: SecureEnclave.P256.KeyAgreement.PrivateKey
    var publicKey: P256.KeyAgreement.PublicKey { key.publicKey }
    var stored: Data { key.dataRepresentation }
    func sharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret { try key.sharedSecretFromKeyAgreement(with: peer) }
}
// Tests only: the same sealing with an ordinary key.
struct SoftwareSealKey: PasswordSealKey {
    let key: P256.KeyAgreement.PrivateKey
    var publicKey: P256.KeyAgreement.PublicKey { key.publicKey }
    var stored: Data { key.rawRepresentation }
    func sharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret { try key.sharedSecretFromKeyAgreement(with: peer) }
}

// Saved passwords in Router's own data folder, one file, owner-only (0600).
// Each entry: a fresh P-256 key agreement with the sealing key, HKDF-SHA256 and
// AES-256-GCM bound to the account; the account itself is stored as a SHA-256.
// Anything that does not open (other Mac, damaged or edited file) reads as no
// password: Router then asks for it and saves it again.
final class SealedPasswords: PasswordStore {
    let url: URL
    private let newKey: () throws -> PasswordSealKey
    private let loadKey: (Data) throws -> PasswordSealKey
    init(url: URL, newKey: @escaping () throws -> PasswordSealKey, loadKey: @escaping (Data) throws -> PasswordSealKey) {
        self.url = url; self.newKey = newKey; self.loadKey = loadKey
    }
    static func enclave(_ url: URL) -> SealedPasswords? {
        guard SecureEnclave.isAvailable else { return nil }
        return SealedPasswords(url: url,
            newKey: { EnclaveSealKey(key: try SecureEnclave.P256.KeyAgreement.PrivateKey()) },
            loadKey: { EnclaveSealKey(key: try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: $0)) })
    }
    private struct Entry: Codable { let ephemeral: Data; let sealed: Data }
    private struct Book: Codable { var version = 1; var key: Data; var items: [String: Entry] }
    private struct Plain: Codable { let password: String; let prompt: String?; let ordinal: Int? }
    private static let salt = Data("Corporate VPN Router saved password v1".utf8)

    private func id(_ account: String) -> String {
        SHA256.hash(data: Data(account.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    private func box(_ shared: SharedSecret, _ account: Data) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Self.salt, sharedInfo: account, outputByteCount: 32)
    }
    private func load() -> Book? {
        guard let data = try? Data(contentsOf: url), let book = try? JSONDecoder().decode(Book.self, from: data),
              book.version == 1 else { return nil }
        return book
    }
    private func write(_ book: Book) -> Bool {
        guard let data = try? JSONEncoder().encode(book) else { return false }
        let folder = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let temp = folder.appendingPathComponent("." + url.lastPathComponent + "." + UUID().uuidString)
        // Created owner-only from the start, then swapped in whole.
        guard FileManager.default.createFile(atPath: temp.path, contents: data, attributes: [.posixPermissions: 0o600]) else { return false }
        guard rename(temp.path, url.path) == 0 else { try? FileManager.default.removeItem(at: temp); return false }
        return true
    }
    func read(_ scope: LoginScope, _ user: String) -> SavedPassword? {
        let account = passwordKey(scope, user), bound = Data(account.utf8)
        guard let book = load(), let entry = book.items[id(account)],
              let key = try? loadKey(book.key),
              let peer = try? P256.KeyAgreement.PublicKey(x963Representation: entry.ephemeral),
              let shared = try? key.sharedSecret(with: peer),
              let sealed = try? AES.GCM.SealedBox(combined: entry.sealed),
              let data = try? AES.GCM.open(sealed, using: box(shared, bound), authenticating: bound),
              let plain = try? JSONDecoder().decode(Plain.self, from: data) else { return nil }
        return SavedPassword(password: plain.password, prompt: plain.prompt, ordinal: plain.ordinal)
    }
    func save(_ saved: SavedPassword, for scope: LoginScope, _ user: String) -> Bool {
        let account = passwordKey(scope, user), bound = Data(account.utf8)
        var book = load()
        var key = book.flatMap { try? loadKey($0.key) }
        if key == nil {
            // No usable key (first save, another Mac, damaged file): start over.
            guard let fresh = try? newKey() else { return false }
            key = fresh; book = Book(key: fresh.stored, items: [:])
        }
        guard var book, let key,
              let plain = try? JSONEncoder().encode(Plain(password: saved.password, prompt: saved.prompt, ordinal: saved.ordinal)) else { return false }
        let ephemeral = P256.KeyAgreement.PrivateKey()
        guard let shared = try? ephemeral.sharedSecretFromKeyAgreement(with: key.publicKey),
              let sealed = try? AES.GCM.seal(plain, using: box(shared, bound), authenticating: bound),
              let combined = sealed.combined else { return false }
        book.items[id(account)] = Entry(ephemeral: ephemeral.publicKey.x963Representation, sealed: combined)
        return write(book)
    }
    func remove(_ scope: LoginScope, _ user: String) {
        guard var book = load(), book.items.removeValue(forKey: id(passwordKey(scope, user))) != nil else { return }
        _ = write(book)
    }
}
// A Mac without a Secure Enclave keeps nothing: the password is asked each time.
final class NoPasswords: PasswordStore {
    func read(_ scope: LoginScope, _ user: String) -> SavedPassword? { nil }
    func save(_ saved: SavedPassword, for scope: LoginScope, _ user: String) -> Bool { true }
    func remove(_ scope: LoginScope, _ user: String) {}
}
final class MemoryPasswords: PasswordStore {
    var items = [String: SavedPassword]()
    func read(_ scope: LoginScope, _ user: String) -> SavedPassword? { items[passwordKey(scope, user)] }
    func save(_ saved: SavedPassword, for scope: LoginScope, _ user: String) -> Bool { items[passwordKey(scope, user)] = saved; return true }
    func remove(_ scope: LoginScope, _ user: String) { items[passwordKey(scope, user)] = nil }
}

enum SecretPromptKind { case password, code }

// The gateway repeats a question after a wrong answer with words like
// "Access denied - wrong user name or password": the same question again.
func retryPrompt(_ prompt: String) -> Bool {
    let text = prompt.lowercased()
    return ["access denied", "wrong", "incorrect", "invalid", "try again", "неверн", "отказ", "повтор", "не принят"].contains { text.contains($0) }
}

// One login attempt. The realm has exactly two factors (session.py accepts only
// ['password','password']), and the gateway asks them in a fixed order: the
// Indeed code first, then the account password. The window asks only the code;
// Router sends the password itself and asks it only when it does not know it.
struct PasswordAttempt {
    static let passwordPlace = 2
    var draft: String?            // typed in the login form for this attempt
    var saved: SavedPassword?
    // Factor position; a repeated question keeps its position.
    private(set) var ordinal = 0
    private(set) var prompts: [Int: String] = [:]
    private(set) var answers: [Int: String] = [:]
    private(set) var filled: (ordinal: Int, fromSaved: Bool)?
    // True from an automatic answer until the gateway asks anything else.
    private(set) var awaitingVerdict = false
    private(set) var lastKind = SecretPromptKind.code
    private(set) var retrying = false
    private(set) var passwordRejected = false   // the gateway asked the password again
    private(set) var savedRejected = false      // ... after the saved one
    init(draft: String? = nil, saved: SavedPassword? = nil) { self.draft = draft; self.saved = saved }
    var known: String? { draft ?? (savedRejected ? nil : saved?.password) }

    mutating func question(prompt: String, secret: Bool) -> String? {
        if ordinal > 0, retryPrompt(prompt) {
            // The same question again after a wrong answer: never answered by itself.
            retrying = true; awaitingVerdict = false
            if lastKind == .password {
                passwordRejected = true
                if let wasFilled = filled {
                    if wasFilled.fromSaved { savedRejected = true } else { draft = nil }
                    filled = nil
                }
            }
            answers[ordinal] = nil
            return nil
        }
        ordinal += 1; retrying = false; awaitingVerdict = false
        prompts[ordinal] = prompt
        lastKind = secret && ordinal == Self.passwordPlace ? .password : .code
        guard lastKind == .password, let value = known else { return nil }
        filled = (ordinal, draft == nil); awaitingVerdict = true
        answers[ordinal] = value
        return value
    }
    mutating func typed(value: String) { answers[ordinal] = value }

    var passwordToSave: SavedPassword? {
        guard let value = answers[Self.passwordPlace], !value.isEmpty else { return nil }
        return SavedPassword(password: value, prompt: prompts[Self.passwordPlace], ordinal: Self.passwordPlace)
    }
    // Nothing to write when the accepted password is the one already kept.
    var passwordToStore: SavedPassword? {
        guard let new = passwordToSave else { return nil }
        return saved?.password == new.password && saved?.ordinal == new.ordinal ? nil : new
    }
    // The gateway refused right after the automatic password.
    var passwordRefusedRightAway: Bool { awaitingVerdict }
    var filledFromSaved: Bool { filled?.fromSaved == true || savedRejected }
}
