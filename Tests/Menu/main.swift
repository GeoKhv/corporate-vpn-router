import AppKit
import CryptoKit

func check(_ condition: @autoclosure () -> Bool, _ message: @autoclosure () -> String = "", line: UInt = #line) {
    if !condition() { fputs("FAIL Tests/Menu/main.swift:\(line): \(message())\n", stderr); exit(1) }
}

func runTests() throws {

let root = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(UUID().uuidString)
// Never the installed app: tests write fixture engines into its resources.
let paths = ProductPaths(root: root.path, systemApplications: root.appendingPathComponent("Applications"))
defer { try? FileManager.default.removeItem(at: root) }
let application = NSApplication.shared
application.setActivationPolicy(.prohibited)
let menu = BetaMenu(paths: paths)
#if CVR_SELECTIVE_TUN
// Exercise first use without touching the real system helper or asking for admin.
menu.selective.inspectHelper = { _ in .missing }
#endif
application.delegate = menu
application.finishLaunching()
if menu.window == nil { menu.applicationDidFinishLaunching(Notification(name: NSApplication.didFinishLaunchingNotification)) }
#if CVR_SELECTIVE_TUN
func until(_ predicate: () -> Bool) {
    let deadline = Date().addingTimeInterval(8)
    while !predicate() && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.01)) }
    check(predicate(), "asynchronous UI operation did not finish")
}
until { menu.selective.helperAvailability == .missing }
check(menu.setupBrowser.title == "Установить помощник маршрутов…" && menu.setupBrowser.isEnabled && menu.primary.isEnabled)
check(menu.window.isVisible && menu.detail.stringValue.contains("не установлен"))
var authorizationCalls = 0
let releaseAuthorization = DispatchSemaphore(value: 0)
menu.selective.authorizeHelper = { arguments in
    authorizationCalls += 1
    check(arguments[1] == SelectiveRouter.authorizationScript && arguments[2].contains(" --install "))
    _ = releaseAuthorization.wait(timeout: .now() + 8)
    return "User canceled. (-128)"
}
menu.selective.manageHelper(resources: menu.resources)
check(!menu.setupBrowser.isEnabled && !menu.primary.isEnabled && menu.stage == "Настройка маршрутов", "Standalone helper maintenance must prevent a concurrent connection")
menu.selective.manageHelper(resources: menu.resources) // A double click must not launch a second request.
menu.window.orderOut(nil)
releaseAuthorization.signal()
until { menu.selective.state == "error" }
check(authorizationCalls == 1 && menu.window.isVisible && menu.note.contains("отменены"))
check(menu.setupBrowser.title == "Установить помощник маршрутов…" && menu.setupBrowser.isEnabled)
menu.selective.authorizeHelper = { _ in "Fixture install failure" }
menu.selective.manageHelper(resources: menu.resources)
until { menu.selective.state == "error" }
check(menu.note.contains("Fixture install failure") && menu.window.isVisible)
menu.selective.authorizeHelper = { _ in authorizationCalls += 1; return nil }
for availability: RouteHelperAvailability in [.unavailable, .checkFailed, .ready] {
    menu.selective.inspectHelper = { _ in availability }
    menu.selective.manageHelper(resources: menu.resources)
    check(authorizationCalls == 1, "Failed or unnecessary maintenance must not elevate")
}
menu.selective.inspectHelper = { _ in .unavailable }
menu.selective.checkHelper(resources: menu.resources)
until { menu.selective.helperAvailability == .unavailable }
check(menu.setupBrowser.title == "Повторить проверку помощника" && menu.primary.isEnabled)
menu.selective.inspectHelper = { _ in .ready }
menu.appRouting()
until { menu.selective.helperAvailability == .ready }
check(authorizationCalls == 1 && menu.note.contains("Всё готово"))
menu.selective.inspectHelper = { _ in .updateRequired }
menu.selective.checkHelper(resources: menu.resources)
until { menu.selective.helperAvailability == .updateRequired }
check(menu.setupBrowser.title == "Обновить помощник маршрутов…" && menu.primary.isEnabled)
menu.selective.inspectHelper = { _ in .ready }
menu.selective.manageHelper(resources: menu.resources)
check(authorizationCalls == 1 && menu.primary.isEnabled)

// Compile the exact privileged script, then execute its argv/shell handoff
// without the privilege clause against a harmless executable with a hostile path.
let scriptURL = root.appendingPathComponent("authorization.applescript")
try SelectiveRouter.authorizationScript.write(to: scriptURL, atomically: true, encoding: .utf8)
let compiled = command("/usr/bin/osacompile", ["-o", root.appendingPathComponent("authorization.scpt").path, scriptURL.path])
check(compiled.code == 0, compiled.output)
let strangeResources = root.appendingPathComponent("Тест ' \" \\ $() `echo bad` /Resources")
let helperURL = strangeResources.appendingPathComponent("RouteHelper/RouteHelper")
try FileManager.default.createDirectory(at: helperURL.deletingLastPathComponent(), withIntermediateDirectories: true)
try "#!/bin/sh\nprintf '%s\\n' \"$@\"\n".write(to: helperURL, atomically: true, encoding: .utf8)
try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helperURL.path)
for remove in [false, true] {
    var args = SelectiveRouter.authorizationArguments(resources: strangeResources, remove: remove)
    args[1] = args[1].replacingOccurrences(of: " with administrator privileges with prompt (item 2 of argv)", with: "")
    let result = command("/usr/bin/osascript", args, timeout: 10)
    check(result.code == 0 && result.output.replacingOccurrences(of: "\r", with: "\n").trimmingCharacters(in: .whitespacesAndNewlines) == (remove ? "--uninstall" : "--install\n\(getuid())"), result.output)
}
print("PASS first-use helper button, cancel/retry, errors, failed verification, update, successful verification, visible window, duplicate-action guard; actual AppleScript compilation and safe argv/shell handoff.")
#endif
// Check Point sync: one screen only for a new site; problems go to the main note.
menu.applySync("sign_in", code: nil)
check(!menu.syncActions.isHidden && !menu.syncOpen.isHidden && menu.syncContinue.isHidden, "sync screen asks to open Check Point")
check(menu.accountRow.isHidden && menu.mainActions.isHidden && menu.label.stringValue == "Синхронизация с Check Point")
check(menu.detail.stringValue.hasSuffix("Ждём входа в Check Point…"))
// Check Point connected: Router binds by itself, shows how far it got, confirms
// the gateway itself; the only button afterwards is «Продолжить».
let binder = Process(); binder.executableURL = URL(fileURLWithPath:"/bin/sleep"); binder.arguments = ["30"]; try binder.run()
let bindChannel = Pipe(); menu.engine = binder; menu.input = bindChannel.fileHandleForWriting
menu.syncState = "binding"; menu.syncBinding = true
menu.event(["stage":"gateway_dns_lookup"], binder)
check(menu.label.stringValue == "Синхронизация с Check Point" && menu.detail.stringValue.hasPrefix("Check Point подключён. Router собирает данные шлюза…")
      && menu.detail.stringValue.contains("Ищем IPv4-адрес шлюза"), menu.detail.stringValue)
check(menu.syncActions.isHidden && menu.promptBox.isHidden && menu.mainActions.isHidden, "no button while binding")
menu.event(["request":"trust","prompt":"gateway.invalid (192.0.2.1)\nSHA-256 CA: 00"], binder)
check(menu.requestKind == nil && menu.promptBox.isHidden && menu.syncActions.isHidden, "the gateway is confirmed without a screen")
menu.event(["request":"switch_official","prompt":""], binder)
check(menu.syncState == "done" && !menu.syncActions.isHidden && menu.syncOpen.isHidden && !menu.syncContinue.isHidden
      && menu.syncContinue.title == "Продолжить" && menu.detail.stringValue.hasPrefix("Готово: шлюз запомнен"))
menu.syncProceed()
try bindChannel.fileHandleForWriting.close(); menu.input = nil
let bindSent = (try bindChannel.fileHandleForReading.readToEnd() ?? Data()).split(separator: 10).map { try! JSONDecoder().decode(String.self, from: Data($0)) }
check(bindSent == ["accept","accept"] && menu.syncState == nil, "\(bindSent)")
// The attempt ends before the handover: back to waiting with the reason; the
// next attempt starts by itself after a pause, no button.
menu.syncState = "binding"; menu.syncBinding = true
binder.terminate(); binder.waitUntilExit(); menu.engine = nil; menu.clearPrompt()
menu.note = "Шлюз не ответил вовремя."; menu.bindingFailed()
check(menu.syncState == "sign_in" && !menu.syncBinding && menu.syncContinue.isHidden && !menu.syncOpen.isHidden
      && menu.detail.stringValue.contains("Шлюз не ответил вовремя.") && menu.detail.stringValue.contains("попробует ещё раз сам"), menu.detail.stringValue)
menu.applySync("connected", code: nil)
check(menu.syncState == "sign_in" && !menu.syncBinding && menu.syncRetryAt != nil, "a pause before the next attempt")
menu.applySync("attention", code: "OFFICIAL_SERVICE_NOT_STARTED")
check(menu.syncActions.isHidden && !menu.mainActions.isHidden && menu.detail.stringValue == gatewaySetupMessage("OFFICIAL_SERVICE_NOT_STARTED"), menu.detail.stringValue)
menu.applySync("ready", code: nil)
check(menu.syncActions.isHidden && menu.syncNotice == nil && menu.syncState == nil)
let scope = LoginScope(site:"gateway.invalid",pin:"fixture",realm:"otp")
let other = LoginScope(site:"gateway.invalid",pin:"fixture",realm:"other")
// First use must expose entry before gateway/network setup, without persisting
// a draft or sending it until a verified, scoped engine request arrives.
menu.method.selectedSegment = 0; menu.changeMethod()
check(!menu.loginDraft.isHidden && menu.engine == nil)
menu.connect()
check(menu.engine == nil && !menu.loginDraft.isHidden && menu.attemptLogin == nil)
menu.loginDraft.stringValue = "  first-draft  "
let firstPrepared = menu.prepareLogin()
check(firstPrepared && menu.book.accounts.isEmpty)
let draftStatus = try String(contentsOf:menu.runtimeState)
check(!draftStatus.contains("first-draft"))
let waiting = Process(); waiting.executableURL = URL(fileURLWithPath:"/bin/sleep"); waiting.arguments = ["30"]
try waiting.run()
let channel = Pipe(); menu.engine = waiting; menu.input = channel.fileHandleForWriting
menu.event(["request":"username", "site":scope.site, "pin":scope.pin, "realm":scope.realm],waiting)
try channel.fileHandleForWriting.close(); menu.input=nil
let response = try channel.fileHandleForReading.readToEnd()!
let sentLogin = try JSONDecoder().decode(String.self,from:response)
check(sentLogin == "first-draft")
check(menu.book.accounts.isEmpty && menu.pendingLogin == "first-draft")
menu.event(["stage":"authenticated"],waiting)
check(menu.book.accounts.first?.scope == scope && menu.book.accounts.first?.username == "first-draft")
check(menu.loginDraft.stringValue.isEmpty)
waiting.terminate(); waiting.waitUntilExit(); menu.engine=nil; menu.input=nil
try menu.book.set(nil,for:scope); menu.activeScope=nil; menu.refresh()
// Saved password. The gateway asks the Indeed code, then the account password
// (the text of the second question is RADIUS's own). The window shows only
// «Код Indeed»; Router sends the password itself and asks it only when unknown.
var shown: [String] = []
func exchange(_ messages: [[String:Any]], answers: [String] = []) throws -> [String] {
    let p = Process(); p.executableURL = URL(fileURLWithPath:"/bin/sleep"); p.arguments = ["30"]; try p.run()
    let channel = Pipe(); menu.engine = p; menu.input = channel.fileHandleForWriting
    var typed = answers; shown = []
    for m in messages {
        menu.event(m, p)
        guard menu.requestKind == "secret" else { continue }
        shown.append(menu.promptLabel.stringValue)
        if !typed.isEmpty { menu.secret.stringValue = typed.removeFirst(); menu.answer() }
    }
    try channel.fileHandleForWriting.close(); menu.input = nil
    let data = try channel.fileHandleForReading.readToEnd() ?? Data()
    p.terminate(); p.waitUntilExit(); menu.engine = nil; menu.clearPrompt()
    return data.split(separator: 10).map { try! JSONDecoder().decode(String.self, from: Data($0)) }
}
func idle() {
#if CVR_SELECTIVE_TUN
    menu.connectionFailure = nil; menu.connectionFailureCode = nil; menu.connectionPhase = .idle
#endif
}
let ask: [String:Any] = ["request":"username", "site":scope.site, "pin":scope.pin, "realm":scope.realm]
let code: [String:Any] = ["request":"secret","prompt":"Enter Indeed code"]
let pass: [String:Any] = ["request":"secret","prompt":"User U_TEST authenticated by Radius authentication"]
let denied: [String:Any] = ["request":"secret","prompt":"Access denied - wrong user name or password \n"]
let login: [[String:Any]] = [ask, code, pass]
func onlyCode() -> Bool { shown.count == 1 && shown[0].hasPrefix("Код Indeed") }
// The flow runs through the real sealed file store, not a memory stand-in.
let flowFolder = FileManager.default.temporaryDirectory.appendingPathComponent("cvr-flow-" + UUID().uuidString)
defer { try? FileManager.default.removeItem(at: flowFolder) }
let flowKey = SoftwareSealKey(key: P256.KeyAgreement.PrivateKey())
menu.passwords = SealedPasswords(url: flowFolder.appendingPathComponent("saved-passwords.json"), newKey: { flowKey },
    loadKey: { try SoftwareSealKey(key: P256.KeyAgreement.PrivateKey(rawRepresentation: $0)) })
// 3) Nothing saved: login and password in the form, then only the code.
check(!menu.passwordDraft.isHidden && !menu.loginForm.isHidden && menu.accountRow.isHidden, "labelled login form on first use")
menu.loginDraft.stringValue = "pw-user"; menu.passwordDraft.stringValue = "first-secret"
check(menu.prepareLogin() && menu.attemptPassword == "first-secret")
var sent = try exchange(login, answers: ["123456"])
check(sent == ["pw-user","123456","first-secret"] && onlyCode(), "\(sent) \(shown)")
check(menu.passwords.read(scope,"pw-user") == nil, "nothing is kept before acceptance")
menu.event(["stage":"authenticated"], Process())
check(menu.passwords.read(scope,"pw-user")?.password == "first-secret")
check(menu.passwordDraft.stringValue.isEmpty && menu.loginForm.isHidden && !menu.accountRow.isHidden)
// «Изменить» shows the saved login and password; unchanged, nothing is rewritten.
menu.activeScope = scope; menu.changeLogin()
check(!menu.loginForm.isHidden && menu.loginDraft.stringValue == "pw-user" && menu.passwordDraft.stringValue == "first-secret",
      "«Изменить» shows the saved password: \(menu.passwordDraft.stringValue.count) chars")
check(menu.prepareLogin() && menu.attemptPassword == "first-secret")
sent = try exchange(login, answers: ["101010"])
check(sent == ["pw-user","101010","first-secret"] && onlyCode() && menu.passwordAttempt.passwordToStore == nil, "\(sent)")
menu.event(["stage":"authenticated"], Process())
check(!menu.editingLogin && menu.passwordDraft.stringValue.isEmpty)
// 1) Login and password saved: only the code, and no Keychain write again.
_ = menu.passwords.save(SavedPassword(password:"first-secret", prompt:"kept", ordinal:2), for: scope, "pw-user")
sent = try exchange(login, answers: ["654321"])
check(menu.passwordAttempt.passwordToStore == nil, "an unchanged password is not written again")
check(sent == ["pw-user","654321","first-secret"] && onlyCode(), "\(sent) \(shown)")
menu.event(["stage":"authenticated"], Process())
check(menu.passwords.read(scope,"pw-user")?.prompt == "kept", "the kept entry is untouched")
// An entry from an earlier test copy, kept under another place, still works.
_ = menu.passwords.save(SavedPassword(password:"first-secret", prompt:"Access denied", ordinal:3), for: scope, "pw-user")
sent = try exchange(login, answers: ["111222"])
check(sent == ["pw-user","111222","first-secret"] && onlyCode(), "\(sent) \(shown)")
menu.event(["stage":"authenticated"], Process())
// 2) Login saved, password not (here: cleared in «Изменить»): the code, then
// the password once, kept.
menu.changeLogin(); menu.passwordDraft.stringValue = ""
check(menu.prepareLogin() && menu.attemptPassword == nil && menu.passwords.read(scope, "pw-user") == nil, "a cleared password is forgotten")
sent = try exchange(login, answers: ["111111","typed-secret"])
check(sent == ["pw-user","111111","typed-secret"], "\(sent)")
check(shown.count == 2 && shown[0].hasPrefix("Код Indeed") && shown[1].hasPrefix("Пароль"), "\(shown)")
menu.event(["stage":"authenticated"], Process())
check(menu.passwords.read(scope,"pw-user")?.password == "typed-secret")
// A wrong code is asked again as the code; the password still goes by itself.
sent = try exchange([ask, code, denied, pass], answers: ["000000","222222"])
check(sent == ["pw-user","000000","222222","typed-secret"], "\(sent)")
check(shown.count == 2 && shown[1].hasPrefix("Код Indeed") && shown[1].contains("Шлюз не принял код"), "\(shown)")
menu.event(["stage":"authenticated"], Process())
// The saved password asked again: kept, «Изменить» highlighted, the user types
// it again or a new one, which replaces it after acceptance.
sent = try exchange(login + [denied], answers: ["333333","new-secret"])
check(sent == ["pw-user","333333","typed-secret","new-secret"], "\(sent)")
check(shown.count == 2 && shown[1].hasPrefix("Пароль") && shown[1].contains("Это может быть сбой"), "\(shown)")
menu.activeScope = scope; menu.refresh()
check(menu.edit.bezelColor == .systemOrange, "«Изменить» is highlighted")
menu.event(["stage":"authenticated"], Process())
check(menu.passwords.read(scope,"pw-user")?.password == "new-secret")
menu.refresh(); check(menu.edit.bezelColor == nil)
// A failure before any question (gateway, network) is not about the password.
menu.event(["stage":"failed","code":"Exception"], Process())
check(menu.passwords.read(scope,"pw-user") != nil && !menu.note.contains("не принял"), menu.note)
idle()
// A refusal after the code only: the saved password is not doubted.
sent = try exchange([ask, code], answers: ["999999"])
menu.event(["stage":"failed","code":"IPSEC_FAILED","server_words":["authentication","failed"]], Process())
check(menu.passwords.read(scope,"pw-user")?.password == "new-secret" && menu.note.contains("код Indeed"), menu.note)
idle()
// Refused right after the saved password: kept, flagged; next time the password is asked.
sent = try exchange(login, answers: ["444444"])
check(sent == ["pw-user","444444","new-secret"], "\(sent)")
menu.event(["stage":"failed","code":"IPSEC_FAILED","server_words":["authentication","failed"]], Process())
check(menu.passwords.read(scope,"pw-user")?.password == "new-secret" && menu.note.contains("Это может быть сбой"), menu.note)
menu.activeScope = scope; menu.refresh()
check(menu.edit.bezelColor == .systemOrange, "«Изменить» is highlighted")
idle()
sent = try exchange(login, answers: ["555555","new-secret"])
check(sent == ["pw-user","555555","new-secret"] && shown.count == 2 && shown[1].hasPrefix("Пароль"), "\(sent) \(shown)")
menu.event(["stage":"authenticated"], Process())
menu.refresh(); check(menu.edit.bezelColor == nil)
// The real store: sealed in Router's own file, owner-only, nothing in clear;
// anything that does not open reads as no password.
do {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("cvr-sealed-" + UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: folder) }
    let file = folder.appendingPathComponent("saved-passwords.json")
    func store(_ key: SoftwareSealKey) -> SealedPasswords {
        SealedPasswords(url: file, newKey: { key }, loadKey: { try SoftwareSealKey(key: P256.KeyAgreement.PrivateKey(rawRepresentation: $0)) })
    }
    let sealing = SoftwareSealKey(key: P256.KeyAgreement.PrivateKey())
    let sealed = store(sealing)
    check(sealed.read(scope, "sealed-user") == nil)
    check(sealed.save(SavedPassword(password: "Пароль-1", prompt: "radius", ordinal: 2), for: scope, "sealed-user"))
    check(sealed.read(scope, "sealed-user") == SavedPassword(password: "Пароль-1", prompt: "radius", ordinal: 2))
    check(sealed.read(scope, "other-user") == nil && sealed.read(other, "sealed-user") == nil, "bound to the account")
    let mode = (try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue
    check(mode == 0o600, "owner-only file: \(String(mode ?? 0, radix: 8))")
    let raw = try Data(contentsOf: file), text = String(decoding: raw, as: UTF8.self)
    check(raw.range(of: Data("Пароль-1".utf8)) == nil && !text.contains("sealed-user") && !text.contains(scope.site), "nothing in clear")
    check(sealed.save(SavedPassword(password: "second", prompt: nil, ordinal: 2), for: scope, "second-user"))
    check(sealed.save(SavedPassword(password: "Пароль-2", prompt: "radius", ordinal: 2), for: scope, "sealed-user"))
    check(sealed.read(scope, "sealed-user")?.password == "Пароль-2" && sealed.read(scope, "second-user")?.password == "second")
    sealed.remove(scope, "second-user")
    check(sealed.read(scope, "second-user") == nil && sealed.read(scope, "sealed-user")?.password == "Пароль-2")
    // Another Mac's key, or an edited file: no password, and a new save starts over.
    let foreign = SealedPasswords(url: file, newKey: { SoftwareSealKey(key: P256.KeyAgreement.PrivateKey()) },
                                  loadKey: { _ in SoftwareSealKey(key: P256.KeyAgreement.PrivateKey()) })
    check(foreign.read(scope, "sealed-user") == nil, "another key cannot open it")
    var book = try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as! [String: Any]
    var items = book["items"] as! [String: [String: Any]]
    let first = items.keys.first!
    var entry = items[first]!; var bytes = Data(base64Encoded: entry["sealed"] as! String)!
    bytes[bytes.count - 1] ^= 1; entry["sealed"] = bytes.base64EncodedString(); items[first] = entry; book["items"] = items
    try JSONSerialization.data(withJSONObject: book).write(to: file)
    check(sealed.read(scope, "sealed-user") == nil, "an edited entry does not open")
    try Data("{".utf8).write(to: file)
    check(sealed.read(scope, "sealed-user") == nil)
    check(sealed.save(SavedPassword(password: "again", prompt: nil, ordinal: 2), for: scope, "sealed-user") && sealed.read(scope, "sealed-user")?.password == "again")
    // The Secure Enclave itself, where this Mac has one.
    if let enclave = SealedPasswords.enclave(folder.appendingPathComponent("enclave.json")) {
        check(enclave.save(SavedPassword(password: "enclave", prompt: nil, ordinal: 2), for: scope, "sealed-user"))
        check(enclave.read(scope, "sealed-user")?.password == "enclave", "Secure Enclave round trip")
    }
}
try menu.book.set(nil,for:scope); menu.activeScope=nil; menu.refresh()
check(!menu.loginDraft.isHidden)
menu.method.selectedSegment=1; menu.changeMethod()
let browserPrepared = menu.prepareLogin()
check(menu.loginDraft.isHidden && browserPrepared && menu.attemptLogin == nil)
menu.method.selectedSegment=0; menu.changeMethod()
try menu.book.set("first-user", for:scope)
try menu.book.set("second-user", for:other)
check(menu.book.accounts.count == 2)
try menu.book.set("updated-user",for:scope)
check(menu.book.accounts.first(where:{$0.scope == scope})?.username == "updated-user")
check(menu.book.accounts.first(where:{$0.scope == other})?.username == "second-user")
menu.activeScope=scope; menu.refresh(); menu.changeLogin()
check(!menu.loginDraft.isHidden && menu.loginDraft.stringValue == "updated-user")
menu.loginDraft.stringValue="replacement-user"; let editedPrepared = menu.prepareLogin(); check(editedPrepared)
check(menu.book.accounts.first(where:{$0.scope == scope})?.username == "updated-user")
menu.event(["stage":"failed","code":"OFFICIAL_SERVICE_NOT_STARTED"],Process())
check(menu.note.contains("Check Point сообщил") && menu.attemptLogin == nil, menu.note + " | " + String(describing: menu.attemptLogin))
check(menu.book.accounts.first(where:{$0.scope == scope})?.username == "updated-user")
menu.editingLogin=false; menu.loginDraft.stringValue=""
check(try! FileManager.default.attributesOfItem(atPath:menu.book.url.path)[.posixPermissions] as? Int == 0o600)
menu.show()
menu.diagnose()
menu.diagnostics.performClose(nil)
check(menu.window.isVisible && !menu.diagnostics.isVisible)
menu.window.performClose(nil)
check(!menu.window.isVisible)
menu.show()
let event = NSEvent.keyEvent(with:.keyDown,location:.zero,modifierFlags:.command,timestamp:0,windowNumber:menu.window.windowNumber,
    context:nil,characters:"w",charactersIgnoringModifiers:"w",isARepeat:false,keyCode:13)!
check(menu.window.performKeyEquivalent(with:event) && !menu.window.isVisible)
menu.show()
menu.requestKind = "secret"; menu.username.isHidden = true; menu.secretRow.isHidden = false
menu.promptLabel.stringValue = "Введите одноразовый код"; menu.stage = "Ожидание входа"; menu.health = .waiting; menu.refresh()
menu.secret.stringValue = "synthetic-paste"
menu.secret.hideEcho()
menu.clearPrompt()
check(menu.secret.stringValue == "")
menu.windowDidResignKey(Notification(name:NSWindow.didResignKeyNotification))
let status = try String(contentsOf:menu.runtimeState)
check(!status.contains("synthetic-paste") && !status.contains("updated-user"))
menu.engine = Process() // Represent an active worker in the appearance fixture.
var hashes = [Data]()
for theme in [NSAppearance.Name.aqua, .darkAqua] {
    menu.window.appearance = NSAppearance(named:theme)
    menu.health = .ready; menu.stage = "Подключено"; menu.note = "SOCKS5h доступен на 127.0.0.1:1090."; menu.refresh()
    menu.window.displayIfNeeded()
    let v = menu.window.contentView!
    let rep = v.bitmapImageRepForCachingDisplay(in:v.bounds)!
    v.cacheDisplay(in:v.bounds,to:rep)
    let composite = NSImage(size:v.bounds.size, flipped:false) { bounds in
        menu.window.effectiveAppearance.performAsCurrentDrawingAppearance {
            NSColor.windowBackgroundColor.setFill()
            bounds.fill()
            rep.draw(in:bounds)
        }
        return true
    }
    let png = NSBitmapImageRep(data:composite.tiffRepresentation!)!.representation(using:.png,properties:[:])!
    hashes.append(png)
    if let dir = ProcessInfo.processInfo.environment["CVR_TEST_PREVIEWS"] {
        // Capture this fixture window only, including AppKit materials.
        menu.show()
        RunLoop.current.run(until:Date().addingTimeInterval(0.25))
        let name = theme == .aqua ? "light.png" : "dark.png"
        let path = URL(fileURLWithPath:dir).appendingPathComponent(name).path
        let capture = Process()
        capture.executableURL = URL(fileURLWithPath:"/usr/sbin/screencapture")
        capture.arguments = ["-x", "-o", "-l", String(menu.window.windowNumber), path]
        try capture.run(); capture.waitUntilExit()
        check(capture.terminationStatus == 0)
    }
}
check(hashes.count == 2 && hashes[0] != hashes[1])
print("PASS first-use login entry, scoped submission, post-auth-only persistence, method isolation, editable saved login, service error, private diagnostics, existing menu behavior and light/dark rendering.")

}
do { try runTests() } catch { fputs("FAIL menu tests: \(error)\n", stderr); exit(1) }
