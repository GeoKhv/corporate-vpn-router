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
check(menu.setupBrowser.bezelColor != nil && !menu.primary.isBordered,
      "first-use setup takes priority until the helper is ready")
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
check(!menu.diagnosticsButton.isHidden && menu.diagnosticsButton.action == #selector(BetaMenu.diagnose),
      "setup failure puts diagnostics directly in the window")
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
check(menu.primary.isBordered && menu.primary.bezelColor != nil && menu.primary.isEnabled,
      "after a successful helper recheck, Connect is the primary action")
check(menu.more.menu?.item(withTitle: "Диагностика…")?.action == #selector(BetaMenu.diagnose) &&
      menu.more.menu?.items.contains(menu.forget) == true && menu.forget.isHidden,
      "diagnostics is reachable and password removal is hidden without an account")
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
check(!menu.syncActions.isHidden && menu.promptBox.isHidden && menu.mainActions.isHidden, "cancel while binding")
menu.event(["request":"trust","prompt":"gateway.invalid (192.0.2.1)\nSHA-256 CA: 00"], binder)
check(menu.requestKind == "trust" && !menu.promptBox.isHidden, "new trust needs confirmation")
menu.answer()
menu.event(["request":"switch_official","prompt":""], binder)
check(menu.syncState == "done" && !menu.syncActions.isHidden && menu.syncOpen.isHidden && !menu.syncContinue.isHidden
      && menu.syncContinue.title == "Продолжить" && menu.detail.stringValue.hasPrefix("Готово: шлюз запомнен"))
menu.syncProceed(); menu.syncProceed()
try bindChannel.fileHandleForWriting.close(); menu.input = nil
let bindSent = (try bindChannel.fileHandleForReading.readToEnd() ?? Data()).split(separator: 10).map { try! JSONDecoder().decode(String.self, from: Data($0)) }
check(bindSent == ["accept","accept"] && menu.syncState == nil, "\(bindSent)")
// The attempt ends before the handover: back to waiting with the reason; the
// next attempt starts by itself after a pause, no button.
menu.syncPaused = false; menu.syncState = "binding"; menu.syncBinding = true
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
menu.syncChecking = true
let oldPoll = menu.syncEpoch
_ = menu.windowShouldClose(menu.window); menu.show()
menu.finishPoll(oldPoll,state:"connected",code:nil)
check(!menu.syncBinding && menu.engine == nil)
menu.applySync(nil,code:nil)
check(menu.detail.stringValue.contains("Не удалось запустить"))
menu.applySync("sign_in",code:nil)
menu.cancelSync(); menu.show(); menu.applySync("connected",code:nil); menu.bindingFailed()
check(menu.syncState == nil && menu.syncPaused && menu.engine == nil)
let scope = LoginScope(site:"gateway.invalid",pin:"fixture",realm:"otp")
let other = LoginScope(site:"gateway.invalid",pin:"fixture",realm:"other")
// First use must expose entry before gateway/network setup, without persisting
// a draft or sending it until a verified, scoped engine request arrives.
menu.method.selectItem(at: 0); menu.changeMethod()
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
        guard menu.requestKind == "secret" || menu.requestKind == "challenge" else { continue }
        shown.append(menu.promptLabel.stringValue)
        if m["retry"] as? Bool == true {
            check(menu.window.isVisible && !menu.promptBox.isHidden && menu.secret.isEnabled && menu.submit.isEnabled)
            check(menu.secret.stringValue.isEmpty && menu.note.contains("попробуйте ещё раз"))
            check(menu.window.firstResponder === menu.secret || (menu.secret.currentEditor() != nil && menu.window.firstResponder === menu.secret.currentEditor()))
        }
        if !typed.isEmpty { if !menu.remember.isHidden { menu.remember.state = .on }; menu.secret.stringValue = typed.removeFirst(); menu.answer()
            check(menu.requestKind == nil && !menu.promptBox.isHidden && !menu.secret.isEnabled && !menu.submit.isEnabled && menu.secret.stringValue.isEmpty)
            menu.answer() // A second Return while waiting must not write another answer.
        }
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
let ask: [String:Any] = ["request":"username", "site":scope.site, "pin":scope.pin, "realm":scope.realm,"transport":"ssl"]
let code: [String:Any] = ["request":"secret","prompt":"Enter Indeed code","factor":"otp"]
let pass: [String:Any] = ["request":"secret","prompt":"Account password","factor":"password"]
let unknown: [String:Any] = ["request":"secret","prompt":"Recovery challenge","factor":"unknown"]
let login = [ask,code,pass]
menu.loginDraft.stringValue = "pw-user"
check(menu.prepareLogin())
var sent = try exchange(login, answers:["111111","dummy"])
check(sent == ["pw-user","111111","dummy"] && menu.passwords.read(scope,"pw-user") == nil)
menu.event(["stage":"authenticated"],Process())
check(menu.passwords.read(scope,"pw-user")?.password == "dummy")
sent = try exchange(login,answers:["222222"])
check(sent == ["pw-user","222222","dummy"] && shown.count == 1)
var retryPassword = pass; retryPassword["retry"] = true
sent = try exchange([ask,code,retryPassword],answers:["222222"])
check(sent == ["pw-user","222222"] && shown.last == "Рабочий пароль" && !menu.passwordAttempt.canRemember)
menu.event(["stage":"failed","code":"TimeoutError"],Process()); idle()
check(menu.passwords.read(scope,"pw-user") != nil)
sent = try exchange([ask,code,code,pass],answers:["111111","222222"])
check(sent == ["pw-user","111111","222222"] && shown.count == 3)
let repeatCode: [String:Any] = ["request":"secret","prompt":"Enter Indeed code","factor":"otp_retry"]
sent = try exchange([ask,code,repeatCode,pass],answers:["111111","222222"])
check(sent == ["pw-user","111111","222222","dummy"] && shown.last == "Введите новый одноразовый код")
let ambiguous: [String:Any] = ["request":"secret","prompt":"password:","factor":"ambiguous_after_otp"]
sent = try exchange([ask,code,ambiguous,pass],answers:["111111","222222"])
check(sent == ["pw-user","111111","222222"] && shown[1] == "Одноразовый код или рабочий пароль" && shown.last == "Рабочий пароль" && !menu.passwordAttempt.canRemember)

var ipsecAsk = ask; ipsecAsk["transport"] = "ipsec"
sent = try exchange([ipsecAsk, ["request":"challenge","prompt":"Password:","factor":"unknown"]])
check(sent == ["pw-user"] && shown == ["Одноразовый код или рабочий пароль"] && !menu.passwordAttempt.canRemember)

sent = try exchange([ipsecAsk, ["request":"challenge","prompt":"Domain password","factor":"password"]])
check(sent == ["pw-user"] && shown == ["Рабочий пароль"] && !menu.passwordAttempt.canRemember)
sent = try exchange([ask,unknown,pass],answers:["response"])
check(sent == ["pw-user","response"] && shown[0].contains("Recovery challenge"))
sent = try exchange([ask,pass],answers:[])
check(sent == ["pw-user"],"wrong ordinal")
var changed = pass; changed["prompt"]="Domain password"
sent = try exchange([ask,code,changed],answers:["111111"])
check(sent == ["pw-user","111111"],"changed prompt")
sent = try exchange(login,answers:["111111"])
check(sent.last == "dummy")
menu.event(["stage":"failed","code":"AUTHENTICATION_REJECTED"],Process()); idle()
check(menu.passwords.read(scope,"pw-user") == nil)
let blocked = "rejected." + passwordKey(scope,"pw-user")
check(UserDefaults.standard.bool(forKey:blocked))
sent = try exchange(login,answers:["333333","replacement"])
menu.event(["stage":"authenticated"],Process())
check(!UserDefaults.standard.bool(forKey:blocked))
menu.forgetPassword()
check(menu.passwords.read(scope,"pw-user") == nil)
UserDefaults.standard.removeObject(forKey:blocked)
// Optional serialized challenges produced by the real CCC decoder in test_factors.py.
if let file = ProcessInfo.processInfo.environment["CVR_TEST_CCC_TRANSCRIPTS"] {
    let wire = try JSONSerialization.jsonObject(with:Data(contentsOf:URL(fileURLWithPath:file))) as! [[[String:Any]]]
    let normal = [ask] + wire[0]
    sent = try exchange(normal,answers:["111111","dummy"])
    check(shown == ["Одноразовый код Indeed","Рабочий пароль"] && menu.passwords.read(scope,"pw-user") == nil)
    menu.event(["stage":"authenticated"],Process())
    sent = try exchange(normal,answers:["222222"])
    check(sent == ["pw-user","222222","dummy"] && shown.count == 1)
    sent = try exchange([ask] + wire[1],answers:["111111","222222"])
    check(sent == ["pw-user","111111","222222","dummy"] && shown.last == "Введите новый код Indeed")
    sent = try exchange([ask] + wire[2],answers:["111111","222222"])
    check(sent == ["pw-user","111111","222222"] && shown == ["Одноразовый код Indeed","Одноразовый код или рабочий пароль","Рабочий пароль"] && !menu.passwordAttempt.canRemember)
    sent = try exchange([ask] + wire[3],answers:["111111","222222","333333","typed-password"])
    check(sent == ["pw-user","111111","222222","333333","typed-password"] &&
          shown == ["Одноразовый код Indeed","Введите новый код Indeed","Введите новый код Indeed","Рабочий пароль"])
    sent = try exchange([ask] + wire[4],answers:["111111","222222","333333","444444"])
    check(sent == ["pw-user","111111","222222","333333","444444"])
    check(shown == ["Одноразовый код Indeed"] + Array(repeating:"Одноразовый код или рабочий пароль",count:3) + ["Рабочий пароль"])
    check(!menu.passwordAttempt.canRemember)
    sent = try exchange([ask] + wire[5],answers:["111111","domain-fixture"])
    check(sent == ["pw-user","111111","domain-fixture"] && shown == ["Одноразовый код Indeed","Рабочий пароль"])
    menu.event(["stage":"authenticated"],Process())
    sent = try exchange([ask] + wire[6],answers:["222222","replacement-fixture"])
    check(sent == ["pw-user","222222","domain-fixture","replacement-fixture"] && shown == ["Одноразовый код Indeed","Рабочий пароль"])
    menu.forgetPassword()
    UserDefaults.standard.removeObject(forKey:blocked)
    print("PASS decoded CCC through AppKit, initial save, saved reply, OTP retry and ambiguous password")
}
let oldSound = menu.soundEnabled
let item = NSMenuItem()
menu.toggleSound(item); check(menu.soundEnabled != oldSound)
menu.toggleSound(item); check(menu.soundEnabled == oldSound)
check(NSSound(named:NSSound.Name("Glass")) != nil)
print("PASS cancellation, stale poll, visible trust, single handoff, OTP repeat, ambiguity, Keychain consent, rejection, forget and sound preference")
try menu.book.set(nil,for:scope); menu.activeScope=nil; menu.refresh()
check(!menu.loginDraft.isHidden)
menu.method.selectItem(at: 1); menu.changeMethod()
let browserPrepared = menu.prepareLogin()
check(menu.loginDraft.isHidden && browserPrepared && menu.attemptLogin == nil)
menu.method.selectItem(at: 0); menu.changeMethod()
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
