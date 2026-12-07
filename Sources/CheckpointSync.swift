import AppKit
import Foundation

// One screen before the first login, only for a Check Point site outside the
// bundle that has no saved gateway binding yet. Check Point problems found at
// launch are shown as the main screen's note instead of a separate screen.
func checkpointNotice(state: String?, code: String?) -> String? {
    switch state {
    case "missing":
        return "Check Point Endpoint Security не найден. Router берёт из него адрес шлюза. Установите Check Point или обратитесь в ИТ."
    case "attention":
        let code = code ?? ""
        let notes = [
            "OFFICIAL_SIGNATURE_INVALID": "Check Point не прошёл проверку подписи. Переустановите Check Point Endpoint Security.",
            "UNTRUSTED_OFFICIAL_FILE": "Файлы Check Point не прошли проверку. Переустановите Check Point Endpoint Security.",
            "UNTRUSTED_OFFICIAL_DIRECTORY": "Файлы Check Point не прошли проверку. Переустановите Check Point Endpoint Security.",
            "SAVED_SITE_OR_PIN_CHANGED": "Сайт в Check Point не совпадает с запомненным шлюзом. Выберите в Check Point прежний сайт.",
        ]
        return gatewaySetupMessage(code) ?? notes[code] ?? "Check Point требует внимания (\(code)). Подробности в «Диагностике»."
    default:
        return nil
    }
}

extension BetaMenu {
    var attemptRunning: Bool {
#if CVR_SELECTIVE_TUN
        return engine != nil || connectionPhase.pending
#else
        return engine != nil
#endif
    }
    // One screen until the gateway is known: Router scans Check Point by itself,
    // takes the gateway over as soon as Check Point is connected and shows how
    // far it got; then «Готово» with «Продолжить». No other buttons.
    var syncMessage: String {
        let intro = "Router ещё не знает шлюз вашего сайта. Откройте Check Point и войдите в него как обычно. Router запомнит шлюз, это нужно сделать один раз."
        switch syncState {
        case "sign_in":
            let retry = syncFailure.map { "\nНе удалось запомнить шлюз: \($0) Router попробует ещё раз сам." } ?? ""
            return intro + "\nЖдём входа в Check Point…" + retry
        case "binding":
            let step = note.trimmingCharacters(in: .whitespacesAndNewlines)
            return "Check Point подключён. Router собирает данные шлюза…" + (step.isEmpty ? "" : "\n" + step)
        case "done":
            return "Готово: шлюз запомнен. Check Point больше запускать не нужно.\nНажмите «Продолжить»: Router отключит Check Point и откроет вход."
        default:
            return ""
        }
    }
    func invalidateSyncPoll() {
        syncEpoch += 1
        syncChecking = false
    }
    func pauseSync() {
        invalidateSyncPoll()
        syncPaused = true; syncBinding = false; syncState = nil
        syncFailure = nil; syncRetryAt = nil; syncNotice = nil
    }
    @objc func cancelSync() {
        let active = syncBinding && attemptRunning
        pauseSync()
        if active { stop("Синхронизация отменена.") }
        else { note = "Синхронизация отменена. Чтобы войти, нажмите «Подключить»."; refresh() }
    }
    func checkCheckpoint() {
        guard !paths.isTestRoot, window.isVisible, !syncPaused else { return }
        guard !syncChecking, !attemptRunning, !syncBinding else { return }
        invalidateSyncPoll()
        let epoch = syncEpoch
        syncStarted = true; syncChecking = true
        let python = resources.appendingPathComponent("Runtime/bin/python3.13").path
        let script = resources.appendingPathComponent("Engine/checkpoint_sync.py").path
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let result = command(python, ["-I", "-B", script], timeout: 50)
            let line = result.output.split(separator: "\n").last.map(String.init) ?? ""
            let value = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: String]
            DispatchQueue.main.async {
                guard let self else { return }
                self.finishPoll(epoch, state:result.code == 0 ? value?["state"] : nil, code:value?["code"])
            }
        }
    }
    func finishPoll(_ epoch:Int, state:String?, code:String?) {
        guard epoch == syncEpoch, !syncPaused, syncChecking else { return }
        syncChecking = false
        guard window.isVisible else { syncStarted = false; return }
        applySync(state,code:code)
    }
    func applySync(_ state: String?, code: String?) {
        guard !syncPaused, !attemptRunning, !syncBinding else { return }
        invalidateSyncPoll()
        guard let state, ["ready","sign_in","connected","missing","attention"].contains(state) else {
            syncState = nil
            syncNotice = "Не удалось запустить проверку Check Point. Откройте «Диагностика» или повторите вход кнопкой «Подключить»."
            refresh(); return
        }
        #if CVR_SELECTIVE_TUN
        if !selective.helperAvailability.canConnect && (state == "connected" || state == "sign_in") {
            syncState = nil; syncStarted = false; refresh(); return
        }
        #endif
        syncNotice = checkpointNotice(state: state, code: code)
        // After a failed attempt the next one waits a little instead of looping.
        if state == "connected", syncRetryAt.map({ Date() >= $0 }) ?? true { startBinding(); return }
        syncState = state == "sign_in" || state == "connected" ? "sign_in" : nil
        if syncState == nil { syncFailure = nil; syncRetryAt = nil }
        refresh()
        guard syncState == "sign_in" else { return }
        // Keep scanning while the window is open; show() resumes it.
        let epoch = syncEpoch
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let self, self.syncEpoch == epoch, self.syncState == "sign_in", self.window.isVisible else { return }
            self.checkCheckpoint()
        }
    }
    // Check Point is connected: take the gateway over now, no button.
    // The login is asked after Check Point is handed over, as usual.
    func startBinding() {
        guard !syncPaused, !attemptRunning, !syncBinding else { return }
        invalidateSyncPoll()
        syncState = "binding"; syncBinding = true
        connect()
        if !attemptRunning { bindingFailed() } else { refresh() }
    }
    // The attempt ended before the handover: say why, and scan again shortly.
    func bindingFailed() {
        guard !syncPaused, syncState == "binding" else { return }
        syncBinding = false; syncState = "sign_in"
        syncFailure = note.trimmingCharacters(in: .whitespacesAndNewlines)
        syncRetryAt = Date().addingTimeInterval(15)
        refresh()
        let epoch = syncEpoch
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let self, self.syncEpoch == epoch, self.syncState == "sign_in", self.window.isVisible else { return }
            self.checkCheckpoint()
        }
    }
    @objc func openCheckpoint() {
        NSWorkspace.shared.openApplication(at: OfficialGUI.url, configuration: NSWorkspace.OpenConfiguration())
    }
    @objc func syncProceed() {
        guard syncState == "done" else { return }
        pauseSync()
        answer()
    }
}
