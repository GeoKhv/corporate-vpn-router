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
    var syncMessage: String {
        switch syncState {
        case "sign_in":
            return "Router ещё не знает шлюз вашего сайта. Откройте Check Point и войдите в него как обычно. Router запомнит шлюз, это нужно сделать один раз.\nЖдём входа в Check Point…"
        case "connected":
            return "Check Point подключён. Нажмите «Продолжить», и Router запомнит шлюз."
        case "binding":
            return "Router проверяет и запоминает шлюз…"
        case "done":
            return "Готово: шлюз запомнен. Check Point больше запускать не нужно.\nНажмите «Продолжить»: Router отключит Check Point и откроет вход."
        default:
            return ""
        }
    }
    func checkCheckpoint() {
        guard !syncChecking, !attemptRunning, !syncBinding else { return }
        syncChecking = true
        let python = resources.appendingPathComponent("Runtime/bin/python3.13").path
        let script = resources.appendingPathComponent("Engine/checkpoint_sync.py").path
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let result = command(python, ["-I", "-B", script], timeout: 50)
            let line = result.output.split(separator: "\n").last.map(String.init) ?? ""
            let value = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: String]
            DispatchQueue.main.async {
                guard let self else { return }
                self.syncChecking = false
                self.applySync(value?["state"], code: value?["code"])
            }
        }
    }
    func applySync(_ state: String?, code: String?) {
        guard !attemptRunning, !syncBinding else { return }
        syncNotice = checkpointNotice(state: state, code: code)
        syncState = state == "sign_in" || state == "connected" ? state : nil
        refresh()
        guard syncState != nil else { return }
        // Wait for the sign-in while the window is open; show() resumes it.
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let self, self.syncState == "sign_in" || self.syncState == "connected", self.window.isVisible else { return }
            self.checkCheckpoint()
        }
    }
    @objc func openCheckpoint() {
        NSWorkspace.shared.openApplication(at: OfficialGUI.url, configuration: NSWorkspace.OpenConfiguration())
    }
    @objc func syncProceed() {
        if syncState == "done" {
            syncState = nil; syncBinding = false
            answer()
            return
        }
        guard syncState == "connected" else { return }
        // The login is asked after Check Point is handed over, as usual.
        syncState = "binding"; syncBinding = true
        connect()
        if !attemptRunning { syncBinding = false; syncState = "connected"; refresh() }
    }
    @objc func syncAbort() {
        syncBinding = false; syncState = nil
        stop("Синхронизация с Check Point отменена.")
        checkCheckpoint()
    }
}
