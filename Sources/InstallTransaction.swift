import Foundation
import Darwin

struct InstallationError: LocalizedError {
    let step: String
    let detail: String
    var errorDescription: String? { "\(step)\n\(detail)" }
}

// Shared by the DMG UI and the application's explicit --install command.
// No VPN engine is executed, no launchd job is stopped or reloaded.
enum AppInstallation {
#if CVR_SELECTIVE_TUN
    static let appName = "Corporate VPN Router TUN Trial.app"
    static let identifier = "com.geokhv.corporate-vpn-router.tun-trial"
#else
    static let appName = "Corporate VPN Router.app"
    static let identifier = "com.geokhv.corporate-vpn-router"
#endif
    static let label = identifier + ".menu"
    static let fm = FileManager.default

    static func describe(_ error: Error) -> String {
        if let failure = error as? InstallationError { return failure.localizedDescription }
        let value = error as NSError
        let path = value.userInfo[NSFilePathErrorKey] as? String ?? ""
        return "\(value.localizedDescription)\n\(path) [\(value.domain):\(value.code)]"
    }

    static func checked(_ step: String, _ body: () throws -> Void) throws {
        do { try body() }
        catch let error as InstallationError { throw error }
        catch {
            let error = error as NSError
            throw InstallationError(step: step, detail: "\(error.localizedDescription) [\(error.domain):\(error.code)]")
        }
    }

    // Capture BOTH streams, and bound runtime without blocking a pipe/run loop.
    static func run(_ tool: String, _ args: [String], step: String) throws -> String {
        let temp = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: temp, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: temp) }
        let output = temp.appendingPathComponent("output")
        guard fm.createFile(atPath: output.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw InstallationError(step: step, detail: "Не удалось создать временный файл диагностики: \(output.path)")
        }
        let handle = try FileHandle(forWritingTo: output)
        defer { try? handle.close() }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool); process.arguments = args
        process.standardOutput = handle; process.standardError = handle; process.standardInput = FileHandle.nullDevice
        do { try process.run() }
        catch { throw InstallationError(step: step, detail: "\(tool): \(error.localizedDescription)") }
        let deadline = Date().addingTimeInterval(90)
        while process.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.02) }
        if process.isRunning { kill(process.processIdentifier, SIGKILL); process.waitUntilExit()
            throw InstallationError(step: step, detail: "\(tool): превышено время ожидания (90 с).")
        }
        process.waitUntilExit()
        let text = String(decoding: (try Data(contentsOf: output)).prefix(8192), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard process.terminationReason == .exit && process.terminationStatus == 0 else {
            throw InstallationError(step: step, detail: "\(tool), код \(process.terminationStatus): \(text.isEmpty ? "нет диагностического вывода" : text)")
        }
        return text
    }

    static func verify(_ app: URL, requirement: String? = nil) throws {
        var args = ["--verify", "--deep", "--strict"]
        if let requirement = requirement { args += ["-R=" + requirement] }
        _ = try run("/usr/bin/codesign", args + [app.path], step: "Не прошла проверка подписи: \(app.path)")
    }

    static func rejectLink(_ url: URL) throws {
        // lstat sees dangling links as well. Check every ancestor before writes.
        var current = url
        while current.path != "/" {
            var info = stat()
            if lstat(current.path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFLNK {
                // Foundation deliberately abbreviates /private/tmp and /private/var.
                // Accept only the root-owned standard macOS aliases, never a user link.
                if ["/tmp", "/var"].contains(current.path), info.st_uid == 0,
                   let target = try? fm.destinationOfSymbolicLink(atPath: current.path),
                   ["/private" + current.path, "private" + current.path].contains(target) {
                    current.deleteLastPathComponent(); continue
                }
                throw InstallationError(step: "Небезопасный путь установки", detail: "Обнаружена символическая ссылка: \(current.path). Приложение и настройки не заменены.")
            }
            current.deleteLastPathComponent()
        }
    }

    static let systemApplications = URL(fileURLWithPath: "/Applications", isDirectory: true)

    static func sameLocation(_ lhs: URL, _ rhs: URL) -> Bool {
        lhs.resolvingSymlinksInPath().standardizedFileURL.path == rhs.resolvingSymlinksInPath().standardizedFileURL.path
    }

    static func locations(home: URL, systemApplications: URL) -> [URL] {
        [home.appendingPathComponent("Applications/" + appName), systemApplications.appendingPathComponent(appName)]
    }

    static func destination(home: URL, systemApplications: URL = systemApplications) -> URL {
        let locations = locations(home: home, systemApplications: systemApplications)
        // Respect the location the user already chose. A system-wide app is
        // itself an installed copy, not evidence of a second installation.
        return locations.first { fm.fileExists(atPath: $0.path) } ?? locations[0]
    }

    static func isOwnMenuAgent(_ value: [String: Any], home: URL, systemApplications: URL = systemApplications) -> Bool {
        guard value["Label"] as? String == label, value["Program"] == nil,
              let args = value["ProgramArguments"] as? [String], args.count == 2, args[1] == "--login",
              args[0].hasSuffix("/" + appName + "/Contents/MacOS/CorporateVPNRouter") else { return false }
        return args[0].hasPrefix(home.path + "/") || args[0].hasPrefix(systemApplications.path + "/") || args[0].hasPrefix("/Volumes/") || args[0].contains("/AppTranslocation/")
    }

    static func agent(_ home: URL, app: URL, systemApplications: URL = systemApplications, allowRelocation: Bool = false) throws -> URL {
        let executable = app.appendingPathComponent("Contents/MacOS/CorporateVPNRouter").path
        let agent = home.appendingPathComponent("Library/LaunchAgents/" + label + ".plist")
        try rejectLink(agent)
        for (url, expectedLabel, exact) in [(agent, label, true), (home.appendingPathComponent("Library/LaunchAgents/" + identifier + ".plist"), identifier, false)] {
            try rejectLink(url)
            if fm.fileExists(atPath: url.path) {
                let value = try PropertyListSerialization.propertyList(from: Data(contentsOf: url), format: nil) as? [String: Any]
                let args = value?["ProgramArguments"] as? [String]
                guard value?["Label"] as? String == expectedLabel,
                      exact ? (args == [executable, "--login"] || (allowRelocation && value.map { isOwnMenuAgent($0, home: home, systemApplications: systemApplications) } == true)) : args?.first == executable else {
                    throw InstallationError(step: "Автозапуск содержит другой путь или команду", detail: "\(url.path)\nОжидается \(executable). Существующий файл сохранён. Проверьте его в Finder; не удаляйте настройки Router.")
                }
            }
        }
        return agent
    }

    // Preserve whether login was enabled. Only repair a recognised existing
    // Router menu entry; never create/load a launchd job as part of relocation.
    static func relocateLogin(home: URL, app: URL, systemApplications: URL = systemApplications) throws {
        let url = try agent(home, app: app, systemApplications: systemApplications, allowRelocation: true)
        guard fm.fileExists(atPath: url.path) else { return }
        let bytes = try Data(contentsOf: url)
        var value = try PropertyListSerialization.propertyList(from: bytes, format: nil) as! [String: Any]
        let args = [app.appendingPathComponent("Contents/MacOS/CorporateVPNRouter").path, "--login"]
        guard value["ProgramArguments"] as? [String] != args else { return }
        let data = home.appendingPathComponent("Library/Application Support/Corporate VPN Router")
        try rejectLink(data); try fm.createDirectory(at: data, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try bytes.write(to: data.appendingPathComponent("login-location-backup-\(UUID().uuidString).plist"), options: .withoutOverwriting)
        value["ProgramArguments"] = args
        let replacement = try PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0)
        do {
            try replacement.write(to: url, options: .atomic)
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch { try? bytes.write(to: url, options: .atomic); throw error }
    }

    static func lock(_ url: URL, busy: String) throws -> Int32 {
        try rejectLink(url)
        let fd = open(url.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw InstallationError(step: "Не удалось проверить блокировку", detail: "\(url.path): \(String(cString: strerror(errno))) (errno \(errno)).") }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            let code = errno; close(fd)
            throw InstallationError(step: code == EWOULDBLOCK ? busy : "Ошибка блокировки", detail: "\(url.path)\n\(String(cString: strerror(code))) (errno \(code)).")
        }
        return fd
    }

    static func install(source: URL, home suppliedHome: URL, requirement: String? = nil, systemApplications: URL = systemApplications, confirmedDuplicateUpdate: URL? = nil, validatePlaced: ((URL) throws -> Void)? = nil) throws -> URL {
        let home = suppliedHome.resolvingSymlinksInPath()
        let app = confirmedDuplicateUpdate ?? destination(home: home, systemApplications: systemApplications)
        let locations = locations(home: home, systemApplications: systemApplications)
        let data = home.appendingPathComponent("Library/Application Support/Corporate VPN Router")
        for url in [app, data] { try rejectLink(url) }
        let incomingInfo = try PropertyListSerialization.propertyList(from: Data(contentsOf: source.appendingPathComponent("Contents/Info.plist")), format: nil) as? [String: Any]
        guard incomingInfo?["CFBundleIdentifier"] as? String == identifier,
              incomingInfo?["CFBundleExecutable"] as? String == "CorporateVPNRouter" else {
            throw InstallationError(step: "Неверный пакет приложения", detail: "Установка не начата.")
        }
        if fm.fileExists(atPath: app.path) {
            let value = try PropertyListSerialization.propertyList(from: Data(contentsOf: app.appendingPathComponent("Contents/Info.plist")), format: nil) as? [String: Any]
            guard value?["CFBundleIdentifier"] as? String == identifier else {
                throw InstallationError(step: "В папке установки находится другое приложение", detail: app.path + "\nСохраните его в резервной папке и повторите установку.")
            }
            let incoming = try PropertyListSerialization.propertyList(from: Data(contentsOf: source.appendingPathComponent("Contents/Info.plist")), format: nil) as? [String: Any]
            if let current = value?["CFBundleVersion"] as? String,
               let next = incoming?["CFBundleVersion"] as? String,
               current.compare(next, options: .numeric) == .orderedDescending {
                throw InstallationError(step: "Запущена устаревшая копия Router", detail: "Установленная сборка \(current) новее сборки \(next). Откройте \(app.path). Для намеренного отката завершите Router и восстановите сохранённую копию вручную.")
            }
        }
        let agentURL = try agent(home, app: app, systemApplications: systemApplications, allowRelocation: true)
        try verify(source, requirement: requirement)
        try checked("Нет доступа к папке данных: \(data.path)") {
            try fm.createDirectory(at: data, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        let menuFD = try lock(data.appendingPathComponent("menu.lock"), busy: "Router работает. Установка не начата; VPN-сеанс сохранён. Когда закончите работу, выберите «Завершить» в меню Router и повторите установку.")
        defer { close(menuFD) }
        // Serialize independent installation windows as well as the running menu.
        let installFD = try lock(data.appendingPathComponent("installation.lock"), busy: "Другая установка уже выполняется")
        defer { close(installFD) }
        // The destination may have changed while the source was verified.
        if fm.fileExists(atPath: app.path) {
            let current = try PropertyListSerialization.propertyList(from: Data(contentsOf: app.appendingPathComponent("Contents/Info.plist")), format: nil) as? [String: Any]
            guard current?["CFBundleIdentifier"] as? String == identifier,
                  let currentBuild = current?["CFBundleVersion"] as? String,
                  let nextBuild = incomingInfo?["CFBundleVersion"] as? String,
                  currentBuild.compare(nextBuild, options: .numeric) != .orderedDescending else {
                throw InstallationError(step: "Установленная копия изменилась", detail: "Замена отменена; откройте установленный Router.")
            }
        }
        if confirmedDuplicateUpdate != nil {
            guard locations.contains(where: { sameLocation($0, app) }),
                  fm.fileExists(atPath: app.path) else {
                throw InstallationError(step: "Папка установки изменилась", detail: "Закройте это окно и снова откройте скачанный Router.")
            }
        } else if locations.allSatisfy({ fm.fileExists(atPath: $0.path) }) {
            throw InstallationError(step: "Найдены две папки установки Router", detail: locations.map(\.path).joined(separator: "\n") + "\nОткройте скачанный Router в Finder, чтобы подтвердить обновление выбранной копии.")
        }
        if sameLocation(source, app) { return app }
        try checked("Нет доступа к папке установки: \(app.deletingLastPathComponent().path)") {
            try fm.createDirectory(at: app.deletingLastPathComponent(), withIntermediateDirectories: true)
        }
        let stage = app.deletingLastPathComponent().appendingPathComponent(".CVR-\(UUID().uuidString).app")
        defer { try? fm.removeItem(at: stage) }
        // ditto preserves quarantine. Never execute a quarantined nested payload.
        _ = try run("/usr/bin/ditto", [source.path, stage.path], step: "Не удалось скопировать приложение в \(stage.path)")
        try verify(stage, requirement: requirement)
        let backup = data.appendingPathComponent("rollback-\(UUID().uuidString).app")
        let hadApp = fm.fileExists(atPath: app.path)
        let oldAgent = try fm.fileExists(atPath: agentURL.path) ? Data(contentsOf: agentURL) : nil
        var movedOld = false, placedNew = false, wroteAgent = false
        do {
            if hadApp {
                try checked("Не удалось сохранить прежнее приложение: \(backup.path)") { try fm.moveItem(at: app, to: backup) }
                movedOld = true
#if CVR_SELECTIVE_TUN
                StartupDiagnostics.shared.record("previous_copy_saved", backup.path)
#endif
            }
            try checked("Не удалось поместить приложение: \(app.path)") { try fm.moveItem(at: stage, to: app) }
            placedNew = true
            try verify(app, requirement: requirement)
            try validatePlaced?(app)
#if !CVR_SELECTIVE_TUN
            if oldAgent == nil {
                try checked("Не удалось сохранить автозапуск: \(agentURL.path)") {
                    try fm.createDirectory(at: agentURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                    let spec: [String: Any] = ["Label": label, "ProgramArguments": [app.appendingPathComponent("Contents/MacOS/CorporateVPNRouter").path, "--login"], "RunAtLoad": true, "LimitLoadToSessionType": "Aqua", "Umask": 0o077]
                    let bytes = try PropertyListSerialization.data(fromPropertyList: spec, format: .xml, options: 0)
                    try bytes.write(to: agentURL, options: .atomic)
                    wroteAgent = true
                    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: agentURL.path)
                }
            }
#endif
            if let oldAgent,
               let value = try PropertyListSerialization.propertyList(from: oldAgent, format: nil) as? [String: Any],
               value["ProgramArguments"] as? [String] != [app.appendingPathComponent("Contents/MacOS/CorporateVPNRouter").path, "--login"] {
                wroteAgent = true
                try relocateLogin(home: home, app: app, systemApplications: systemApplications)
            }
            _ = try agent(home, app: app)
        } catch {
            let original = error
            do {
                if wroteAgent {
                    if let oldAgent { try oldAgent.write(to: agentURL, options: .atomic) }
                    else { try fm.removeItem(at: agentURL) }
                }
                if placedNew { try fm.moveItem(at: app, to: stage) }
                if movedOld { try fm.moveItem(at: backup, to: app) }
            } catch {
                throw InstallationError(step: "\(original.localizedDescription)\nАвтоматический откат не завершён", detail: "\(error.localizedDescription)\nПредыдущая копия: \(backup.path)\nПапка установки: \(app.path). Настройки не удалены.")
            }
            throw InstallationError(step: original.localizedDescription, detail: "Замена отменена; прежнее приложение и автозапуск сохранены. Настройки не изменены.")
        }
        return app
    }
}
