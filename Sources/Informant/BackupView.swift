#if os(macOS)
    import AppKit
    import InformantCore
    import SwiftUI

    /// Export and import of settings and rules, as JSON files.
    struct BackupView: View {
        @ObservedObject var client: DaemonClient
        @ObservedObject var prefs: Preferences
        @ViewState private var pending: PendingImport?
        @ViewState private var problem: String?

        enum Part: String, CaseIterable {
            case settings = "Settings"
            case rules = "Rules"
            case everything = "Everything"

            var info: String {
                switch self {
                case .settings: return "Modes, countries, networks, lists and colours"
                case .rules: return "What each app and address may do"
                case .everything: return "Both, in one file"
                }
            }
            var hasSettings: Bool { self != .rules }
            var hasRules: Bool { self != .settings }
        }

        var body: some View {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(Part.allCases, id: \.self) { part in
                    HStack {
                        Text(part.rawValue).frame(width: 90, alignment: .leading)
                        Button("Export…") { export(part) }
                        Button("Import…") { choose(part) }
                        Text(part.info).font(.caption).foregroundColor(.secondary)
                    }
                }
                if let p = problem {
                    Text(p).font(.caption).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
                }
                Text(
                    "Files list the apps and destinations you have rules for, so share them with care. Your location, history and statistics are never included."
                )
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .sheet(item: $pending) { p in
                ImportSheet(client: client, prefs: prefs, pending: p) { pending = nil }
            }
        }

        private func export(_ part: Part) {
            problem = nil
            client.send(.exportBackup(settings: part.hasSettings, rules: part.hasRules)) { resp in
                switch resp {
                case .error(let e): problem = e
                case .backup(var b):
                    if part.hasSettings {
                        b.look = Backup.Look(
                            theme: prefs.theme, mapColors: prefs.mapColors, liveTraffic: prefs.liveTraffic)
                    }
                    save(b, part)
                default: break
                }
            }
        }

        private func save(_ b: Backup, _ part: Part) {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "Informant \(part.rawValue.lowercased()).json"
            guard panel.runModal() == .OK, let url = panel.url else { return }
            do {
                try b.fileData().write(to: url, options: .atomic)
                // Readable by this user only, like the history.
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            } catch {
                problem = (error as? ValidationError)?.description ?? error.localizedDescription
            }
        }

        private func choose(_ part: Part) {
            let panel = NSOpenPanel()
            panel.canChooseDirectories = false
            panel.allowsMultipleSelection = false
            guard panel.runModal() == .OK, let url = panel.url else { return }
            problem = nil
            DispatchQueue.global(qos: .userInitiated).async {
                let result = Result { () -> Backup in
                    var b = try Backup.read(ListSource.readFile(url.path, limit: Backup.maxFileBytes))
                    if part == .settings {
                        guard b.settings != nil else { throw ValidationError("That file has no settings in it.") }
                        b.rules = nil
                    } else if part == .rules {
                        guard b.rules != nil else { throw ValidationError("That file has no rules in it.") }
                        b.settings = nil
                        b.lists = nil
                        b.look = nil
                    }
                    return b
                }
                DispatchQueue.main.async {
                    switch result {
                    case .success(let b): pending = PendingImport(file: url.lastPathComponent, backup: b)
                    case .failure(let e): problem = "\(e)"
                    }
                }
            }
        }
    }

    struct PendingImport: Identifiable {
        let id = UUID()
        let file: String
        let backup: Backup
    }

    /// Shows what a file would change. Nothing is applied before this.
    struct ImportSheet: View {
        @ObservedObject var client: DaemonClient
        @ObservedObject var prefs: Preferences
        let pending: PendingImport
        let close: () -> Void
        @ViewState private var replaceRules = false
        @ViewState private var problem: String?

        var body: some View {
            let b = pending.backup
            let warnings = b.warnings
            VStack(alignment: .leading, spacing: 10) {
                Text("Import \"\(AppInfo.cleanName(pending.file, limit: 64))\"?").font(.headline)
                ForEach(b.summary, id: \.self) { Text($0).fixedSize(horizontal: false, vertical: true) }
                if b.settings != nil {
                    Text("This replaces the settings, blocked countries, networks and lists you have now.")
                        .fixedSize(horizontal: false, vertical: true)
                }
                if b.rules != nil {
                    Picker("", selection: $replaceRules) {
                        Text("Add to my rules").tag(false)
                        Text("Replace all my rules").tag(true)
                    }
                    .pickerStyle(SegmentedPickerStyle()).labelsHidden()
                    Text(
                        replaceRules
                            ? "The rules you have now are deleted."
                            : "Your rules stay. Where both have a rule for the same thing, the file's is used."
                    )
                    .font(.caption).foregroundColor(.secondary)
                }
                if !warnings.isEmpty {
                    Text("Check these first").font(.headline)
                    ScrollView {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(warnings.indices, id: \.self) { i in
                                HStack(alignment: .top, spacing: 6) {
                                    Image(systemName: "exclamationmark.triangle.fill").foregroundColor(.orange)
                                    Text(warnings[i]).fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: CGFloat(min(warnings.count, 5)) * 34)
                }
                if let p = problem {
                    Text(p).font(.caption).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Spacer()
                    Button("Cancel", action: close).keyboardShortcut(.cancelAction)
                    Button("Import", action: apply)
                }
            }
            .padding(16).frame(width: 500)
        }

        private func apply() {
            problem = nil
            let look = pending.backup.look
            client.send(.importBackup(pending.backup, replaceRules: replaceRules)) { resp in
                if case .error(let e) = resp {
                    problem = e
                    return
                }
                if let l = look {
                    prefs.theme = l.theme
                    prefs.mapColors = l.mapColors
                    prefs.liveTraffic = l.liveTraffic
                }
                close()
            }
        }
    }
#endif
