#if os(macOS)
    import AppKit
    import InformantCore
    import SwiftUI

    /// Saves the connection history as a file for other tools.
    struct LogExportView: View {
        let history: HistoryStore
        @ViewState private var scope = HistoryStore.LogScope.all
        @ViewState private var hours = 24.0
        @ViewState private var format = LogFormat.json
        @ViewState private var message: String?
        @ViewState private var busy = false

        var body: some View {
            VStack(alignment: .leading, spacing: 8) {
                Text("Export the connection log").bold()
                Text(
                    "For Splunk, Elastic, a spreadsheet or your own scripts: time, app, address, website, country, what was decided and which threat list matched. Covers the time Informant's app was running."
                )
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Picker("Connections", selection: $scope) {
                        ForEach(HistoryStore.LogScope.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    .frame(width: 280)
                    Picker("Time", selection: $hours) {
                        Text("Last hour").tag(1.0)
                        Text("Last 24 hours").tag(24.0)
                        Text("Last 7 days").tag(168.0)
                    }
                    .frame(width: 140)
                    Picker("Format", selection: $format) {
                        Text("JSON, one per line").tag(LogFormat.json)
                        Text("CSV").tag(LogFormat.csv)
                    }
                    .frame(width: 160)
                    Button("Export…", action: export).disabled(busy)
                }
                .labelsHidden()
                if let m = message {
                    Text(m).font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Text("The file shows which websites and servers your apps used, so share it with care.")
                    .font(.caption).foregroundColor(.secondary)
            }
        }

        private func export() {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "Informant connections." + (format == .json ? "jsonl" : "csv")
            guard panel.runModal() == .OK, let url = panel.url else { return }
            busy = true
            message = nil
            let (history, hours, scope, format) = (self.history, self.hours, self.scope, self.format)
            DispatchQueue.global(qos: .userInitiated).async {
                let result = Result { try LogExport.write(history, hours, scope, format, to: url.path) }
                DispatchQueue.main.async {
                    busy = false
                    switch result {
                    case .success(let n): message = n == 1 ? "Saved 1 connection." : "Saved \(n) connections."
                    case .failure(let e): message = (e as? ValidationError)?.description ?? e.localizedDescription
                    }
                }
            }
        }
    }

    enum LogExport {
        static func write(
            _ history: HistoryStore, _ hours: Double, _ scope: HistoryStore.LogScope, _ format: LogFormat,
            to path: String
        ) throws -> Int {
            try history.exportLog(hours: hours, scope: scope, format: format, to: create(path))
        }

        /// A file that only this user can read, from the first byte on.
        static func create(_ path: String) throws -> FileHandle {
            let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0o600)
            guard fd >= 0, fchmod(fd, 0o600) == 0 else {
                if fd >= 0 { close(fd) }
                throw ValidationError("That file could not be written.")
            }
            return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        }
    }
#endif
