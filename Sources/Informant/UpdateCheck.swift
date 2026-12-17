#if os(macOS)
    import AppKit
    import InformantCore

    /// Asks GitHub once a day whether there is a newer release. It only tells
    /// the user: nothing is downloaded or installed.
    final class UpdateCheck {
        static let current = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0"

        private let prefs: Preferences
        private let found: (String) -> Void
        private var timer: Timer?

        init(prefs: Preferences, found: @escaping (String) -> Void) {
            self.prefs = prefs
            self.found = found
            let t = Timer(timeInterval: 3600, repeats: true) { [weak self] _ in self?.checkIfDue() }
            t.tolerance = 300
            RunLoop.main.add(t, forMode: .common)
            timer = t
            checkIfDue()
        }

        private func checkIfDue() {
            guard prefs.checksForUpdates else { return }
            // Someone who just installed it has the newest version.
            guard let last = prefs.lastUpdateCheck else {
                prefs.lastUpdateCheck = Date()
                return
            }
            guard abs(last.timeIntervalSinceNow) > 86400 else { return }
            prefs.lastUpdateCheck = Date()
            UpdateCheck.ask { [weak self] result in
                guard let self = self, case .success(let v?) = result, v != self.prefs.skippedVersion,
                    v != self.prefs.newVersion
                else { return }
                self.prefs.newVersion = v
                self.found(v)
            }
        }

        /// The newer version, or nil if there is none. Calls back on the main queue.
        static func ask(_ done: @escaping (Result<String?, Error>) -> Void) {
            guard let url = URL(string: ReleaseCheck.api) else { return }
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = 20
            config.timeoutIntervalForResource = 30
            // Nothing about this Mac or the version it runs.
            config.httpAdditionalHeaders = ["User-Agent": "Informant", "Accept": "application/vnd.github+json"]
            let session = URLSession(configuration: config)
            session.dataTask(with: url) { data, response, error in
                let result = Result { () -> String? in
                    if let e = error { throw e }
                    guard let d = data, (response as? HTTPURLResponse)?.statusCode == 200 else {
                        throw ValidationError("GitHub did not answer as expected. Try again later.")
                    }
                    return try ReleaseCheck.newer(d, than: current)
                }
                DispatchQueue.main.async { done(result) }
            }.resume()
            session.finishTasksAndInvalidate()
        }

        static func openPage() {
            if let url = URL(string: ReleaseCheck.page) { NSWorkspace.shared.open(url) }
        }
    }
#endif
