#if os(macOS)
    import AppKit
    import Foundation
    import InformantCore
    import Security

    /// `Informant --cli <command>`: a command-line client for informantd. It
    /// passes the same checks as the app. Everything except `status`, `log` and
    /// `render` needs sudo: any program can run this, and could otherwise answer
    /// its own prompt or read what others connect to.
    ///
    ///   status                                 daemon status as JSON
    ///   snapshot [flows]                       full snapshot as JSON
    ///   request '<DaemonRequest JSON>'         send one request, print the response
    ///   statistics [hours]                     traffic totals by app, country, kind and hour
    ///   import <file> [name]                   block the addresses, networks and domains in a file
    ///   import-flag <file> [name]              only mark connections to them
    ///   import-allow <file> [name]             allow them for every app instead
    ///   extend <list> <file>                   add the entries in a file to a list imported before
    ///   log [hours] [csv]                      your saved connections, as JSON lines or CSV (without sudo)
    ///   answer-prompt <match> '<decision>' [s] wait up to s seconds for a prompt whose host
    ///                                          contains, or IP equals, one of the comma-separated
    ///                                          <match> values, then answer it
    ///   render <dir>                           draw every screen to PNG files (no daemon needed)
    ///
    /// Diagnostics, for testing how the daemon handles bad input:
    ///   request-raw <text> | request-raw-size <n>   send arbitrary bytes as a request
    ///   request-forged-auth '<DaemonRequest JSON>'   send with a random authorization blob
    enum CLI {
        static func main(_ args: [String]) -> Int32 {
            guard let cmd = args.first else { return usage() }
            guard geteuid() == 0 || ["status", "log", "render"].contains(cmd) || needsAdmin(cmd, args) else {
                return fail("\(cmd) needs sudo")
            }
            switch cmd {
            case "render":
                guard args.count == 2 else { return usage() }
                return Renderer.renderAll(to: args[1])
            case "status", "snapshot":
                let limit = args.count > 1 ? Int(args[1]) ?? 0 : 0
                guard let resp = Connection.once(.snapshot(flowLimit: limit)) else {
                    return fail("no reply from informantd")
                }
                guard case .snapshot(let s) = resp else { return print(resp) }
                return cmd == "status" ? printJSON(s.status) : printJSON(s)
            case "statistics":
                let hours = args.count > 1 ? Int(args[1]) ?? 24 : 24
                guard let resp = Connection.once(.statistics(hours: hours)) else {
                    return fail("no reply from informantd")
                }
                return print(resp)
            case "log":
                let hours = args.count > 1 ? Double(args[1]) ?? 24 : 24
                let format = args.count > 2 ? LogFormat(rawValue: args[2]) : .json
                guard let f = format, hours > 0, args.count < 4 else { return usage() }
                do {
                    _ = try HistoryStore(readingOnly: ()).exportLog(
                        hours: hours, scope: .all, format: f, to: .standardOutput)
                    return 0
                } catch { return fail("\(error)") }
            case "import", "import-flag", "import-allow":
                guard args.count == 2 || args.count == 3 else { return usage() }
                let data: Data
                do { data = try ListSource.readFile(args[1]) } catch { return fail("\(args[1]): \(error)") }
                var list = FeedParser.read(data)
                guard list.count > 0 else { return fail("no IP addresses, network numbers or domains found") }
                let name =
                    args.count > 2
                    ? args[2] : ((args[1] as NSString).lastPathComponent as NSString).deletingPathExtension
                let use: ListUse = cmd == "import" ? .block : cmd == "import-flag" ? .flag : .allow
                if use != .allow { list = list.forBlocking() }
                guard let resp = Connection.once(.importList(name: name, text: list.text, use: use)) else {
                    return fail("no reply from informantd")
                }
                if case .ok = resp {
                    Swift.print(
                        "\(list.entries.count) addresses or ranges, \(list.asns.count) networks, \(list.domains.count) domains, \(list.rejected) not used"
                    )
                }
                return print(resp)
            case "extend":
                guard args.count == 3 else { return usage() }
                let data: Data
                do { data = try ListSource.readFile(args[2]) } catch { return fail("\(args[2]): \(error)") }
                let c = Connection()
                defer { c.close() }
                guard case .snapshot(let s)? = c.send(.snapshot(flowLimit: 1)) else {
                    return fail("no reply from informantd")
                }
                guard let list = s.config.settings.customFeeds.first(where: { $0.isImported && $0.name == args[1] })
                else { return fail("no imported list is called \(args[1])") }
                guard let resp = c.send(.extendList(id: list.id, text: FeedParser.read(data).text)) else {
                    return fail("no reply from informantd")
                }
                return print(resp)
            case "request":
                guard args.count == 2, let req = try? IPC.decode(DaemonRequest.self, from: Data(args[1].utf8)) else {
                    return fail("request must be a JSON-encoded DaemonRequest")
                }
                guard let resp = Connection.once(req) else { return fail("no reply from informantd") }
                return print(resp)
            case "request-raw", "request-raw-size":
                guard args.count == 2 else { return usage() }
                let bytes =
                    cmd == "request-raw"
                    ? Data(args[1].utf8) : Data(repeating: 0x41, count: min(Int(args[1]) ?? 0, 64 << 20))
                guard let resp = Connection.onceRaw(bytes, authorization: nil) else {
                    return fail("no reply from informantd")
                }
                return print(resp)
            case "request-forged-auth":
                guard args.count == 2, let req = try? IPC.decode(DaemonRequest.self, from: Data(args[1].utf8)),
                    let data = try? IPC.encode(req)
                else { return usage() }
                var blob = Data(count: 32)
                for i in blob.indices { blob[i] = .random(in: 0...255) }
                guard let resp = Connection.onceRaw(data, authorization: blob) else {
                    return fail("no reply from informantd")
                }
                return print(resp)
            case "answer-prompt":
                guard args.count >= 3, let decision = try? IPC.decode(PromptDecision.self, from: Data(args[2].utf8))
                else {
                    return fail("usage: answer-prompt <match> '<PromptDecision JSON>' [seconds]")
                }
                let timeout = args.count > 3 ? Double(args[3]) ?? 30 : 30
                return answerPrompt(matching: args[1], decision: decision, timeout: timeout)
            default:
                return usage()
            }
        }

        /// Requests the daemon itself refuses without an administrator.
        private static func needsAdmin(_ cmd: String, _ args: [String]) -> Bool {
            guard ["request", "request-forged-auth"].contains(cmd), args.count == 2 else { return false }
            return (try? IPC.decode(DaemonRequest.self, from: Data(args[1].utf8)))?.requiresAuthorization == true
        }

        private static func answerPrompt(matching match: String, decision: PromptDecision, timeout: TimeInterval)
            -> Int32
        {
            let conn = Connection()
            defer { conn.close() }
            let found = DispatchSemaphore(value: 0)
            var prompt: PromptRequest?
            let lock = NSLock()
            let needles = match.split(separator: ",").map(String.init).filter { !$0.isEmpty }
            func consider(_ p: PromptRequest) {
                guard needles.contains(where: { (p.hostname ?? "").contains($0) || p.remote.description == $0 }) else {
                    return
                }
                lock.lock()
                defer { lock.unlock() }
                if prompt == nil {
                    prompt = p
                    found.signal()
                }
            }
            conn.onEvent = { e in if case .prompt(let p) = e { consider(p) } }
            let deadline = Date().addingTimeInterval(timeout)
            // Also poll the pending list, in case an event was missed.
            while Date() < deadline {
                if case .snapshot(let s)? = conn.send(.snapshot(flowLimit: 0)) { s.prompts.forEach(consider) }
                if found.wait(timeout: .now() + 1) == .success { break }
            }
            lock.lock()
            let match = prompt
            lock.unlock()
            guard let p = match else { return fail("no matching prompt within \(timeout) s") }
            printJSON(p)
            guard let resp = conn.send(.answerPrompt(id: p.id, decision: decision)) else { return fail("no reply") }
            return print(resp)
        }

        @discardableResult
        private static func printJSON<T: Encodable>(_ v: T) -> Int32 {
            let e = JSONEncoder()
            e.outputFormatting = [.prettyPrinted, .sortedKeys]
            e.dateEncodingStrategy = .iso8601
            guard let d = try? e.encode(v) else { return fail("encoding failed") }
            FileHandle.standardOutput.write(d + Data("\n".utf8))
            return 0
        }

        private static func print(_ r: DaemonResponse) -> Int32 {
            switch r {
            case .ok:
                Swift.print("ok")
                return 0
            case .error(let msg):
                Swift.print("error: \(msg)")
                return 1
            case .snapshot(let s):
                return printJSON(s)
            case .statistics(let s):
                return printJSON(s)
            case .liveTraffic(let t):
                return printJSON(t)
            case .backup(let b):
                return printJSON(b)
            case .listText(let t):
                Swift.print(t, terminator: "")
                return 0
            case .listMatches(let m):
                return printJSON(m)
            }
        }

        private static func fail(_ msg: String) -> Int32 {
            FileHandle.standardError.write(Data("Informant: \(msg)\n".utf8))
            return 1
        }

        private static func usage() -> Int32 {
            fail(
                "usage: Informant --cli status | snapshot [n] | statistics [hours] | import[-flag|-allow] <file> [name] | extend <list> <file> | log [hours] [csv] | request <json> | answer-prompt <match> <json> [s] | render <dir>"
            )
        }

        /// Synchronous XPC connection to the daemon.
        final class Connection: NSObject, ClientXPCProtocol {
            private let conn = NSXPCConnection(machServiceName: IPC.machServiceName, options: .privileged)
            var onEvent: ((DaemonEvent) -> Void)?

            override init() {
                super.init()
                conn.remoteObjectInterface = NSXPCInterface(with: DaemonXPCProtocol.self)
                conn.exportedInterface = NSXPCInterface(with: ClientXPCProtocol.self)
                conn.exportedObject = self
                conn.resume()
            }

            /// Sends one request and closes the connection, so it does not hold one of the
            /// user's places at the daemon while this program waits for something else.
            static func once(_ req: DaemonRequest, timeout: TimeInterval = 20) -> DaemonResponse? {
                let c = Connection()
                defer { c.close() }
                return c.send(req, timeout: timeout)
            }

            static func onceRaw(_ data: Data, authorization: Data?, timeout: TimeInterval = 20) -> DaemonResponse? {
                let c = Connection()
                defer { c.close() }
                return c.sendRaw(data, authorization: authorization, timeout: timeout)
            }

            func close() { conn.invalidate() }

            func event(_ data: Data) {
                if let e = try? IPC.decode(DaemonEvent.self, from: data) { onEvent?(e) }
            }

            func send(_ req: DaemonRequest, timeout: TimeInterval = 20) -> DaemonResponse? {
                guard let data = try? IPC.encode(req) else { return nil }
                return sendRaw(
                    data, authorization: req.requiresAuthorization ? Self.preauthorized() : nil, timeout: timeout)
            }

            func sendRaw(_ data: Data, authorization: Data?, timeout: TimeInterval = 20) -> DaemonResponse? {
                let done = DispatchSemaphore(value: 0)
                var result: DaemonResponse?
                let proxy =
                    conn.remoteObjectProxyWithErrorHandler { err in
                        result = .error("XPC: \(err.localizedDescription)")
                        done.signal()
                    } as? DaemonXPCProtocol
                proxy?.request(data, authorization: authorization) { reply in
                    result = (try? IPC.decode(DaemonResponse.self, from: reply)) ?? .error("bad reply")
                    done.signal()
                }
                return done.wait(timeout: .now() + timeout) == .success ? result : nil
            }

            /// Authorization without a prompt. Works only if the right is
            /// already cached; otherwise the daemon refuses the request.
            private static func preauthorized() -> Data? {
                var auth: AuthorizationRef?
                guard AuthorizationCreate(nil, nil, [], &auth) == errAuthorizationSuccess, let a = auth else {
                    return nil
                }
                defer { AuthorizationFree(a, []) }
                let ok = IPC.authorizationRight.withCString { name -> Bool in
                    var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
                    return withUnsafeMutablePointer(to: &item) { ptr -> Bool in
                        var rights = AuthorizationRights(count: 1, items: ptr)
                        return AuthorizationCopyRights(a, &rights, nil, [.extendRights], nil) == errAuthorizationSuccess
                    }
                }
                guard ok else { return nil }
                var ext = AuthorizationExternalForm()
                guard AuthorizationMakeExternalForm(a, &ext) == errAuthorizationSuccess else { return nil }
                return withUnsafeBytes(of: &ext) { Data($0) }
            }
        }
    }
#endif
