#if os(macOS)
    import Foundation
    import InformantCore
    import os.log
    import Security

    private let log = OSLog(subsystem: "com.informant.daemon", category: "xpc")

    /// Accepts connections only from the app build pinned by the installer.
    /// Without a Developer ID there is no Team ID, so the code hash identifies it.
    final class PeerValidator {
        /// Read again for each client, since an update changes the file.
        private func requirement() -> String? {
            guard FileSecurity.isRootOwned(Paths.trustedClients),
                let data = FileManager.default.contents(atPath: Paths.trustedClients),
                let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                let hashes = obj["cdhashes"] as? [String]
            else {
                os_log("no trusted client cdhash pinned; refusing all clients", log: log, type: .error)
                return nil
            }
            let valid = hashes.filter { $0.count == 40 && $0.allSatisfy(\.isHexDigit) }.prefix(8)
            return valid.isEmpty ? nil : valid.map { "cdhash H\"\($0.lowercased())\"" }.joined(separator: " or ")
        }

        func validate(_ conn: NSXPCConnection) -> Bool {
            guard let reqText = requirement() else { return false }
            var req: SecRequirement?
            guard SecRequirementCreateWithString(reqText as CFString, [], &req) == errSecSuccess, let req = req else {
                return false
            }

            // The audit token identifies the exact process, unlike a reusable pid.
            guard let value = conn.value(forKey: "auditToken") as? NSValue else { return false }
            var token = audit_token_t()
            value.getValue(&token, size: MemoryLayout<audit_token_t>.size)
            let tokenData = withUnsafeBytes(of: &token) { Data($0) }
            var code: SecCode?
            guard
                SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData] as CFDictionary, [], &code)
                    == errSecSuccess,
                let code = code,
                SecCodeCheckValidity(code, [], req) == errSecSuccess
            else { return false }

            // It must also be the installed copy, use the hardened runtime and
            // still be valid.
            var staticCode: SecStaticCode?
            var path: CFURL?
            var info: CFDictionary?
            guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let sc = staticCode,
                SecCodeCopyPath(sc, [], &path) == errSecSuccess,
                let p = (path as URL?)?.standardizedFileURL.path,
                p == Paths.appPath || p.hasPrefix(Paths.appPath + "/"),
                SecCodeCopySigningInformation(sc, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
                    == errSecSuccess,
                let flags = (info as? [String: Any])?[kSecCodeInfoFlags as String] as? UInt32
            else { return false }
            let runtimeFlag: UInt32 = 0x10000  // kSecCodeSignatureRuntime
            guard flags & runtimeFlag != 0 else { return false }

            if #available(macOS 13.0, *) { conn.setCodeSigningRequirement(reqText) }
            return true
        }
    }

    /// Checks that the client's authorization grants our right, without
    /// showing any prompt.
    enum AuthorizationCheck {
        static func isAuthorized(_ data: Data?) -> Bool {
            guard let data = data, data.count == MemoryLayout<AuthorizationExternalForm>.size else { return false }
            var ext = AuthorizationExternalForm()
            _ = withUnsafeMutableBytes(of: &ext) { data.copyBytes(to: $0) }
            var ref: AuthorizationRef?
            guard AuthorizationCreateFromExternalForm(&ext, &ref) == errAuthorizationSuccess, let auth = ref else {
                return false
            }
            defer { AuthorizationFree(auth, []) }
            return IPC.authorizationRight.withCString { name -> Bool in
                var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
                return withUnsafeMutablePointer(to: &item) { itemPtr -> Bool in
                    var rights = AuthorizationRights(count: 1, items: itemPtr)
                    return AuthorizationCopyRights(auth, &rights, nil, [.extendRights], nil) == errAuthorizationSuccess
                }
            }
        }
    }

    final class XPCServer: NSObject, NSXPCListenerDelegate {
        private let listener = NSXPCListener(machServiceName: IPC.machServiceName)
        private let validator = PeerValidator()
        private weak var daemon: Daemon?
        /// One app's connection. `backlog` is only used while holding `lock`.
        private final class Client: @unchecked Sendable {
            let conn: NSXPCConnection
            var backlog = SendBacklog(limit: 32 << 20)
            init(_ conn: NSXPCConnection) { self.conn = conn }
        }
        private var clients: [UInt64: Client] = [:]
        private var nextID: UInt64 = 0
        private let lock = NSLock()

        init(daemon: Daemon) {
            self.daemon = daemon
            super.init()
            listener.delegate = self
        }

        func start() { listener.resume() }

        func listener(_ listener: NSXPCListener, shouldAcceptNewConnection conn: NSXPCConnection) -> Bool {
            guard validator.validate(conn) else {
                os_log("rejected XPC client pid %d", log: log, type: .error, conn.processIdentifier)
                return false
            }
            conn.exportedInterface = NSXPCInterface(with: DaemonXPCProtocol.self)
            // Root could edit the config file directly, so it needs no prompt.
            conn.exportedObject = RequestHandler(daemon: daemon, callerIsRoot: conn.effectiveUserIdentifier == 0)
            conn.remoteObjectInterface = NSXPCInterface(with: ClientXPCProtocol.self)

            lock.lock()
            // Per user too, so that nobody can keep the others' apps out.
            let user = conn.effectiveUserIdentifier
            guard clients.count < 32, clients.values.filter({ $0.conn.effectiveUserIdentifier == user }).count < 8
            else {
                lock.unlock()
                return false
            }
            // Never used twice, so a late handler cannot remove a newer client.
            nextID += 1
            let id = nextID
            clients[id] = Client(conn)
            lock.unlock()
            conn.invalidationHandler = { [weak self] in
                self?.lock.lock()
                self?.clients[id] = nil
                self?.lock.unlock()
            }
            conn.interruptionHandler = conn.invalidationHandler
            conn.resume()
            return true
        }

        func broadcast(_ event: DaemonEvent) {
            guard let data = try? IPC.encode(event) else { return }
            lock.lock()
            let all = Array(clients.values)
            let ready = all.filter { $0.backlog.add(data.count) }
            lock.unlock()
            for c in ready {
                (c.conn.remoteObjectProxyWithErrorHandler { _ in } as? ClientXPCProtocol)?.event(data)
                c.conn.scheduleSendBarrierBlock { [lock] in
                    lock.lock()
                    c.backlog.sent(data.count)
                    lock.unlock()
                }
            }
            // An app that stopped reading would make the daemon keep everything for
            // it. Once it runs again, it connects anew and gets the current state.
            for c in all where !ready.contains(where: { $0 === c }) {
                os_log("a client does not read its messages; disconnecting it", log: log, type: .error)
                c.conn.invalidate()
            }
        }

        var hasClients: Bool {
            lock.lock()
            defer { lock.unlock() }
            return !clients.isEmpty
        }
    }

    private final class RequestHandler: NSObject, DaemonXPCProtocol {
        private weak var daemon: Daemon?
        private let callerIsRoot: Bool

        init(daemon: Daemon?, callerIsRoot: Bool) {
            self.daemon = daemon
            self.callerIsRoot = callerIsRoot
        }

        func request(_ data: Data, authorization: Data?, reply: @escaping (Data) -> Void) {
            func respond(_ r: DaemonResponse) { reply((try? IPC.encode(r)) ?? Data()) }
            guard let req = try? IPC.decodeUntrusted(DaemonRequest.self, from: data) else {
                respond(.error("malformed request"))
                return
            }
            if req.requiresAuthorization && !callerIsRoot && !AuthorizationCheck.isAuthorized(authorization) {
                respond(.error("administrator authorization required"))
                return
            }
            guard let daemon = daemon else { return respond(.error("daemon unavailable")) }
            Daemon.queue.async { respond(daemon.handle(req)) }
        }
    }
#endif
