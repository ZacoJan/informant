#if os(macOS)
    import CInformant
    import Foundation
    import InformantCore

    struct SocketInfo {
        var key: String
        var pid: Int32
        var proto: TransportProtocol
        var localPort: UInt16
        var remote: IPAddress
        var remotePort: UInt16
        var state: FlowState
        var bytesIn: UInt64
        var bytesOut: UInt64
        var interface: String?
        var processName: String
        /// The process that made the socket, as NetworkStatistics saw it then.
        var creator: ProcIdentity.Creator

        init?(_ s: inf_socket_t) {
            var raw = s
            let remoteBytes = withUnsafeBytes(of: &raw.remote) { Array($0) }
            guard let ip = IPAddress(bytes: s.family == 4 ? Array(remoteBytes[0..<4]) : remoteBytes) else { return nil }
            guard s.proto == 6 || s.proto == 17 else { return nil }
            pid = s.pid
            proto = s.proto == 6 ? .tcp : .udp
            localPort = s.lport
            remote = ip.unmapped
            remotePort = s.rport
            bytesIn = s.rx_bytes
            bytesOut = s.tx_bytes
            let ifname = withUnsafeBytes(of: &raw.ifname) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            interface = ifname.isEmpty ? nil : ifname
            processName = withUnsafeBytes(of: &raw.procname) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            creator = ProcIdentity.Creator(upid: s.upid, uuid: withUnsafeBytes(of: &raw.uuid) { Array($0) })
            switch s.tcp_state {
            case -1: state = .established  // connected UDP
            case 2, 3: state = .connecting
            case 4: state = .established
            // Half closed: one side can still send, so its rules must stay.
            case 5, 6, 7, 8, 9: state = .established
            case 0, 10: state = .closed
            default: state = .other
            }
            key =
                s.source_id != 0
                ? "n\(s.source_id)"
                : "\(s.pid)|\(s.proto)|\(s.lport)|\(ip)|\(s.rport)"
        }
    }

    /// Socket events from NetworkStatistics, or from polling libproc if that
    /// private framework is unavailable. Callbacks run on `queue`.
    final class FlowMonitor {
        enum Event {
            case update(SocketInfo)
            case removed(key: String)
        }

        private let queue: DispatchQueue
        private let handler: (Event) -> Void
        private(set) var backend = "none"
        private var timer: DispatchSourceTimer?
        private var known = Set<String>()
        private var nstatEvents = 0

        init(queue: DispatchQueue, handler: @escaping (Event) -> Void) {
            self.queue = queue
            self.handler = handler
        }

        func start() {
            // Set in the daemon's launchd plist to use the fallback monitor.
            let forceLibproc = ProcessInfo.processInfo.environment["INFORMANT_MONITOR"] == "libproc"
            if !forceLibproc, startNStat() {
                backend = "NetworkStatistics"
                // Regular refreshes report state changes and byte counts.
                schedule(every: 2) { [weak self] in
                    inf_nstat_refresh()
                    self?.verifyNStat()
                }
            } else {
                startLibproc()
            }
        }

        private func startNStat() -> Bool {
            let ctx = Unmanaged.passRetained(self).toOpaque()
            let rc = inf_nstat_start(ctx) { ctx, sock, removed in
                guard let ctx = ctx, let sock = sock else { return }
                let monitor = Unmanaged<FlowMonitor>.fromOpaque(ctx).takeUnretainedValue()
                let s = sock.pointee
                monitor.queue.async {
                    monitor.nstatEvents += 1
                    if removed != 0 {
                        monitor.handler(.removed(key: "n\(s.source_id)"))
                    } else if let info = SocketInfo(s) {
                        monitor.handler(.update(info))
                    }
                }
            }
            if rc != 0 { Unmanaged<FlowMonitor>.fromOpaque(ctx).release() }
            return rc == 0
        }

        private var checks = 0

        /// Falls back to polling if NetworkStatistics reports nothing while
        /// libproc sees sockets (the private API may have changed).
        private func verifyNStat() {
            checks += 1
            guard checks == 8, nstatEvents == 0 else { return }
            var buf = [inf_socket_t](repeating: inf_socket_t(), count: 64)
            if inf_list_sockets(&buf, 64) > 0 {
                timer?.cancel()
                startLibproc()
            }
        }

        private func startLibproc() {
            backend = "libproc (polling)"
            schedule(every: 2) { [weak self] in self?.poll() }
            poll()
        }

        /// Only the fallback needs these 2.5 MB.
        private lazy var pollBuffer = [inf_socket_t](repeating: inf_socket_t(), count: 16384)

        private func poll() {
            let capacity = Int32(pollBuffer.count)
            let n = Int(inf_list_sockets(&pollBuffer, capacity))
            guard n >= 0 else { return }
            var seen = Set<String>()
            for i in 0..<n {
                guard let info = SocketInfo(pollBuffer[i]) else { continue }
                seen.insert(info.key)
                handler(.update(info))
            }
            for k in known.subtracting(seen) { handler(.removed(key: k)) }
            known = seen
        }

        private func schedule(every seconds: Int, _ block: @escaping () -> Void) {
            let t = DispatchSource.makeTimerSource(queue: queue)
            t.schedule(deadline: .now() + .seconds(seconds), repeating: .seconds(seconds), leeway: .milliseconds(500))
            t.setEventHandler(handler: block)
            t.resume()
            timer = t
        }
    }
#endif
