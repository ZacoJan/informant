#if os(macOS)
    import Foundation
    import InformantCore
    import SystemConfiguration

    /// Current interfaces, local subnets, gateways and DNS servers. pf always
    /// allows these, so Informant cannot cut off the network.
    struct NetworkState: Equatable {
        var interfaces: [String] = []
        var vpnInterfaces: [String] = []
        var essentials: [CIDR] = []
        var dnsServers: Set<IPAddress> = []
        /// This Mac's own addresses, apart from loopback.
        var localAddresses: Set<IPAddress> = []

        /// Only servers this Mac uses may say where a name is: any program can ask a server
        /// of its own. With a DNS server on this Mac, nobody knows which ones that asks, but
        /// never this Mac's own address: anyone can send it a forged query and answer.
        func trusts(dnsServer ip: IPAddress) -> Bool {
            dnsServers.contains(ip)
                || (dnsServers.contains(where: \.isLoopback) && !localAddresses.contains(ip.unmapped))
        }

        static let vpnPrefixes = ["utun", "ipsec", "ppp", "tun", "tap", "wg"]

        static func current(store: SCDynamicStore?) -> NetworkState {
            var s = NetworkState()
            var ifaces = Set<String>()
            var routable = Set<String>()
            var nets = Set<CIDR>()

            var head: UnsafeMutablePointer<ifaddrs>?
            if getifaddrs(&head) == 0 {
                var p = head
                while let cur = p {
                    defer { p = cur.pointee.ifa_next }
                    let flags = Int32(truncatingIfNeeded: cur.pointee.ifa_flags)
                    guard flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0, let sa = cur.pointee.ifa_addr else {
                        continue
                    }
                    let name = String(cString: cur.pointee.ifa_name)
                    guard let ip = address(sa) else { continue }
                    s.localAddresses.insert(ip.unmapped)
                    ifaces.insert(name)
                    if ip.family == .v6 && (ip.value.hi >> 54) == 0x3fa { continue }  // fe80::/10 already essential
                    routable.insert(name)
                    let prefix =
                        cur.pointee.ifa_netmask.map { prefixLength($0, family: ip.family) } ?? ip.family.bitWidth
                    if let c = CIDR(
                        address: ip, prefix: SpecialRanges.essentialSubnetPrefix(for: ip, netmaskPrefix: prefix))
                    {
                        nets.insert(c)
                    }
                }
                freeifaddrs(head)
            }

            if let store = store {
                for key in ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] {
                    if let d = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                        let router = d["Router"] as? String,
                        let ip = IPAddress(router.split(separator: "%").first.map(String.init) ?? router)
                    {
                        nets.insert(CIDR(host: ip))
                    }
                }
                let dnsKeys =
                    (SCDynamicStoreCopyKeyList(store, "State:/Network/(Global|Service/.*)/DNS" as CFString) as? [String])
                    ?? []
                for key in dnsKeys {
                    guard let d = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                        let servers = d["ServerAddresses"] as? [String]
                    else { continue }
                    for srv in servers {
                        if let ip = IPAddress(srv.split(separator: "%").first.map(String.init) ?? srv) {
                            nets.insert(CIDR(host: ip))
                            s.dnsServers.insert(ip.unmapped)
                        }
                    }
                }
            }

            // Routable interfaces first, since DNS capture is limited to 16.
            s.interfaces = ifaces.sorted { a, b in
                routable.contains(a) != routable.contains(b) ? routable.contains(a) : a < b
            }
            s.vpnInterfaces = s.interfaces.filter { n in vpnPrefixes.contains { n.hasPrefix($0) } }.sorted()
            s.essentials = nets.sorted()
            return s
        }

        /// Netmask sockaddrs can be shorter than the struct and lack a family,
        /// so only bits within sa_len are counted.
        private static func prefixLength(_ sa: UnsafeMutablePointer<sockaddr>, family: IPAddress.Family) -> Int {
            let len = Int(sa.pointee.sa_len)
            let offset = family == .v4 ? 4 : 8
            let size = family == .v4 ? 4 : 16
            let available = max(0, min(size, len - offset))
            let raw = UnsafeRawPointer(sa)
            var bits = 0
            for i in 0..<available { bits += raw.load(fromByteOffset: offset + i, as: UInt8.self).nonzeroBitCount }
            return bits
        }

        private static func address(_ sa: UnsafeMutablePointer<sockaddr>) -> IPAddress? {
            switch Int32(sa.pointee.sa_family) {
            case AF_INET:
                return sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    IPAddress(v4: UInt32(bigEndian: $0.pointee.sin_addr.s_addr))
                }
            case AF_INET6:
                return sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { p in
                    var a = p.pointee.sin6_addr
                    return withUnsafeBytes(of: &a) { IPAddress(bytes: Array($0)) }
                }
            default:
                return nil
            }
        }
    }

    /// Calls `onChange` on `queue` when addresses, routes or DNS settings change.
    final class NetworkWatcher {
        private(set) var store: SCDynamicStore?
        private let onChange: () -> Void

        init(queue: DispatchQueue, onChange: @escaping () -> Void) {
            self.onChange = onChange
            var ctx = SCDynamicStoreContext(
                version: 0, info: Unmanaged.passUnretained(self).toOpaque(),
                retain: nil, release: nil, copyDescription: nil)
            store = SCDynamicStoreCreate(
                nil, "informantd" as CFString,
                { _, _, info in
                    guard let info = info else { return }
                    Unmanaged<NetworkWatcher>.fromOpaque(info).takeUnretainedValue().onChange()
                }, &ctx)
            guard let store = store else { return }
            let patterns = [
                "State:/Network/Global/.*", "State:/Network/Interface/.*/IPv[46]", "State:/Network/Service/.*/DNS",
            ]
            SCDynamicStoreSetNotificationKeys(store, nil, patterns as CFArray)
            SCDynamicStoreSetDispatchQueue(store, queue)
        }
    }
#endif
