/// Address ranges with a special meaning. They keep a bad list, or a hostile
/// network, from blocking or opening too much.
public enum SpecialRanges {
    /// Reserved ranges (RFC 6890) and multicast. List entries that overlap
    /// them are dropped.
    public static let reserved: CIDRSet = CIDRSet(
        [
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
            "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
            "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
            "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001::/23",
            "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
        ].compactMap(CIDR.init))

    /// Always allowed: loopback, link-local, multicast, broadcast.
    public static let alwaysAllowed: [CIDR] = [
        "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
        "::1/128", "fe80::/10", "ff00::/8",
    ].compactMap(CIDR.init)

    /// Private networks (LAN, CGNAT, ULA). Always allowed when
    /// `allowPrivateNetworks` is on.
    public static let privateNetworks: [CIDR] = [
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7",
    ].compactMap(CIDR.init)

    /// Too broad for a list entry or a block rule.
    public static func isTooBroad(_ c: CIDR) -> Bool {
        c.family == .v4 ? c.prefix < 8 : c.prefix < 16
    }

    /// Prefix length of the local subnet that is always allowed. The network
    /// sets the netmask, so public subnets are capped at /20 (IPv4) or /56
    /// (IPv6). A hostile Wi-Fi network cannot exempt huge ranges this way.
    public static func essentialSubnetPrefix(for ip: IPAddress, netmaskPrefix: Int) -> Int {
        let a = ip.unmapped
        let isPrivate = privateNetworks.contains { $0.contains(a) }
        let minimum: Int
        switch (a.family, isPrivate) {
        case (.v4, true): minimum = 8
        case (.v4, false): minimum = 20
        case (.v6, true): minimum = 48
        case (.v6, false): minimum = 56
        }
        return min(max(netmaskPrefix, minimum), a.family.bitWidth)
    }
}
