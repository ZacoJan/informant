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
            "::/96", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23",
            "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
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

    /// Large blocks of companies that much of the internet runs on. Lists may name
    /// single servers in there, but not whole ranges.
    static let sharedNetworks = CIDRSet(
        [
            // Apple
            "17.0.0.0/8", "2620:149::/32", "2403:300::/32",
            // Cloudflare
            "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.158.0.0/15", "198.41.128.0/17", "173.245.48.0/20",
            "188.114.96.0/20", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "1.1.1.0/24", "1.0.0.0/24",
            "2606:4700::/32", "2a06:98c0::/29", "2803:f800::/32", "2400:cb00::/32",
            // Google
            "8.8.8.0/24", "8.8.4.0/24", "64.233.160.0/19", "74.125.0.0/16", "108.177.0.0/17", "142.250.0.0/15",
            "172.217.0.0/16", "172.253.0.0/16", "173.194.0.0/16", "209.85.128.0/17", "216.58.192.0/19",
            "2001:4860::/32", "2607:f8b0::/32", "2a00:1450::/32", "2404:6800::/32",
            // GitHub
            "140.82.112.0/20", "143.55.64.0/20", "185.199.108.0/22", "192.30.252.0/22", "2606:50c0::/32",
            "2a0a:a440::/29",
            // Fastly
            "151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/17", "2a04:4e40::/32", "2a04:4e42::/32",
            // Akamai
            "2.16.0.0/13", "23.0.0.0/12", "23.32.0.0/11", "23.64.0.0/14", "104.64.0.0/10", "184.24.0.0/13",
            "2600:1400::/24", "2a02:26f0::/29",
            // Meta
            "31.13.24.0/21", "31.13.64.0/18", "157.240.0.0/16", "129.134.0.0/16", "179.60.192.0/22", "2a03:2880::/32",
            // Amazon
            "3.0.0.0/8", "52.0.0.0/8", "54.0.0.0/8",
            "13.32.0.0/15", "13.224.0.0/14", "18.64.0.0/14", "52.84.0.0/15", "54.230.0.0/16", "54.239.128.0/18",
            "99.84.0.0/16", "143.204.0.0/16", "205.251.192.0/19", "2600:9000::/28",
            // Microsoft
            "13.64.0.0/11", "13.104.0.0/14", "20.0.0.0/8", "40.64.0.0/10", "52.96.0.0/12", "204.79.197.0/24",
            "2603:1000::/24", "2620:1ec::/36",
        ].compactMap(CIDR.init))

    /// Too broad for a list entry or a block rule.
    public static func isTooBroad(_ c: CIDR) -> Bool {
        c.family == .v4 ? c.prefix < 8 : c.prefix < 16
    }

    /// Prefix length of the local subnet that is always allowed. The network
    /// sets the netmask, so public subnets are capped at /20 (IPv4) or /56
    /// (IPv6), and private ones at the private range they are in. A hostile Wi-Fi network cannot exempt huge ranges this way.
    public static func essentialSubnetPrefix(for ip: IPAddress, netmaskPrefix: Int) -> Int {
        let a = ip.unmapped
        let range = privateNetworks.first { $0.contains(a) }
        let minimum: Int
        switch (a.family, range) {
        case (.v4, let r?): minimum = r.prefix
        case (.v4, nil): minimum = 20
        case (.v6, _?): minimum = 48
        case (.v6, nil): minimum = 56
        }
        return min(max(netmaskPrefix, minimum), a.family.bitWidth)
    }
}
