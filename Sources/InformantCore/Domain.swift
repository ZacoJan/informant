/// Hostname validation and matching.
public enum Domain {
    /// Lowercases, removes a trailing dot and checks the syntax (underscores
    /// are allowed, as in real DNS). Returns nil if invalid.
    public static func normalize(_ raw: String) -> String? {
        var s = raw.lowercased()
        if s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, s.utf8.count <= 253 else { return nil }
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        for label in labels {
            guard !label.isEmpty, label.utf8.count <= 63 else { return nil }
            for u in label.utf8 {
                let ok = (u >= 0x61 && u <= 0x7a) || (u >= 0x30 && u <= 0x39) || u == 0x2d || u == 0x5f
                if !ok { return nil }
            }
            if label.first == "-" || label.last == "-" { return nil }
        }
        // A bare IP literal is not a domain.
        if IPAddress(s) != nil { return nil }
        return s
    }

    /// True if `host` equals `domain` or is a subdomain of it.
    public static func matches(host: String, domain: String) -> Bool {
        host == domain || host.hasSuffix("." + domain)
    }

    private static let multiPartSuffixes: Set<String> = [
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
        "ne.jp", "or.jp", "com.br", "com.cn", "com.hk", "com.sg", "com.tw", "co.kr", "co.in",
        "co.za", "com.mx", "com.tr", "com.ru", "com.ar", "com.ua", "co.il",
    ]

    /// Best guess at the registrable domain ("www.bbc.co.uk" gives "bbc.co.uk").
    /// A simple rule, not a full public suffix list.
    public static func registrable(_ host: String) -> String {
        let labels = host.split(separator: ".")
        guard labels.count > 2 else { return host }
        let lastTwo = labels.suffix(2).joined(separator: ".")
        let take = multiPartSuffixes.contains(lastTwo) ? 3 : 2
        return labels.suffix(take).joined(separator: ".")
    }
}

extension Domain {
    /// Names that only mean something on the local network.
    static let localNames: Set<String> = [
        "localhost", "local", "internal", "lan", "home", "intranet", "private", "corp", "arpa",
    ]

    /// Whether a list may name this domain: a public one, and more than a
    /// suffix such as "co.uk". Expects a normalized name.
    static func isListable(_ d: String) -> Bool {
        let labels = d.split(separator: ".")
        guard labels.count >= 2, let top = labels.last, !localNames.contains(String(top)) else { return false }
        guard top.hasPrefix("xn--") || (top.utf8.count >= 2 && top.utf8.allSatisfy { (0x61...0x7a).contains($0) })
        else { return false }
        return !multiPartSuffixes.contains(d)
    }

    /// The domain and each domain above it: a.b.com, b.com, com.
    static func parents(_ d: String) -> [Substring] {
        var out = [d[...]]
        while let dot = out.last!.firstIndex(of: ".") { out.append(out.last![out.last!.index(after: dot)...]) }
        return out
    }

    /// Services that much of the internet, or macOS itself, depends on.
    private static let platforms: Set<String> = [
        "apple.com", "icloud.com", "icloud-content.com", "cdn-apple.com", "apple-dns.net", "aaplimg.com",
        "mzstatic.com", "me.com", "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "gmail.com",
        "youtube.com", "ytimg.com", "googlevideo.com", "microsoft.com", "microsoftonline.com", "office.com",
        "office365.com", "live.com", "outlook.com", "hotmail.com", "windows.com", "windowsupdate.com", "sharepoint.com",
        "amazon.com", "cloudflare.com", "github.com", "githubusercontent.com", "githubassets.com", "gitlab.com",
        "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com", "whatsapp.net", "wikipedia.org", "wikimedia.org",
        "yahoo.com", "proton.me", "protonmail.com", "dropbox.com", "slack.com", "discord.com", "discordapp.com",
        "zoom.us", "mozilla.org", "mozilla.com", "letsencrypt.org", "lencr.org", "digicert.com",
    ]

    /// Places where anyone can have a name. One customer can be listed, all of them cannot.
    private static let hosting: Set<String> = [
        "github.io", "gitlab.io", "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com", "web.app",
        "firebaseapp.com", "appspot.com", "run.app", "cloudfunctions.net", "blogspot.com", "amazonaws.com",
        "cloudfront.net", "elasticbeanstalk.com", "azurewebsites.net", "azureedge.net", "azurefd.net", "cloudapp.net",
        "cloudapp.azure.com", "blob.core.windows.net", "web.core.windows.net", "trafficmanager.net", "herokuapp.com",
        "netlify.app", "vercel.app", "onrender.com", "fly.dev", "fastly.net", "fastlylb.net", "akamai.net",
        "akamaiedge.net", "akamaihd.net", "edgekey.net", "edgesuite.net", "b-cdn.net", "cdn77.org",
        "digitaloceanspaces.com", "ondigitalocean.app", "wordpress.com", "wixsite.com", "weebly.com", "myshopify.com",
        "squarespace.com", "tumblr.com", "medium.com", "duckdns.org", "ddns.net", "no-ip.org", "hopto.org", "zapto.org",
        "ngrok.io", "ngrok.app", "ngrok-free.app", "replit.app", "repl.co", "glitch.me", "myqcloud.com",
        "aliyuncs.com", "tencentscf.com", "asuscomm.com", "synology.me",
    ]
    private static let hostingAndAbove = Set(hosting.flatMap { parents($0).map(String.init) })

    /// Too many unrelated sites and apps depend on this name for a list to
    /// block it. The user still can, with a rule.
    public static func isShared(_ d: String) -> Bool {
        if hostingAndAbove.contains(d) { return true }
        // Every S3 bucket of a region: s3.eu-west-1.amazonaws.com.
        if d.hasPrefix("s3"), d.hasSuffix(".amazonaws.com") { return true }
        return parents(d).contains { platforms.contains(String($0)) }
    }
}

/// Many domains in little memory. Holds only their hashes, which start from a
/// random number each time, so nobody can craft a name that collides.
public struct DomainSet: Sendable {
    private var hashes = Set<Int>()

    public init(_ domains: [String] = []) {
        hashes.reserveCapacity(domains.count)
        for d in domains { hashes.insert(d[...].hashValue) }
    }

    public var isEmpty: Bool { hashes.isEmpty }

    /// Whether the host or a domain above it is in the set. Longer names than
    /// DNS allows would take very long to check.
    public func covers(_ host: String) -> Bool {
        !hashes.isEmpty && host.utf8.count <= 253 && Domain.parents(host).contains { hashes.contains($0.hashValue) }
    }
}
