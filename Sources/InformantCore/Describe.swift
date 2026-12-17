import Foundation

/// Plain-language descriptions of addresses, ranges and rules for the UI.
extension CIDR {
    /// The last address in the range.
    public var lastAddress: IPAddress { IPAddress(family: family, value: last) }

    /// True for a single address.
    public var isHost: Bool { prefix == family.bitWidth }

    /// "1.2.3.0 – 1.2.3.255", or the address alone for a single host.
    public var rangeText: String {
        isHost ? network.description : "\(network) – \(lastAddress)"
    }

    /// "256 addresses", "65,536 addresses", or "a whole IPv6 network" for big IPv6 ranges.
    public var sizeText: String {
        let hostBits = family.bitWidth - prefix
        if hostBits == 0 { return "1 address" }
        if hostBits > 40 { return family == .v6 ? "a whole IPv6 network" : "a very large range" }
        let n = 1 << hostBits
        let f = NumberFormatter()
        f.numberStyle = .decimal
        f.locale = Locale(identifier: "en_US")
        return "\(f.string(from: NSNumber(value: n)) ?? String(n)) addresses"
    }
}

extension RuleTarget {
    /// A short title and a detail line, written for non-technical users.
    public var friendly: (title: String, detail: String) {
        switch self {
        case .domain(let d):
            return (d, "This website and its subdomains, on every server it uses")
        case .network(let c) where c.isHost:
            return (c.network.description, "This address only")
        case .network(let c):
            return (c.rangeText, "\(c.sizeText) · \(c.description)")
        case .any:
            return ("Everything", "Every connection without a more specific rule")
        }
    }
}

/// One entry of a prompt's "Applies to" menu.
public struct PromptChoice: Hashable, Sendable {
    public let scope: PromptScope
    public let title: String
    public let detail: String
    public let blockOnly: Bool
}

extension PromptRequest {
    /// The "Applies to" options, broadest last. Duplicates are left out: when
    /// the hostname already is the registrable domain, "domain" is not offered.
    public func choices(countryName: String?) -> [PromptChoice] {
        var out = [PromptChoice]()
        let ip = remote.unmapped
        if let host = hostname {
            let domain = Domain.registrable(host)
            if host == domain {
                out.append(
                    PromptChoice(
                        scope: .host, title: "\(host) and its subdomains",
                        detail: "Every server this website uses, now and later.", blockOnly: false))
            } else {
                out.append(
                    PromptChoice(
                        scope: .host, title: "This website: \(host)",
                        detail: "Every server this website uses, now and later.", blockOnly: false))
                out.append(
                    PromptChoice(
                        scope: .domain, title: "All of \(domain)",
                        detail: "\(host) and every other address ending in .\(domain).", blockOnly: false))
            }
        }
        out.append(
            PromptChoice(
                scope: .ip, title: "Only this address: \(ip)",
                detail: hostname == nil
                    ? "Just this one server."
                    : "Just this one server. The website may use others too.",
                blockOnly: false))
        for scope in [PromptScope.nearby, .wide] {
            guard case .network(let c)? = target(for: scope) else { continue }
            let title = scope == .nearby ? "Nearby addresses" : "Wider network"
            let note =
                scope == .nearby
                ? "Usually servers of the same company."
                : "May include other companies' servers."
            out.append(
                PromptChoice(
                    scope: scope, title: "\(title): \(c.rangeText)",
                    detail: "\(c.sizeText) (\(c.description)). \(note)", blockOnly: false))
        }
        if let code = country {
            out.append(
                PromptChoice(
                    scope: .country, title: "All of \(countryName ?? code)",
                    detail: "Every address in this country. Blocking only.", blockOnly: true))
        }
        out.append(
            PromptChoice(
                scope: .everything, title: "Everything \(app.displayName) connects to",
                detail: "Only affects \(app.displayName). Rules for specific destinations still apply.",
                blockOnly: false))
        return out
    }
}
