/// A rule offered when right-clicking a connection. The title always says
/// whether it is for every app or for one.
public struct RuleChoice: Hashable, Identifiable, Sendable {
    public var title: String
    public var action: RuleAction
    public var target: RuleTarget
    /// Nil means every app.
    public var app: AppInfo?

    public var id: String { title }

    /// The rule to add. One for every app names no app, or separate approvals
    /// would narrow it to that app.
    public var rule: Rule {
        Rule(
            action: action, target: target, appIdentity: app?.identity, appName: app?.displayName, appOnly: app != nil)
    }

    public static func everyApp(_ e: FlowEvent) -> [RuleChoice] {
        let ip = RuleTarget.network(CIDR(host: e.remote))
        guard let host = e.hostname else {
            return [
                RuleChoice(title: "Block \(e.remote) for every app", action: .block, target: ip),
                RuleChoice(title: "Allow \(e.remote) for every app", action: .allow, target: ip),
            ]
        }
        return [
            RuleChoice(title: "Block \(host) for every app", action: .block, target: .domain(host)),
            RuleChoice(title: "Block only its address \(e.remote) for every app", action: .block, target: ip),
            RuleChoice(title: "Allow \(host) for every app", action: .allow, target: .domain(host)),
        ]
    }

    public static func thisApp(_ e: FlowEvent) -> [RuleChoice] {
        let name = e.app.displayName
        let place = e.hostname ?? e.remote.description
        let target = e.hostname.map { RuleTarget.domain($0) } ?? .network(CIDR(host: e.remote))
        return [
            RuleChoice(title: "Block \(place) for \(name) only", action: .block, target: target, app: e.app),
            RuleChoice(title: "Allow \(place) for \(name) only", action: .allow, target: target, app: e.app),
            RuleChoice(title: "Block everything from \(name)", action: .block, target: .any, app: e.app),
            RuleChoice(title: "Allow everything from \(name)", action: .allow, target: .any, app: e.app),
        ]
    }
}
