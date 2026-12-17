#if os(macOS)
    import InformantCore
    import SwiftUI

    /// The right-click menu of a connection.
    struct ConnectionMenu: View {
        let client: DaemonClient
        let flow: FlowEvent

        var body: some View {
            Text("Every app on this Mac")
            choices(RuleChoice.everyApp(flow))
            Divider()
            Text("Only \(flow.app.displayName)")
            choices(RuleChoice.thisApp(flow))
        }

        private func choices(_ list: [RuleChoice]) -> some View {
            ForEach(list) { c in Button(c.title) { client.send(.addRule(c.rule)) } }
        }
    }

    /// Marks a connection to a server on a threat list.
    struct ThreatFlag: View {
        @ObservedObject var client: DaemonClient
        let flow: FlowEvent

        var body: some View {
            if let id = flow.verdict.threatList {
                let name = client.config.settings.listNames[id] ?? id
                Image(systemName: "flag.fill").foregroundColor(.orange)
                    .help(
                        "On the threat list \"\(name)\""
                            + (flow.verdict.allowed ? ", which did not stop it." : "."))
            }
        }
    }

    /// Recent connections beside the map, in the same colours.
    struct MapConnections: View {
        @ObservedObject var client: DaemonClient
        let colors: MapColors
        let geo: GeoNames
        let close: () -> Void
        private let limit = 300

        var body: some View {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Recent connections").font(.headline)
                    Spacer()
                    Button("Close", action: close).controlSize(.small)
                }
                Text(
                    "Green was approved, red was blocked, blue was not asked about. The arrow shows the direction. Right-click one to block or allow it."
                )
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                if client.flows.isEmpty { Text("Nothing yet.").foregroundColor(.secondary) }
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(client.flows.prefix(limit)) { row($0) }
                    }
                }
            }
            .padding(8)
        }

        private func row(_ e: FlowEvent) -> some View {
            // Local connections are not on the map, so they have no colour.
            let arrow = colors.arrow(of: e)?.color ?? .secondary
            let tint = e.country == nil && e.verdict.allowed ? .secondary : MapColors.color(e.verdict.decision).color
            return HStack(alignment: .top, spacing: 8) {
                Image(systemName: symbol(e)).foregroundColor(arrow).help(meaning(e))
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        Text(e.app.displayName).bold().lineLimit(1)
                        ThreatFlag(client: client, flow: e)
                        Spacer()
                        Text(place(e)).font(.caption).lineLimit(1).help(place(e))
                    }
                    Text(e.hostname ?? e.remote.description).lineLimit(1).truncationMode(.middle)
                    Text(verbatim: details(e)).font(.caption).foregroundColor(.secondary).lineLimit(1)
                }
            }
            .padding(6)
            .background(tint.opacity(0.14)).cornerRadius(6)
            .contentShape(Rectangle())
            .contextMenu { ConnectionMenu(client: client, flow: e) }
        }

        private func place(_ e: FlowEvent) -> String {
            guard let code = e.country else { return "Local or unknown" }
            let town = geo.place(of: e).map { $0.town.isEmpty ? $0.state : $0.town } ?? ""
            return town.isEmpty ? geo.name(code) : "\(town), \(geo.name(code))"
        }

        private func symbol(_ e: FlowEvent) -> String {
            guard e.verdict.allowed else { return "xmark.circle.fill" }
            return e.mainDirection == .inbound ? "arrow.down.circle.fill" : "arrow.up.circle.fill"
        }

        private func meaning(_ e: FlowEvent) -> String {
            guard e.verdict.allowed else { return "Blocked" }
            return e.mainDirection == .inbound ? "Mostly data to you" : "Mostly data from you"
        }

        private func details(_ e: FlowEvent) -> String {
            let address = "\(e.remote.description):\(e.remotePort) \(e.proto.rawValue.uppercased())"
            guard e.verdict.allowed else { return "Blocked · \(address)" }
            return "↓ \(StatsFormat.bytes(e.bytesIn))  ↑ \(StatsFormat.bytes(e.bytesOut)) · \(address)"
        }
    }
#endif
