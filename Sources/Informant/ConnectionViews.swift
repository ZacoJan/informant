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

    /// Recent connections beside the map, tinted with their colour on it.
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
                Text("Tinted with their colour on the map. Right-click one to block or allow it.")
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
            let color = colors.color(of: e)?.color ?? .secondary
            return HStack(alignment: .top, spacing: 8) {
                Image(systemName: symbol(e)).foregroundColor(color).help(meaning(e))
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        Text(e.app.displayName).bold().lineLimit(1)
                        Spacer()
                        Text(e.country.map { geo.name($0) } ?? "Local or unknown").font(.caption).lineLimit(1)
                    }
                    Text(e.hostname ?? e.remote.description).lineLimit(1).truncationMode(.middle)
                    Text(verbatim: details(e)).font(.caption).foregroundColor(.secondary).lineLimit(1)
                }
            }
            .padding(6)
            .background(color.opacity(0.14)).cornerRadius(6)
            .contentShape(Rectangle())
            .contextMenu { ConnectionMenu(client: client, flow: e) }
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
