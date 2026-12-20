#if os(macOS)
    import Combine
    import InformantCore
    import SwiftUI
    import WorldMap

    /// Opens from the menu-bar icon: the live map, with the connections beside
    /// it when wanted. Clicking the map opens the window.
    struct MapPopover: View {
        @ObservedObject var client: DaemonClient
        @ObservedObject var prefs: Preferences
        let geo: GeoNames
        let openMap: () -> Void
        let showOptions: () -> Void
        @ViewState private var counts: [MapPlace: DecisionCounts] = [:]
        private let refresh = Timer.publish(every: 5, on: .main, in: .common).autoconnect()

        private static let mapWidth: CGFloat = 640
        private static let listWidth: CGFloat = 320

        /// The list is added at the side, so the map keeps its size.
        static func size(connections: Bool) -> NSSize {
            NSSize(width: mapWidth + (connections ? listWidth : 0), height: 430)
        }

        var body: some View {
            let size = MapPopover.size(connections: prefs.popoverConnections)
            HStack(spacing: 0) {
                VStack(spacing: 8) {
                    HStack(spacing: 8) {
                        Image(nsImage: HatIcon.image(width: 24))
                        Text(client.connected ? "Informant is running" : "Informant: daemon not connected").bold()
                        Spacer()
                        Text(detail).foregroundColor(.secondary).lineLimit(1).help(detail)
                    }
                    WorldMapRepresentable(
                        map: geo.map, counts: counts,
                        blocked: Set(client.config.settings.blockedCountries), fill: CountryFill(client.config),
                        selected: nil, colors: prefs.mapColors,
                        home: prefs.home(geo), client: client, geo: geo, alwaysVisible: true
                    ) { _ in openMap() }
                    .cornerRadius(6)
                    Legend(colors: prefs.mapColors, minimum: 130).font(.callout)
                    HStack {
                        Button(action: showOptions) { label("Options", "chevron.right") }
                        Spacer()
                        Text("Last hour. Click the map to open it in full.")
                            .font(.caption).foregroundColor(.secondary)
                        Spacer()
                        Button(action: { prefs.popoverConnections.toggle() }) {
                            label("Connections", prefs.popoverConnections ? "chevron.left" : "chevron.right")
                        }
                    }
                }
                .padding(10)
                .frame(width: MapPopover.mapWidth)
                if prefs.popoverConnections {
                    MapConnections(client: client, colors: prefs.mapColors, geo: geo) {
                        prefs.popoverConnections = false
                    }
                    .frame(width: MapPopover.listWidth)
                }
            }
            .frame(width: size.width, height: size.height)
            .onAppear(perform: load)
            .onReceive(refresh) { _ in load() }
        }

        private func label(_ title: String, _ symbol: String) -> some View {
            HStack(spacing: 4) {
                Text(title)
                Image(systemName: symbol)
            }
        }

        private var detail: String {
            let c = client.config
            var parts = [String]()
            if let err = client.status?.pfError { parts.append("⚠︎ " + err) }
            if c.panic {
                parts.append("Promiscuous mode: filtering is off")
            } else if c.paranoid {
                parts.append("Paranoid mode: everything is blocked")
            } else {
                parts.append(c.settings.mode == .ask ? "Asking" : "Monitoring only")
            }
            let blocked = counts.values.reduce(0) { $0 + $1.blocked }
            let total = counts.values.reduce(0) { $0 + $1.total }
            parts.append("Last hour: \(total) connections, \(blocked) blocked")
            return parts.joined(separator: " · ")
        }

        private func load() {
            client.history.placeCounts(hours: 1, geo: geo) { counts = $0 }
        }
    }
#endif
