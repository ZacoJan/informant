#if os(macOS)
    import AppKit
    import Combine
    import InformantCore
    import SwiftUI
    import WorldMap

    struct MapTab: View {
        @ObservedObject var client: DaemonClient
        let geo: GeoNames
        @State private var hours: Double = 1
        @State private var counts: [String: (allowed: Int, blocked: Int)] = [:]
        @State private var selected: String?
        private let refresh = Timer.publish(every: 5, on: .main, in: .common).autoconnect()

        init(client: DaemonClient, geo: GeoNames, initialSelection: String? = nil) {
            self.client = client
            self.geo = geo
            _selected = State(initialValue: initialSelection)
        }

        var body: some View {
            HStack(spacing: 0) {
                VStack(alignment: .leading) {
                    HStack {
                        Picker("Window", selection: $hours) {
                            Text("Last hour").tag(1.0)
                            Text("24 hours").tag(24.0)
                            Text("7 days").tag(168.0)
                        }.frame(width: 220)
                        Spacer()
                        Legend()
                    }
                    WorldMapRepresentable(
                        map: geo.map, counts: counts,
                        blocked: Set(client.config.settings.blockedCountries),
                        selected: selected
                    ) { selected = $0 }
                    Text(
                        "Dots mark the destination's country, sized by number of connections. Through a VPN, traffic actually exits at the VPN server."
                    )
                    .font(.caption).foregroundColor(.secondary)
                }
                .padding(8)
                Divider()
                CountryDetail(client: client, geo: geo, code: selected).frame(width: 260)
            }
            .onAppear(perform: load)
            .onChange(of: hours) { _ in load() }
            .onReceive(refresh) { _ in load() }
        }

        private func load() {
            client.history.countryCounts(hours: hours) { counts = $0 }
        }
    }

    private struct Legend: View {
        var body: some View {
            HStack(spacing: 12) {
                HStack(spacing: 4) {
                    Circle().fill(Color.blue.opacity(0.85)).frame(width: 8, height: 8); Text("allowed").font(.caption)
                }
                HStack(spacing: 4) {
                    Circle().fill(Color.red).frame(width: 8, height: 8); Text("blocked").font(.caption)
                }
                HStack(spacing: 4) {
                    Rectangle().fill(Color.red.opacity(0.28)).frame(width: 12, height: 8);
                    Text("blocked country").font(.caption)
                }
            }
        }
    }

    private struct CountryDetail: View {
        @ObservedObject var client: DaemonClient
        let geo: GeoNames
        let code: String?

        var body: some View {
            VStack(alignment: .leading, spacing: 8) {
                if let code = code {
                    Text(geo.name(code)).font(.title3)
                    let flows = client.flows.filter { $0.country == code }
                    let byApp = Dictionary(grouping: flows, by: { $0.app.displayName }).sorted {
                        $0.value.count > $1.value.count
                    }
                    Text("\(flows.count) recent connections").font(.caption).foregroundColor(.secondary)
                    let blocked = client.config.settings.blockedCountries.contains(code)
                    Button(blocked ? "Unblock \(code)" : "Block all of \(code)") {
                        client.update { s in
                            if blocked {
                                s.blockedCountries.removeAll { $0 == code }
                            } else {
                                s.blockedCountries.append(code)
                            }
                        }
                    }
                    List(byApp, id: \.key) { entry in
                        VStack(alignment: .leading) {
                            Text("\(entry.key) (\(entry.value.count))").font(.headline)
                            ForEach(
                                Array(Set(entry.value.map { $0.hostname ?? $0.remote.description })).sorted().prefix(6),
                                id: \.self
                            ) {
                                Text($0).font(.caption).lineLimit(1)
                            }
                        }
                    }
                } else {
                    Text("Click a country to see which apps talk to it.").foregroundColor(.secondary)
                    Spacer()
                }
            }
            .padding(8)
        }
    }

    struct WorldMapRepresentable: NSViewRepresentable {
        let map: WorldMap?
        let counts: [String: (allowed: Int, blocked: Int)]
        let blocked: Set<String>
        let selected: String?
        let onSelect: (String?) -> Void

        func makeNSView(context: Context) -> WorldMapNSView {
            let v = WorldMapNSView()
            v.map = map
            return v
        }

        func updateNSView(_ v: WorldMapNSView, context: Context) {
            v.counts = counts
            v.blocked = blocked
            v.selected = selected
            v.onSelect = onSelect
            v.needsDisplay = true
        }
    }

    /// Map drawn with Core Graphics, since SwiftUI Canvas needs macOS 12.
    final class WorldMapNSView: NSView {
        var map: WorldMap? { didSet { paths = [:] } }
        var counts: [String: (allowed: Int, blocked: Int)] = [:]
        var blocked: Set<String> = []
        var selected: String?
        var onSelect: ((String?) -> Void)?
        private var paths: [String: CGPath] = [:]
        private var pathsSize: CGSize = .zero

        override var isFlipped: Bool { true }

        private func mapRect() -> CGRect {
            let inset: CGFloat = bounds.width > 400 ? 8 : 2
            let b = bounds.insetBy(dx: inset, dy: inset)
            var w = b.width, h = w / CGFloat(Robinson.aspect)
            if h > b.height { h = b.height; w = h * CGFloat(Robinson.aspect) }
            return CGRect(x: b.midX - w / 2, y: b.midY - h / 2, width: w, height: h)
        }

        private func point(lon: Double, lat: Double, in r: CGRect) -> CGPoint {
            let p = Robinson.project(lon: lon, lat: lat)
            return CGPoint(x: r.minX + CGFloat(p.x) * r.width, y: r.minY + CGFloat(p.y) * r.height)
        }

        private func buildPaths(_ r: CGRect) {
            guard let map = map else { return }
            paths = [:]
            for c in map.countries {
                let path = CGMutablePath()
                for ring in c.rings where ring.count > 2 {
                    path.move(to: point(lon: ring[0].0, lat: ring[0].1, in: r))
                    for p in ring.dropFirst() { path.addLine(to: point(lon: p.0, lat: p.1, in: r)) }
                    path.closeSubpath()
                }
                paths[c.code] = path
            }
            pathsSize = bounds.size
        }

        override func draw(_ dirtyRect: NSRect) {
            guard let ctx = NSGraphicsContext.current?.cgContext, let map = map else { return }
            let r = mapRect()
            if pathsSize != bounds.size || paths.isEmpty { buildPaths(r) }

            WorldMapNSView.ocean.setFill()
            bounds.fill()
            for (code, path) in paths {
                ctx.addPath(path)
                let fill: NSColor
                if blocked.contains(code) {
                    fill = NSColor.systemRed.withAlphaComponent(0.28)
                } else if code == selected {
                    fill = NSColor.controlAccentColor.withAlphaComponent(0.28)
                } else {
                    fill = WorldMapNSView.land
                }
                ctx.setFillColor(fill.cgColor)
                ctx.setStrokeColor(WorldMapNSView.border.cgColor)
                ctx.setLineWidth(r.width > 400 ? 0.6 : 0.3)
                ctx.drawPath(using: .fillStroke)
            }

            // Dots scale with the map, so the small menu-bar map stays readable.
            let scale = min(1, max(0.35, r.width / 760))
            let maxCount = max(1, counts.values.map { $0.allowed + $0.blocked }.max() ?? 1)
            let sorted = counts.sorted { $0.value.allowed + $0.value.blocked > $1.value.allowed + $1.value.blocked }
            for (code, c) in sorted {
                guard let country = map.country(code) else { continue }
                let p = point(lon: country.labelLon, lat: country.labelLat, in: r)
                let total = c.allowed + c.blocked
                let radius = (3.5 + 11 * sqrt(CGFloat(total) / CGFloat(maxCount))) * scale
                let dot = CGRect(x: p.x - radius, y: p.y - radius, width: radius * 2, height: radius * 2)
                let color = c.blocked > 0 && c.allowed == 0 ? NSColor.systemRed : NSColor.systemBlue
                ctx.setFillColor(color.withAlphaComponent(0.85).cgColor)
                ctx.fillEllipse(in: dot)
                ctx.setStrokeColor(
                    c.blocked > 0 && c.allowed > 0 ? NSColor.systemRed.cgColor : WorldMapNSView.ocean.cgColor)
                ctx.setLineWidth(c.blocked > 0 && c.allowed > 0 ? 2 * scale + 0.5 : 1)
                ctx.strokeEllipse(in: dot)
            }
        }

        // Light land on a pale background, so the coloured dots stand out.
        static let ocean = NSColor(name: nil) { a in
            a.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
                ? NSColor(calibratedWhite: 0.13, alpha: 1)
                : NSColor(calibratedRed: 0.97, green: 0.98, blue: 0.99, alpha: 1)
        }
        static let land = NSColor(name: nil) { a in
            a.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
                ? NSColor(calibratedWhite: 0.27, alpha: 1)
                : NSColor(calibratedRed: 0.88, green: 0.9, blue: 0.92, alpha: 1)
        }
        static let border = NSColor(name: nil) { a in
            a.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
                ? NSColor(calibratedWhite: 0.2, alpha: 1) : NSColor.white
        }

        /// Called instead of country selection when set (the menu-bar map).
        var onClick: (() -> Void)?

        override func mouseDown(with event: NSEvent) {
            if let click = onClick { return click() }
            let p = convert(event.locationInWindow, from: nil)
            let hit = paths.first { $0.value.contains(p) }?.key
            onSelect?(hit)
        }
    }
#endif
