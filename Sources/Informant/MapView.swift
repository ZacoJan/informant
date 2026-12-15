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
                    Circle().fill(Color.blue).frame(width: 8, height: 8); Text("allowed").font(.caption)
                }
                HStack(spacing: 4) {
                    Circle().fill(Color.red).frame(width: 8, height: 8); Text("blocked").font(.caption)
                }
                HStack(spacing: 4) {
                    Rectangle().fill(Color.red.opacity(0.35)).frame(width: 12, height: 8);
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
            let b = bounds.insetBy(dx: 8, dy: 8)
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

            NSColor.windowBackgroundColor.setFill()
            bounds.fill()
            let land = NSColor.tertiaryLabelColor.withAlphaComponent(0.25).cgColor
            let border = NSColor.separatorColor.cgColor
            for (code, path) in paths {
                ctx.addPath(path)
                let fill: CGColor
                if blocked.contains(code) {
                    fill = NSColor.systemRed.withAlphaComponent(0.35).cgColor
                } else if code == selected {
                    fill = NSColor.controlAccentColor.withAlphaComponent(0.35).cgColor
                } else {
                    fill = land
                }
                ctx.setFillColor(fill)
                ctx.setStrokeColor(border)
                ctx.setLineWidth(0.5)
                ctx.drawPath(using: .fillStroke)
            }

            let maxCount = max(1, counts.values.map { $0.allowed + $0.blocked }.max() ?? 1)
            for (code, c) in counts {
                guard let country = map.country(code) else { continue }
                let p = point(lon: country.labelLon, lat: country.labelLat, in: r)
                let total = c.allowed + c.blocked
                let radius = 3 + 12 * sqrt(CGFloat(total) / CGFloat(maxCount))
                let color = c.blocked > 0 && c.allowed == 0 ? NSColor.systemRed : NSColor.systemBlue
                ctx.setFillColor(color.withAlphaComponent(0.55).cgColor)
                ctx.fillEllipse(in: CGRect(x: p.x - radius, y: p.y - radius, width: radius * 2, height: radius * 2))
                if c.blocked > 0 && c.allowed > 0 {
                    ctx.setStrokeColor(NSColor.systemRed.cgColor)
                    ctx.setLineWidth(2)
                    ctx.strokeEllipse(
                        in: CGRect(x: p.x - radius, y: p.y - radius, width: radius * 2, height: radius * 2))
                }
            }
        }

        override func mouseDown(with event: NSEvent) {
            let p = convert(event.locationInWindow, from: nil)
            let hit = paths.first { $0.value.contains(p) }?.key
            onSelect?(hit)
        }
    }
#endif
