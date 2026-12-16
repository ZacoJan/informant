#if os(macOS)
    import AppKit
    import Combine
    import InformantCore
    import SwiftUI
    import WorldMap

    struct MapTab: View {
        /// What is open beside the map. The live connections, unless closed.
        enum Panel { case connections, options }

        @ObservedObject var client: DaemonClient
        @ObservedObject var prefs: Preferences
        let geo: GeoNames
        @ViewState private var hours: Double = 1
        @ViewState private var counts: [String: (allowed: Int, blocked: Int)] = [:]
        @ViewState private var selected: String?
        @ViewState private var panel: Panel?
        private let refresh = Timer.publish(every: 5, on: .main, in: .common).autoconnect()

        init(
            client: DaemonClient, prefs: Preferences, geo: GeoNames, initialSelection: String? = nil,
            initialPanel: Panel? = .connections
        ) {
            self.client = client
            self.prefs = prefs
            self.geo = geo
            _selected = ViewState(initialValue: initialSelection)
            _panel = ViewState(initialValue: initialPanel)
        }

        var body: some View {
            VStack(spacing: 0) {
                HStack {
                    Picker("Window", selection: $hours) {
                        Text("Last hour").tag(1.0)
                        Text("24 hours").tag(24.0)
                        Text("7 days").tag(168.0)
                    }.frame(width: 220)
                    Spacer()
                    Toggle("Live traffic", isOn: $prefs.liveTraffic)
                    panelButton("Connections", .connections)
                    panelButton("Map settings", .options)
                }
                .padding(8)
                HStack(spacing: 0) {
                    VStack(alignment: .leading) {
                        WorldMapRepresentable(
                            map: geo.map, counts: counts,
                            blocked: Set(client.config.settings.blockedCountries),
                            selected: selected, colors: prefs.mapColors, live: prefs.liveTraffic,
                            home: prefs.home(geo), client: client
                        ) { selected = $0 }
                        Legend(colors: prefs.mapColors, live: prefs.liveTraffic)
                        Text(
                            "Click a country to see which apps talk to it. Dots mark the destination's country, sized by number of connections. Arrows show data moving right now: the thicker, the more. Through a VPN, traffic actually exits at the VPN server."
                        )
                        .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(8)
                    if let code = selected {
                        Divider()
                        CountryDetail(client: client, prefs: prefs, geo: geo, code: code) { selected = nil }
                            .frame(width: 260)
                    } else if panel == .connections {
                        Divider()
                        MapConnections(client: client, colors: prefs.mapColors, geo: geo) { panel = nil }
                            .frame(width: 320)
                    } else if panel == .options {
                        Divider()
                        MapOptions(prefs: prefs, geo: geo) { panel = nil }.frame(width: 260)
                    }
                }
            }
            .onAppear(perform: load)
            .onChange(of: hours) { _ in load() }
            .onReceive(refresh) { _ in load() }
        }

        /// Opens a panel beside the map, or closes it again.
        private func panelButton(_ title: String, _ p: Panel) -> some View {
            let open = panel == p && selected == nil
            return Button(action: {
                panel = open ? nil : p
                selected = nil
            }) {
                HStack(spacing: 4) {
                    Text(title)
                    Image(systemName: open ? "chevron.right" : "chevron.left")
                }
            }
            .help(open ? "Hide" : "Show beside the map")
        }

        private func load() {
            client.history.countryCounts(hours: hours) { counts = $0 }
        }
    }

    private struct Legend: View {
        let colors: MapColors
        let live: Bool

        var body: some View {
            // Fills the width of the map and wraps when there is no room.
            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 170), alignment: .leading)], alignment: .leading, spacing: 8
            ) {
                item("circle.fill", .blue, "allowed")
                item("xmark.circle.fill", .red, "blocked")
                item("rectangle.fill", Color.red.opacity(0.28), "blocked country")
                if live {
                    if colors.mode == .direction {
                        item("arrow.right", colors.outbound.color, "from you")
                        item("arrow.right", colors.inbound.color, "to you")
                    } else {
                        item("arrow.right", .secondary, "coloured by country")
                    }
                }
            }
            .font(.title3).padding(.vertical, 4)
        }

        private func item(_ symbol: String, _ color: Color, _ label: String) -> some View {
            HStack(spacing: 8) {
                Image(systemName: symbol).foregroundColor(color)
                Text(label)
            }
        }
    }

    /// Colours and location.
    private struct MapOptions: View {
        @ObservedObject var prefs: Preferences
        let geo: GeoNames
        let close: () -> Void

        var body: some View {
            let colors = prefs.mapColors
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("Traffic colours").font(.headline)
                        Spacer()
                        Button("Close", action: close).controlSize(.small)
                    }
                    Picker("Colour by", selection: $prefs.mapColors.mode) {
                        Text("Direction").tag(MapColors.Mode.direction)
                        Text("Country").tag(MapColors.Mode.country)
                    }
                    .pickerStyle(SegmentedPickerStyle()).labelsHidden()
                    if colors.mode == .country {
                        ForEach(colors.countries.keys.sorted { geo.name($0) < geo.name($1) }, id: \.self) { code in
                            CountryColorRow(prefs: prefs, name: geo.name(code), code: code)
                        }
                        Picker("Add", selection: Binding<String>(get: { "" }, set: add)) {
                            Text("Choose a country").tag("")
                            ForEach(geo.allCodes.filter { colors.countries[$0] == nil }, id: \.self) {
                                Text(geo.name($0)).tag($0)
                            }
                        }
                        Text("All other countries").font(.caption).foregroundColor(.secondary)
                    }
                    ColorWell(title: "From you (outbound)", color: colors.outbound) { prefs.mapColors.outbound = $0 }
                    ColorWell(title: "To you (inbound)", color: colors.inbound) { prefs.mapColors.inbound = $0 }
                    Button("Reset colours") {
                        var c = MapColors()
                        c.mode = colors.mode
                        prefs.mapColors = c
                    }
                    Divider()
                    location
                }
                .padding(8)
            }
        }

        @ViewBuilder private var location: some View {
            Text("Your location").font(.headline)
            Picker("Your location", selection: $prefs.homeCountry) {
                Text("Automatic").tag(String?.none)
                ForEach(geo.allCodes, id: \.self) { Text(geo.name($0)).tag(Optional($0)) }
            }
            .labelsHidden()
            Text(
                prefs.home(geo) == nil
                    ? "Choose your country to see live traffic."
                    : "Where arrows start. Automatic uses your Mac's time zone; nothing is looked up online."
            )
            .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
        }

        private func add(_ code: String) {
            guard !code.isEmpty else { return }
            prefs.mapColors.set(prefs.mapColors.outbound, .outbound, country: code)
        }
    }

    /// A country's two colours: traffic going there, and coming from there.
    private struct CountryColorRow: View {
        @ObservedObject var prefs: Preferences
        let name: String
        let code: String

        var body: some View {
            let c = prefs.mapColors.countries[code]
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(name).lineLimit(1)
                    Spacer()
                    if c != nil {
                        Button("Remove") { prefs.mapColors.countries[code] = nil }.controlSize(.small)
                    }
                }
                HStack {
                    ColorWell(title: "Going to", color: c?.to ?? prefs.mapColors.outbound) {
                        prefs.mapColors.set($0, .outbound, country: code)
                    }
                    ColorWell(title: "Coming from", color: c?.source ?? prefs.mapColors.inbound) {
                        prefs.mapColors.set($0, .inbound, country: code)
                    }
                }
                .font(.caption)
            }
        }
    }

    private struct CountryDetail: View {
        @ObservedObject var client: DaemonClient
        @ObservedObject var prefs: Preferences
        let geo: GeoNames
        let code: String
        let close: () -> Void

        var body: some View {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(geo.name(code)).font(.title3)
                    Spacer()
                    Button("Close", action: close).controlSize(.small)
                }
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
                Divider()
                CountryColorRow(prefs: prefs, name: "Traffic colours", code: code)
                Divider()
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
            }
            .padding(8)
        }
    }

    struct WorldMapRepresentable: NSViewRepresentable {
        let map: WorldMap?
        let counts: [String: (allowed: Int, blocked: Int)]
        let blocked: Set<String>
        let selected: String?
        let colors: MapColors
        let live: Bool
        let home: (lon: Double, lat: Double)?
        let client: DaemonClient
        var alwaysVisible = false
        let onSelect: (String?) -> Void

        func makeNSView(context: Context) -> WorldMapNSView {
            let v = WorldMapNSView()
            v.map = map
            v.wantsLayer = true
            v.addTraffic(from: client)
            v.overlay?.alwaysVisible = alwaysVisible
            return v
        }

        func updateNSView(_ v: WorldMapNSView, context: Context) {
            v.onSelect = onSelect
            // This runs for every new connection. Redraw only for a visible change.
            if v.blocked != blocked || v.selected != selected || v.colors != colors
                || !v.counts.elementsEqual(counts, by: { $0.key == $1.key && $0.value == $1.value })
            {
                v.counts = counts
                v.blocked = blocked
                v.selected = selected
                v.colors = colors
                v.needsDisplay = true
                v.overlay?.needsDisplay = true
            }
            v.overlay?.colors = colors
            if v.overlay?.home?.lon != home?.lon || v.overlay?.home?.lat != home?.lat {
                v.overlay?.home = home
                v.overlay?.needsDisplay = true
            }
            v.overlay?.enabled = live
        }
    }

    /// Map drawn with Core Graphics, since SwiftUI Canvas needs macOS 12.
    final class WorldMapNSView: NSView {
        var map: WorldMap? { didSet { paths = [:] } }
        var counts: [String: (allowed: Int, blocked: Int)] = [:]
        var blocked: Set<String> = []
        var selected: String?
        var colors = MapColors()
        weak var overlay: TrafficOverlay?
        var onSelect: ((String?) -> Void)?
        private var paths: [String: CGPath] = [:]
        private var pathsSize: CGSize = .zero

        override var isFlipped: Bool { true }

        /// Adds live traffic on top of the map.
        func addTraffic(from client: DaemonClient) {
            let o = TrafficOverlay(frame: bounds)
            o.autoresizingMask = [.width, .height]
            o.wantsLayer = true
            o.host = self
            o.previewLanes = client.previewLanes
            o.fetch = { [weak client] done in client?.liveTraffic(completion: done) }
            addSubview(o)
            overlay = o
        }

        override func viewDidChangeEffectiveAppearance() {
            super.viewDidChangeEffectiveAppearance()
            needsDisplay = true
            overlay?.needsDisplay = true
        }

        func mapRect() -> CGRect {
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

            // Dots scale with the map, so the smaller menu-bar map stays readable.
            let scale = min(1, max(0.35, r.width / 760))
            let maxCount = max(1, counts.values.map { $0.allowed + $0.blocked }.max() ?? 1)
            let sorted = counts.sorted { $0.value.allowed + $0.value.blocked > $1.value.allowed + $1.value.blocked }
            for (code, c) in sorted {
                guard let country = map.country(code) else { continue }
                let p = point(lon: country.labelLon, lat: country.labelLat, in: r)
                let total = c.allowed + c.blocked
                let radius = (3.5 + 11 * sqrt(CGFloat(total) / CGFloat(maxCount))) * scale
                let dot = CGRect(x: p.x - radius, y: p.y - radius, width: radius * 2, height: radius * 2)
                let onlyBlocked = c.blocked > 0 && c.allowed == 0
                let color: NSColor =
                    onlyBlocked ? .systemRed : colors.dot(country: code)?.nsColor ?? .systemBlue
                ctx.setFillColor(color.withAlphaComponent(0.85).cgColor)
                ctx.fillEllipse(in: dot)
                ctx.setStrokeColor(
                    c.blocked > 0 && c.allowed > 0 ? NSColor.systemRed.cgColor : WorldMapNSView.ocean.cgColor)
                ctx.setLineWidth(c.blocked > 0 && c.allowed > 0 ? 2 * scale + 0.5 : 1)
                ctx.strokeEllipse(in: dot)
                // A cross, so that red is not the only sign of a block.
                if onlyBlocked, radius > 3 {
                    let s = radius * 0.4
                    ctx.setStrokeColor(NSColor.white.cgColor)
                    ctx.setLineWidth(max(1, radius * 0.2))
                    ctx.strokeLineSegments(between: [
                        CGPoint(x: p.x - s, y: p.y - s), CGPoint(x: p.x + s, y: p.y + s),
                        CGPoint(x: p.x - s, y: p.y + s), CGPoint(x: p.x + s, y: p.y - s),
                    ])
                }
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

        override func mouseDown(with event: NSEvent) {
            let p = convert(event.locationInWindow, from: nil)
            let hit = paths.first { $0.value.contains(p) }?.key
            onSelect?(hit)
        }
    }
#endif
