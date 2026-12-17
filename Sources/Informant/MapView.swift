#if os(macOS)
    import AppKit
    import Combine
    import InformantCore
    import SwiftUI

    struct MapTab: View {
        /// What is open beside the map. At first, the recent connections.
        enum Panel { case connections, options }

        @ObservedObject var client: DaemonClient
        @ObservedObject var prefs: Preferences
        let geo: GeoNames
        @ViewState private var hours: Double = 1
        @ViewState private var counts: [MapPlace: DecisionCounts] = [:]
        @ViewState private var selected: MapSelection?
        @ViewState private var loadedAt = Date.distantPast
        @ViewState private var control = MapControl()
        @ViewState private var panel: Panel?
        private let refresh = Timer.publish(every: 5, on: .main, in: .common).autoconnect()

        init(
            client: DaemonClient, prefs: Preferences, geo: GeoNames, initialSelection: String? = nil,
            initialPanel: Panel? = .connections, initialZoom: (factor: Double, lon: Double, lat: Double)? = nil
        ) {
            self.client = client
            self.prefs = prefs
            self.geo = geo
            _selected = ViewState(initialValue: initialSelection.map { MapSelection(country: $0) })
            _panel = ViewState(initialValue: initialPanel)
            _control = ViewState(initialValue: MapControl(start: initialZoom))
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
                            home: prefs.home(geo), client: client, geo: geo, control: control
                        ) { selected = $0 }
                        .overlay(zoomButtons, alignment: .bottomTrailing)
                        Legend(colors: prefs.mapColors, live: prefs.liveTraffic).font(.title3)
                        Text(
                            "Scroll or pinch to zoom in to states and towns, and drag to move. Click a dot or a country to see which apps talk to it. Dots mark the town a server is in, as far as its address tells, or the middle of the country if only that is known. Bigger dots mean more connections. Thicker arrows mean more data right now."
                        )
                        .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(8)
                    if let s = selected {
                        Divider()
                        CountryDetail(client: client, prefs: prefs, geo: geo, selection: s) { selected = $0 }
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
            .onReceive(refresh) { _ in
                // Longer periods take more work to count and change less.
                if hours <= 1 || Date().timeIntervalSince(loadedAt) > 60 { load() }
            }
        }

        private var zoomButtons: some View {
            VStack(spacing: 4) {
                Button(action: { control.zoom(2) }) { Image(systemName: "plus.magnifyingglass") }.help("Zoom in")
                Button(action: { control.zoom(0.5) }) { Image(systemName: "minus.magnifyingglass") }.help("Zoom out")
                Button(action: { control.reset() }) { Image(systemName: "globe") }.help("Show the whole world")
            }
            .padding(8)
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
            loadedAt = Date()
            let wanted = hours
            client.history.placeCounts(hours: hours, geo: geo) { if wanted == hours { counts = $0 } }
        }
    }

    /// What the colours mean. The font is set from outside.
    struct Legend: View {
        let colors: MapColors
        let live: Bool
        var minimum: CGFloat = 170

        var body: some View {
            // Fills the width of the map and wraps when there is no room.
            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: minimum), alignment: .leading)], alignment: .leading, spacing: 8
            ) {
                item("checkmark.circle.fill", MapColors.approved.color, "approved")
                    .help("Allowed by a rule, a list or your answer")
                item("xmark.circle.fill", MapColors.blocked.color, "blocked")
                item("circle.fill", MapColors.unasked.color, "not asked about")
                    .help("Let through without a decision: fail-open, monitoring only or panic mode")
                if live {
                    if colors.mode == .direction {
                        item("arrow.right", colors.outbound.color, "outbound")
                        item("arrow.right", colors.inbound.color, "inbound")
                    } else {
                        item("arrow.right", .secondary, "coloured by country")
                    }
                }
            }
            .padding(.vertical, 4)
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
                    Text(
                        "Dots and blocked connections have fixed colours: green for approved, red for blocked, blue for not asked about."
                    )
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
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

    /// What was clicked on the map: a whole country, or the places behind one dot.
    struct MapSelection: Equatable {
        var country: String
        /// Empty for the whole country.
        var places: [MapPlace] = []
    }

    private struct CountryDetail: View {
        @ObservedObject var client: DaemonClient
        @ObservedObject var prefs: Preferences
        let geo: GeoNames
        let selection: MapSelection
        let select: (MapSelection?) -> Void

        var body: some View {
            let code = selection.country
            let wanted = Set(selection.places)
            let flows = client.flows.filter {
                $0.country == code && (wanted.isEmpty || geo.place(of: $0).map(wanted.contains) == true)
            }
            let byApp = Dictionary(grouping: flows, by: { $0.app.displayName }).sorted {
                $0.value.count > $1.value.count
            }
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(title).font(.title3)
                        if !wanted.isEmpty { Text(geo.name(code)).foregroundColor(.secondary) }
                    }
                    Spacer()
                    Button("Close") { select(nil) }.controlSize(.small)
                }
                if wanted.count > 1 {
                    Text("And \(wanted.count - 1) more places close by. Zoom in to tell them apart.").font(.caption)
                        .foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Text("\(flows.count) recent connections").font(.caption).foregroundColor(.secondary)
                if !wanted.isEmpty {
                    Button("Show all of \(geo.name(code))") { select(MapSelection(country: code)) }
                }
                let blocked = client.config.settings.blockedCountries.contains(code)
                Button(blocked ? "Unblock \(geo.name(code))" : "Block all of \(geo.name(code))") {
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
                        ForEach(Array(Set(entry.value.map(line))).sorted().prefix(6), id: \.self) {
                            Text($0).font(.caption).lineLimit(1).help($0)
                        }
                    }
                }
            }
            .padding(8)
        }

        private var title: String {
            guard let first = selection.places.first else { return geo.name(selection.country) }
            return first.local ?? "Exact place unknown"
        }

        private func line(_ e: FlowEvent) -> String {
            let name = e.hostname ?? e.remote.description
            return geo.place(of: e)?.local.map { "\(name) · \($0)" } ?? name
        }
    }
#endif
