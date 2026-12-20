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
        private let hours: Double = 1
        @ViewState private var counts: [MapPlace: DecisionCounts] = [:]
        @ViewState private var selected: MapSelection?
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
                    Text("Last hour").foregroundColor(.secondary)
                    Spacer()
                    panelButton("Connections", .connections)
                    panelButton("Map settings", .options)
                }
                .padding(8)
                HStack(spacing: 0) {
                    VStack(alignment: .leading) {
                        WorldMapRepresentable(
                            map: geo.map, counts: counts,
                            blocked: Set(client.config.settings.blockedCountries), fill: CountryFill(client.config),
                            selected: selected, colors: prefs.mapColors,
                            home: prefs.home(geo), client: client, geo: geo, control: control
                        ) { selected = $0 }
                        .overlay(zoomButtons, alignment: .bottomTrailing)
                        Legend(colors: prefs.mapColors).font(.title3)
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
            .onReceive(refresh) { _ in
                load()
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
            client.history.placeCounts(hours: hours, geo: geo) { counts = $0 }
        }
    }

    /// What the colours mean. The font is set from outside.
    struct Legend: View {
        let colors: MapColors
        var minimum: CGFloat = 170

        var body: some View {
            // Fills the width of the map and wraps when there is no room.
            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: minimum), alignment: .leading)], alignment: .leading, spacing: 8
            ) {
                item(colors.approvedStyle.marker, colors.color(.approved).color, "Approved")
                    .help("Allowed by a rule, a list or your answer")
                item(colors.blockedStyle.marker, colors.color(.blocked).color, "Blocked")
                item(colors.unaskedStyle.marker, colors.color(.unasked).color, "No Decision")
                    .help("Let through without a decision: fail-open, monitoring only or promiscuous mode")
                item(colors.you, colors.you.color?.color ?? .primary, "You").help("Where this Mac is")
            }
            .padding(.vertical, 4)
        }

        private func item(_ marker: MarkerStyle, _ color: Color, _ label: String) -> some View {
            HStack(spacing: 8) {
                MarkerIcon(style: marker, fill: color)
                Text(label)
            }
        }
    }

    /// Colours and location.
    private struct MapOptions: View {
        @ObservedObject var prefs: Preferences
        let geo: GeoNames
        let close: () -> Void
        @ViewState private var part = Part.approved

        /// One part of the map is shown at a time.
        enum Part: String, CaseIterable {
            case approved = "Approved connections"
            case blocked = "Blocked connections"
            case unasked = "Connections with no decision"
            case you = "Your Mac"
            case traffic = "Markers moving along lines"
            case landAndSea = "Countries and sea"
            case countries = "Line colours for one country"
            case location = "Where your Mac is"
        }

        var body: some View {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("Map settings").font(.headline)
                        Spacer()
                        Button("Close", action: close).controlSize(.small)
                    }
                    Text("For both maps.").font(.caption).foregroundColor(.secondary)
                    Picker("Change", selection: $part) {
                        ForEach(Part.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    .labelsHidden()
                    Divider()
                    editor
                    if part != .location {
                        Divider()
                        Button("Reset to the defaults", action: reset)
                    }
                }
                .padding(8)
            }
        }

        @ViewBuilder private var editor: some View {
            let colors = prefs.mapColors
            switch part {
            case .approved:
                DecisionEditor(style: $prefs.mapColors.approvedStyle, decision: .approved)
            case .blocked:
                DecisionEditor(style: $prefs.mapColors.blockedStyle, decision: .blocked)
            case .unasked:
                DecisionEditor(style: $prefs.mapColors.unaskedStyle, decision: .unasked)
            case .you:
                Text("The marker where your Mac is.").font(.caption).foregroundColor(.secondary)
                MarkerEditor(
                    style: $prefs.mapColors.you,
                    color: colors.you.color ?? HexColor(NSColor.labelColor.cgColor) ?? HexColor(hex: "#000000")!
                )
            case .traffic:
                TrafficEditor(style: $prefs.mapColors.traffic)
            case .landAndSea:
                ColorWell(
                    title: "Countries", color: colors.land ?? HexColor(WorldMapNSView.land.cgColor) ?? MapColors.unasked
                ) { prefs.mapColors.land = $0 }
                ColorWell(title: "Blocked countries", color: colors.blockedLand ?? MapColors.blocked) {
                    prefs.mapColors.blockedLand = $0
                }
                ColorWell(title: "All, in promiscuous mode", color: colors.allowedLand ?? MapColors.approved) {
                    prefs.mapColors.allowedLand = $0
                }
                Text("In paranoid mode every country has the colour of blocked countries.")
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                ColorWell(
                    title: "Sea", color: colors.sea ?? HexColor(WorldMapNSView.ocean.cgColor) ?? MapColors.unasked
                ) { prefs.mapColors.sea = $0 }
            case .countries:
                Text("Gives the lines to a country colours of their own. Blocked lines stay red.")
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                ForEach(colors.countries.keys.sorted { geo.name($0) < geo.name($1) }, id: \.self) { code in
                    CountryColorRow(prefs: prefs, name: geo.name(code), code: code)
                }
                Picker("Add", selection: Binding<String>(get: { "" }, set: add)) {
                    Text("Choose a country").tag("")
                    ForEach(geo.allCodes.filter { colors.countries[$0] == nil }, id: \.self) {
                        Text(geo.name($0)).tag($0)
                    }
                }
            case .location:
                location
            }
        }

        private func reset() {
            let d = MapColors()
            switch part {
            case .approved: prefs.mapColors.approvedStyle = d.approvedStyle
            case .blocked: prefs.mapColors.blockedStyle = d.blockedStyle
            case .unasked: prefs.mapColors.unaskedStyle = d.unaskedStyle
            case .you: prefs.mapColors.you = d.you
            case .traffic: prefs.mapColors.traffic = d.traffic
            case .landAndSea:
                prefs.mapColors.land = nil
                prefs.mapColors.allowedLand = nil
                prefs.mapColors.blockedLand = nil
                prefs.mapColors.sea = nil
            case .countries: prefs.mapColors.countries = d.countries
            case .location: break
            }
        }

        @ViewBuilder private var location: some View {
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
            prefs.mapColors.set(MapColors.newCountry, .outbound, country: code)
        }
    }

    /// A decision's marker, and its arrows each way.
    private struct DecisionEditor: View {
        @Binding var style: DecisionStyle
        let decision: Decision

        var body: some View {
            Text("The dot at each place, and the colour of the lines to it.").font(.caption).foregroundColor(.secondary)
            MarkerEditor(style: $style.marker, color: style.marker.color ?? MapColors.color(decision))
            if decision == .blocked {
                ColorWell(title: "Line colour", color: style.outbound) { style.outbound = $0 }
            } else {
                ColorWell(title: "Line when receiving", color: style.inbound) { style.inbound = $0 }
                ColorWell(title: "Line when sending", color: style.outbound) { style.outbound = $0 }
            }
        }
    }

    /// Shape, size, border and colours of a marker.
    private struct MarkerEditor: View {
        @Binding var style: MarkerStyle
        /// The colour it has now.
        let color: HexColor

        var body: some View {
            Picker("Shape", selection: $style.shape) {
                ForEach(MarkerStyle.Shape.allCases, id: \.self) { Text($0.rawValue.capitalized).tag($0) }
            }
            Picker("Size", selection: $style.size) {
                ForEach(MarkerStyle.Size.allCases, id: \.self) { Text(MarkerEditor.name($0.rawValue)).tag($0) }
            }
            Picker("Border width", selection: $style.border) {
                ForEach(MarkerStyle.Border.allCases, id: \.self) { Text(MarkerEditor.name($0.rawValue)).tag($0) }
            }
            ColorWell(title: "Colour", color: color) { style.color = $0 }
            if style.border != .none {
                ColorWell(
                    title: "Border colour",
                    color: style.borderColor ?? HexColor(WorldMapNSView.ocean.cgColor) ?? HexColor(hex: "#ffffff")!
                ) { style.borderColor = $0 }
            }
        }

        static func name(_ raw: String) -> String { raw == "extraLarge" ? "Extra large" : raw.capitalized }
    }

    /// The lines of live traffic, and the marker that travels along them.
    private struct TrafficEditor: View {
        @Binding var style: TrafficStyle

        var body: some View {
            VStack(alignment: .leading, spacing: 6) {
                Text("The marker that moves along each line while data flows, in the line's colour.")
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                Picker("Shape", selection: $style.shape) {
                    ForEach(TrafficStyle.Shape.allCases, id: \.self) { Text($0.rawValue.capitalized).tag($0) }
                }
                Picker("Size", selection: $style.size) {
                    ForEach(MarkerStyle.Size.allCases, id: \.self) { Text(MarkerEditor.name($0.rawValue)).tag($0) }
                }
                Picker("Border width", selection: $style.border) {
                    ForEach(MarkerStyle.Border.allCases, id: \.self) { Text(MarkerEditor.name($0.rawValue)).tag($0) }
                }
                if style.border != .none {
                    ColorWell(title: "Border colour", color: style.borderColor ?? HexColor(hex: "#ffffff")!) {
                        style.borderColor = $0
                    }
                }
                Picker("Line thickness", selection: $style.trail) {
                    ForEach(TrafficStyle.Trail.allCases, id: \.self) {
                        Text($0 == .extraThick ? "Extra thick" : $0.rawValue.capitalized).tag($0)
                    }
                }
                Picker("Stays on the map for", selection: $style.stay) {
                    ForEach(TrafficStyle.stays, id: \.self) { Text("\(Int($0)) seconds").tag($0) }
                }
                .help("How long a line stays on the map after its traffic stops")
            }
        }
    }

    /// A marker as in the legend.
    struct MarkerIcon: View {
        let style: MarkerStyle
        let fill: Color

        var body: some View {
            let outline = MarkerOutline(style: style)
            return outline.fill(fill)
                .overlay(
                    outline.stroke(
                        style.borderColor?.color ?? Color.clear, lineWidth: CGFloat(min(2, style.border.width)))
                )
                .frame(width: CGFloat(10 * style.size.scale), height: CGFloat(10 * style.size.scale))
                .frame(width: 20, height: 20)
        }
    }

    private struct MarkerOutline: Shape {
        let style: MarkerStyle

        func path(in rect: CGRect) -> Path {
            Path(style.path(at: CGPoint(x: rect.midX, y: rect.midY), radius: min(rect.width, rect.height) / 2.5))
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
                    ColorWell(title: "Going to", color: c?.to ?? MapColors.newCountry) {
                        prefs.mapColors.set($0, .outbound, country: code)
                    }
                    ColorWell(title: "Coming from", color: c?.source ?? MapColors.newCountry) {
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
