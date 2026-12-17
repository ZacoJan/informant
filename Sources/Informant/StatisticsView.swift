#if os(macOS)
    import Combine
    import InformantCore
    import SwiftUI

    /// Where traffic goes, what kind it is, how much and when.
    struct StatisticsView: View {
        @ObservedObject var client: DaemonClient
        let geo: GeoNames
        @ViewState private var hours = 24
        @ViewState private var metric = StatsSummary.Metric.volume
        @ViewState private var stats: StatsSummary?
        private let refresh = Timer.publish(every: 15, on: .main, in: .common).autoconnect()

        var body: some View {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Picker("Period", selection: $hours) {
                        Text("24 hours").tag(24)
                        Text("7 days").tag(168)
                        Text("30 days").tag(720)
                    }
                    .frame(width: 200)
                    Spacer()
                    Picker("Show", selection: $metric) {
                        Text("Data").tag(StatsSummary.Metric.volume)
                        Text("Connections").tag(StatsSummary.Metric.connections)
                    }
                    .pickerStyle(SegmentedPickerStyle()).frame(width: 250)
                }
                if let s = stats, s.total.connections > 0 || s.total.bytes > 0 {
                    ScrollView { content(s) }
                } else {
                    Spacer()
                    Text(client.connected ? "No traffic counted yet." : "Not connected to informantd.")
                        .foregroundColor(.secondary).frame(maxWidth: .infinity)
                    Spacer()
                }
            }
            .padding(8)
            .onAppear(perform: load)
            .onChange(of: hours) { _ in load() }
            .onChange(of: client.connected) { _ in load() }
            .onReceive(refresh) { _ in load() }
        }

        private func load() {
            let wanted = hours
            client.statistics(hours: wanted) { if wanted == hours { stats = $0 } }
        }

        private func place(_ key: String) -> String {
            switch key {
            case TrafficStats.localNetwork: return "Local network"
            case TrafficStats.unknownCountry: return "Unknown location"
            default: return geo.name(key)
            }
        }

        private func content(_ s: StatsSummary) -> some View {
            let countries = s.countries.filter { $0.key.count == 2 && $0.key != TrafficStats.unknownCountry }
            let top = StatsSummary.ranked(countries, by: metric).first
            return VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .top, spacing: 12) {
                    Tile(title: "Top country", value: top.map { place($0.key) } ?? "—")
                    Tile(title: "Busiest time", value: s.busiestHour(by: metric).map(StatsFormat.hourRange) ?? "—")
                    Tile(title: "Downloaded", value: StatsFormat.bytes(s.total.bytesIn))
                    Tile(title: "Uploaded", value: StatsFormat.bytes(s.total.bytesOut))
                    Tile(
                        title: "Connections", value: StatsFormat.count(s.total.connections),
                        note: s.total.blocked > 0 ? "\(StatsFormat.count(s.total.blocked)) blocked" : nil)
                }
                HourChart(hours: s.hourOfDay, metric: metric, period: s.hours)
                HStack(alignment: .top, spacing: 24) {
                    RankedBars(title: "Countries", rows: s.countries, metric: metric, name: { place($0.key) })
                    RankedBars(title: "Apps", rows: s.apps, metric: metric, name: { $0.name })
                }
                HStack(alignment: .top, spacing: 24) {
                    RankedBars(title: "Kind of traffic", rows: s.kinds, metric: metric, name: { $0.name })
                    RankedBars(title: "Protocol", rows: s.protocols, metric: metric, name: { $0.name })
                }
                Text(
                    "Counted on this Mac and kept for 30 days as totals only, without addresses or websites. The kind of traffic is judged by port number. Very short connections can be missing a few bytes."
                )
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .padding(.trailing, 12)
        }
    }

    enum StatsFormat {
        static func bytes(_ n: UInt64) -> String {
            ByteCountFormatter.string(fromByteCount: Int64(clamping: n), countStyle: .file)
        }

        static func count(_ n: Int) -> String {
            NumberFormatter.localizedString(from: NSNumber(value: n), number: .decimal)
        }

        static func value(_ c: TrafficCounter, _ m: StatsSummary.Metric) -> String {
            m == .volume ? bytes(c.bytes) : count(c.connections)
        }

        /// "2 PM" or "14:00", following the Mac's settings.
        static func hour(_ h: Int) -> String {
            let f = DateFormatter()
            f.setLocalizedDateFormatFromTemplate("j")
            let d = Calendar.current.date(from: DateComponents(year: 2001, month: 1, day: 1, hour: h % 24))
            return d.map(f.string(from:)) ?? "\(h % 24)"
        }

        static func hourRange(_ h: Int) -> String { "\(hour(h)) – \(hour(h + 1))" }

        static func details(_ c: TrafficCounter) -> String {
            "\(bytes(c.bytesIn)) down, \(bytes(c.bytesOut)) up, \(count(c.connections)) connections"
                + (c.blocked > 0 ? ", \(count(c.blocked)) blocked" : "")
        }

        /// One hue for amounts, stepped for light and dark mode.
        static let bar = Color(
            NSColor(name: nil) { a in
                a.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
                    ? NSColor(srgbRed: 0x33 / 255, green: 0x8c / 255, blue: 0xed / 255, alpha: 1)
                    : NSColor(srgbRed: 0x25 / 255, green: 0x7d / 255, blue: 0xe0 / 255, alpha: 1)
            })
    }

    private struct Tile: View {
        let title: String
        let value: String
        var note: String?

        var body: some View {
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.caption).foregroundColor(.secondary)
                Text(value).font(.title3).bold().lineLimit(1).minimumScaleFactor(0.7)
                Text(note ?? " ").font(.caption).foregroundColor(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
            .background(Color(NSColor.controlBackgroundColor))
            .cornerRadius(6)
        }
    }

    /// The largest entries as labelled bars, and a button that shows the rest.
    private struct RankedBars: View {
        let title: String
        let rows: [StatsSummary.Row]
        let metric: StatsSummary.Metric
        let name: (StatsSummary.Row) -> String
        @ViewState private var showAll = false
        private let shortLength = 7

        private var ranked: [StatsSummary.Row] {
            StatsSummary.ranked(rows, by: metric).filter { metric.value($0.counter) > 0 }
        }

        var body: some View {
            let all = ranked
            let shown = showAll ? all : Array(all.prefix(shortLength))
            let top = max(all.first.map { metric.value($0.counter) } ?? 0, 1)
            let total = max(all.reduce(0) { $0 + metric.value($1.counter) }, 1)
            VStack(alignment: .leading, spacing: 6) {
                Text(title).font(.headline)
                if all.isEmpty { Text("Nothing yet").font(.caption).foregroundColor(.secondary) }
                ForEach(shown) { r in
                    let v = metric.value(r.counter)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(name(r)).font(.callout).lineLimit(1).truncationMode(.middle)
                            Spacer()
                            Text("\(StatsFormat.value(r.counter, metric)) · \(Int((v / total * 100).rounded()))%")
                                .font(.caption).foregroundColor(.secondary)
                        }
                        GeometryReader { g in
                            RoundedRectangle(cornerRadius: 3).fill(StatsFormat.bar)
                                .frame(width: max(3, g.size.width * CGFloat(v / top)))
                        }
                        .frame(height: 6)
                    }
                    .help("\(name(r)): \(StatsFormat.details(r.counter))")
                }
                if all.count > shortLength {
                    Button(showAll ? "Show fewer" : "Show all \(all.count)") { showAll.toggle() }
                        .controlSize(.small)
                }
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
    }

    /// Traffic by hour of the day.
    private struct HourChart: View {
        let hours: [TrafficCounter]
        let metric: StatsSummary.Metric
        let period: Int

        var body: some View {
            let top = max(hours.map(metric.value).max() ?? 0, 1)
            let peak = hours.indices.max { metric.value(hours[$0]) < metric.value(hours[$1]) } ?? 0
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("Time of day").font(.headline)
                    Spacer()
                    Text("Busiest hour: \(StatsFormat.value(hours[peak], metric))")
                        .font(.caption).foregroundColor(.secondary)
                }
                HStack(alignment: .bottom, spacing: 2) {
                    ForEach(0..<24, id: \.self) { h in
                        VStack(spacing: 0) {
                            Spacer(minLength: 0)
                            RoundedRectangle(cornerRadius: 3).fill(StatsFormat.bar)
                                .frame(height: barHeight(metric.value(hours[h]), top))
                        }
                        .frame(maxWidth: .infinity)
                        .contentShape(Rectangle())
                        .help("\(StatsFormat.hourRange(h)): \(StatsFormat.details(hours[h]))")
                    }
                }
                .frame(height: 90)
                Divider()
                HStack(spacing: 2) {
                    ForEach([0, 6, 12, 18], id: \.self) { h in
                        Text(StatsFormat.hour(h)).frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .font(.caption).foregroundColor(.secondary)
                if period > 24 {
                    Text("All days in the period added together.").font(.caption).foregroundColor(.secondary)
                }
            }
        }

        private func barHeight(_ v: Double, _ top: Double) -> CGFloat {
            v > 0 ? max(2, 90 * CGFloat(v / top)) : 0
        }
    }
#endif
