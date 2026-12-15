#if os(macOS)
    import AppKit
    import InformantCore
    import WorldMap

    /// The top of the menu-bar menu: status on the left, a small map of the
    /// last hour's destinations on the right. Clicking the map opens the window.
    final class MenuHeaderView: NSView {
        private let title = NSTextField(labelWithString: "")
        private let detail = NSTextField(labelWithString: "")
        let mapView = WorldMapNSView()

        init(map: WorldMap?, onOpen: @escaping () -> Void) {
            super.init(frame: NSRect(x: 0, y: 0, width: 400, height: 128))
            title.font = .boldSystemFont(ofSize: 13)
            detail.font = .systemFont(ofSize: 11)
            detail.textColor = .secondaryLabelColor
            detail.maximumNumberOfLines = 4
            detail.lineBreakMode = .byWordWrapping
            // Wrap beside the map instead of pushing past the menu's edge.
            for label in [title, detail] {
                label.preferredMaxLayoutWidth = 146
                label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
            }
            title.maximumNumberOfLines = 2
            title.lineBreakMode = .byWordWrapping
            mapView.map = map
            mapView.onClick = onOpen
            mapView.toolTip = "Where apps connected in the last hour. Click to open Informant."
            mapView.wantsLayer = true
            mapView.layer?.cornerRadius = 6
            mapView.layer?.masksToBounds = true
            let text = NSStackView(views: [title, detail])
            text.orientation = .vertical
            text.alignment = .leading
            text.spacing = 4
            for v in [text, mapView] as [NSView] {
                v.translatesAutoresizingMaskIntoConstraints = false
                addSubview(v)
            }
            NSLayoutConstraint.activate([
                text.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 14),
                text.topAnchor.constraint(equalTo: topAnchor, constant: 10),
                text.trailingAnchor.constraint(equalTo: mapView.leadingAnchor, constant: -10),
                mapView.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -10),
                mapView.topAnchor.constraint(equalTo: topAnchor, constant: 8),
                mapView.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -8),
                mapView.widthAnchor.constraint(equalToConstant: 220),
            ])
        }

        required init?(coder: NSCoder) { nil }

        func update(client: DaemonClient, counts: [String: (allowed: Int, blocked: Int)]) {
            title.stringValue = client.connected ? "Informant is running" : "Informant: daemon not connected"
            var lines = [String]()
            let c = client.config
            if c.panic {
                lines.append("Panic mode: filtering is off")
            } else {
                lines.append(c.settings.mode == .ask ? "Asking about new connections" : "Monitoring only")
            }
            let total = counts.values.reduce(0) { $0 + $1.allowed + $1.blocked }
            let blocked = counts.values.reduce(0) { $0 + $1.blocked }
            lines.append("Last hour: \(total) connections to \(counts.count) countries")
            if blocked > 0 { lines.append("\(blocked) blocked") }
            if let err = client.status?.pfError { lines.append("⚠︎ " + String(err.prefix(50))) }
            detail.stringValue = lines.joined(separator: "\n")
            mapView.counts = counts
            mapView.blocked = Set(c.settings.blockedCountries)
            mapView.needsDisplay = true
        }
    }
#endif
