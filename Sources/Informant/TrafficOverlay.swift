#if os(macOS)
    import AppKit
    import InformantCore
    import WorldMap

    /// Live traffic, drawn over the map. It is a view of its own so that the
    /// map below is not redrawn for every frame. Frames are drawn only while
    /// the map is on screen and data is moving.
    final class TrafficOverlay: NSView {
        weak var host: WorldMapNSView?
        var colors = MapColors()
        var home: (lon: Double, lat: Double)?
        /// Finds an address on the map.
        var locate: ((String, PlaceTraffic) -> MapPlace?)?
        var fetch: ((@escaping ([String: PlaceTraffic]) -> Void) -> Void)?
        /// Sample arrows for `--cli render`.
        var previewLanes: [LiveLanes.Lane]?
        /// For the menu-bar map, which exists only while it is open and whose
        /// window may never report that it is visible.
        var alwaysVisible = false

        private var lanes = LiveLanes()
        private var pollTimer: Timer?
        private var frameTimer: Timer?

        private var now: Double { ProcessInfo.processInfo.systemUptime }
        private var reduceMotion: Bool { NSWorkspace.shared.accessibilityDisplayShouldReduceMotion }
        private var onScreen: Bool {
            alwaysVisible
                ? window != nil : !isHiddenOrHasHiddenAncestor && window?.occlusionState.contains(.visible) == true
        }

        override var isFlipped: Bool { true }
        /// Clicks go to the map.
        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        deinit {
            pollTimer?.invalidate()
            frameTimer?.invalidate()
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            updatePolling()
        }

        private func updatePolling() {
            let wanted = window != nil && previewLanes == nil
            if !wanted {
                pollTimer?.invalidate()
                pollTimer = nil
                stopFrames()
            } else if pollTimer == nil {
                // Arrows need two different byte counts, so ask often at first.
                var quick = 4
                startPolling(every: 0.5) { [weak self] in
                    self?.poll()
                    quick -= 1
                    // The daemon's byte counts change every two seconds.
                    if quick == 0 { self?.startPolling(every: 2) { [weak self] in self?.poll() } }
                }
                poll()
            }
        }

        private func startPolling(every seconds: Double, _ action: @escaping () -> Void) {
            pollTimer?.invalidate()
            let t = Timer(timeInterval: seconds, repeats: true) { _ in action() }
            RunLoop.main.add(t, forMode: .common)
            pollTimer = t
        }

        private func poll() {
            guard onScreen, home != nil else { return }
            fetch? { [weak self] totals in
                guard let self = self, self.pollTimer != nil else { return }
                self.lanes.hold = self.colors.traffic.stay
                self.lanes.update(totals, now: self.now) { self.locate?($0, $1) }
                self.startFrames()
            }
        }

        private func startFrames() {
            // Without motion, the lines only change when new totals arrive.
            if reduceMotion { return needsDisplay = true }
            guard frameTimer == nil, !lanes.isIdle(now: now) else { return }
            let t = Timer(timeInterval: 1.0 / 30, repeats: true) { [weak self] _ in self?.tick() }
            RunLoop.main.add(t, forMode: .common)
            frameTimer = t
        }

        private func tick() {
            needsDisplay = true
            if !onScreen || lanes.isIdle(now: now) { stopFrames() }
        }

        private func stopFrames() {
            frameTimer?.invalidate()
            frameTimer = nil
        }

        override func draw(_ dirtyRect: NSRect) {
            guard let ctx = NSGraphicsContext.current?.cgContext, let host = host, let home = home
            else { return }
            let r = host.mapRect()
            let w = Double(r.width), h = Double(r.height)
            func place(_ lon: Double, _ lat: Double) -> TrafficArrow.Point {
                let p = Robinson.project(lon: lon, lat: lat)
                return TrafficArrow.Point(x: p.x * w, y: p.y * h)
            }
            let here = place(home.lon, home.lat)

            ctx.saveGState()
            ctx.clip(to: r.intersection(bounds))
            ctx.translateBy(x: r.minX, y: r.minY)
            for lane in previewLanes ?? lanes.frame(now: now) {
                let there = place(lane.key.place.lon, lane.key.place.lat)
                let inbound = lane.key.direction == .inbound
                let arrow = TrafficArrow(
                    from: inbound ? there : here, to: inbound ? here : there, mapWidth: w, mapHeight: h,
                    unit: min(w, Double(bounds.width)))
                let color = colors.color(
                    lane.key.decision, lane.key.direction, country: lane.key.place.country
                ).nsColor
                for shift in arrow.shifts {
                    ctx.saveGState()
                    ctx.translateBy(x: CGFloat(shift), y: 0)
                    draw(lane, arrow, color, in: ctx)
                    ctx.restoreGState()
                }
            }
            // This Mac. A triangle by default, so it stands out from the dots.
            let you = colors.you
            let outline = you.path(at: CGPoint(x: here.x, y: here.y), radius: CGFloat(7 * you.size.scale))
            ctx.setFillColor((you.color?.nsColor ?? NSColor.labelColor).cgColor)
            ctx.addPath(outline)
            ctx.fillPath()
            if you.border != .none {
                ctx.setStrokeColor((you.borderColor?.nsColor ?? host.sea).cgColor)
                ctx.setLineWidth(CGFloat(you.border.width))
                ctx.setLineJoin(.round)
                ctx.addPath(outline)
                ctx.strokePath()
            }
            ctx.restoreGState()
        }

        private func draw(_ lane: LiveLanes.Lane, _ arrow: TrafficArrow, _ color: NSColor, in ctx: CGContext) {
            let blocked = lane.key.decision == .blocked
            let end = blocked ? TrafficArrow.blockedEnd : 1
            func fill(_ points: [TrafficArrow.Point], _ alpha: Double) {
                ctx.addLines(between: points.map { CGPoint(x: $0.x, y: $0.y) })
                ctx.closePath()
                ctx.setFillColor(color.withAlphaComponent(CGFloat(alpha * lane.opacity)).cgColor)
                ctx.fillPath()
            }
            let style = colors.traffic, width = lane.width * style.trail.scale
            fill(arrow.ribbon(from: 0, to: end, startWidth: width * 0.25, endWidth: width), 0.35)
            // A blocked line ends in a cross, where it was stopped.
            if blocked {
                let p = arrow.point(at: end), s = 4.5
                ctx.setStrokeColor(color.withAlphaComponent(CGFloat(lane.opacity)).cgColor)
                ctx.setLineWidth(2.5)
                ctx.strokeLineSegments(between: [
                    CGPoint(x: p.x - s, y: p.y - s), CGPoint(x: p.x + s, y: p.y + s),
                    CGPoint(x: p.x - s, y: p.y + s), CGPoint(x: p.x + s, y: p.y - s),
                ])
            }
            guard let progress = lane.progress, !reduceMotion else { return }
            // The shot: a tail that widens into a bubble.
            let t = progress * end
            fill(arrow.ribbon(from: max(0, t - 0.3), to: t, startWidth: 0.3, endWidth: width + 1), 0.9)
            let p = arrow.point(at: t), radius = (lane.width / 4 + 1.5) * TrafficStyle.scale(style.size)
            if let shape = style.shape.marker {
                ctx.addPath(MarkerStyle(shape: shape).path(at: CGPoint(x: p.x, y: p.y), radius: CGFloat(radius)))
            } else {
                // The tip leads, at the front of the tail.
                ctx.addLines(between: arrow.head(at: t, size: radius * 2.4).map { CGPoint(x: $0.x, y: $0.y) })
                ctx.closePath()
            }
            ctx.setFillColor(color.withAlphaComponent(CGFloat(lane.opacity)).cgColor)
            let ring = style.borderColor?.nsColor ?? .white
            ctx.setStrokeColor(ring.withAlphaComponent(CGFloat(0.9 * lane.opacity)).cgColor)
            ctx.setLineWidth(CGFloat(style.border.width))
            ctx.setLineJoin(.round)
            ctx.drawPath(using: style.border == .none ? .fill : .fillStroke)
        }
    }
#endif
