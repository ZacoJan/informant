#if os(macOS)
    import AppKit
    import InformantCore
    import SwiftUI
    import WorldMap

    /// Lets buttons zoom the map.
    final class MapControl {
        fileprivate weak var view: WorldMapNSView?
        /// Where the map starts, for `--cli render`.
        fileprivate let start: (factor: Double, lon: Double, lat: Double)?

        init(start: (factor: Double, lon: Double, lat: Double)? = nil) { self.start = start }

        func zoom(_ factor: Double) { view?.zoom(by: factor) }
        func reset() { view?.camera = MapCamera() }
    }

    /// What colours the countries: the blocked countries, or a mode that settles every country.
    enum CountryFill: Equatable {
        case blockedOnly
        /// Promiscuous mode.
        case allowAll
        /// Paranoid mode.
        case blockAll

        init(_ c: Config) { self = c.panic ? .allowAll : c.paranoid ? .blockAll : .blockedOnly }
    }

    struct WorldMapRepresentable: NSViewRepresentable {
        let map: WorldMap?
        let counts: [MapPlace: DecisionCounts]
        let blocked: Set<String>
        var fill = CountryFill.blockedOnly
        let selected: MapSelection?
        let colors: MapColors
        let home: (lon: Double, lat: Double)?
        let client: DaemonClient
        let geo: GeoNames
        /// Without one, the map cannot be zoomed.
        var control: MapControl?
        var alwaysVisible = false
        let onSelect: (MapSelection?) -> Void

        func makeNSView(context: Context) -> WorldMapNSView {
            let v = WorldMapNSView()
            v.map = map
            v.geo = geo
            v.start = control?.start
            v.zoomable = control != nil
            v.wantsLayer = true
            v.addTraffic(from: client, geo: geo)
            v.overlay?.alwaysVisible = alwaysVisible
            control?.view = v
            return v
        }

        func updateNSView(_ v: WorldMapNSView, context: Context) {
            v.onSelect = onSelect
            // This runs for every new connection. Redraw only for a visible change.
            if v.blocked != blocked || v.fill != fill || v.selected != selected || v.counts != counts
                || v.colors != colors
            {
                v.counts = counts
                v.colors = colors
                v.blocked = blocked
                v.fill = fill
                v.selected = selected
                v.needsDisplay = true
            }
            if v.overlay?.colors != colors {
                v.overlay?.colors = colors
                v.overlay?.needsDisplay = true
            }
            if v.overlay?.home?.lon != home?.lon || v.overlay?.home?.lat != home?.lat {
                v.overlay?.home = home
                v.overlay?.needsDisplay = true
            }
        }
    }

    /// Map drawn with Core Graphics, since SwiftUI Canvas needs macOS 12.
    final class WorldMapNSView: NSView {
        var map: WorldMap? { didSet { world = nil } }
        var geo: GeoNames?
        var counts: [MapPlace: DecisionCounts] = [:]
        var colors = MapColors()
        var blocked: Set<String> = []
        var fill = CountryFill.blockedOnly
        var selected: MapSelection?
        var zoomable = false
        var start: (factor: Double, lon: Double, lat: Double)?
        weak var overlay: TrafficOverlay?
        var onSelect: ((MapSelection?) -> Void)?
        var camera = MapCamera() {
            didSet {
                guard camera != oldValue else { return }
                hideHint()
                needsDisplay = true
                overlay?.needsDisplay = true
            }
        }

        private var world: MapShapes?
        private var dots: [MapDot] = []
        private var hint: NSTextField?
        private var pressed: NSPoint?
        private var dragged = false
        private var tracking = false

        override var isFlipped: Bool { true }

        var sea: NSColor { colors.sea?.nsColor ?? WorldMapNSView.ocean }
        private var land: NSColor { colors.land?.nsColor ?? WorldMapNSView.land }
        private var allowedLand: NSColor { (colors.allowedLand ?? MapColors.approved).nsColor }
        private var blockedLand: NSColor { (colors.blockedLand ?? MapColors.blocked).nsColor }

        /// Adds live traffic on top of the map.
        func addTraffic(from client: DaemonClient, geo: GeoNames) {
            let o = TrafficOverlay(frame: bounds)
            o.autoresizingMask = [.width, .height]
            o.wantsLayer = true
            o.host = self
            o.previewLanes = client.previewLanes
            o.fetch = { [weak client] done in client?.liveTraffic(completion: done) }
            o.locate = { address, t in
                guard let ip = IPAddress(address), let c = t.country else { return nil }
                return geo.place(ip, country: c)
            }
            addSubview(o)
            overlay = o
        }

        override func viewDidChangeEffectiveAppearance() {
            super.viewDidChangeEffectiveAppearance()
            needsDisplay = true
            overlay?.needsDisplay = true
        }

        // MARK: Position

        private var inset: Double { bounds.width > 400 ? 8 : 2 }

        /// Where the whole map lies. It is bigger than the view when zoomed in.
        func mapRect() -> CGRect {
            let f = camera.frame(width: Double(bounds.width), height: Double(bounds.height), inset: inset)
            return CGRect(x: f.x, y: f.y, width: f.width, height: f.height)
        }

        private func point(lon: Double, lat: Double, in r: CGRect) -> CGPoint {
            let p = Robinson.project(lon: lon, lat: lat)
            return CGPoint(x: r.minX + CGFloat(p.x) * r.width, y: r.minY + CGFloat(p.y) * r.height)
        }

        func zoom(by factor: Double, at p: CGPoint? = nil) {
            let p = p ?? CGPoint(x: bounds.midX, y: bounds.midY)
            camera.zoom(
                by: factor, atX: Double(p.x), y: Double(p.y), width: Double(bounds.width),
                height: Double(bounds.height), inset: inset)
        }

        // MARK: Drawing

        override func draw(_ dirtyRect: NSRect) {
            guard let ctx = NSGraphicsContext.current?.cgContext, let map = map else { return }
            if let s = start, bounds.width > 0 {
                start = nil
                zoom(by: s.factor, at: point(lon: s.lon, lat: s.lat, in: mapRect()))
            }
            let r = mapRect()
            ctx.saveGState()
            ctx.clip(to: bounds)
            // Sea from side to side, but not past the poles, where the map ends.
            ctx.setFillColor(sea.cgColor)
            ctx.fill(CGRect(x: bounds.minX, y: r.minY, width: bounds.width, height: r.height))
            if world == nil { world = MapShapes(map) }
            let detail = camera.zoom > 2 ? geo?.detail : nil
            (detail?.shapes ?? world)?.draw(in: ctx, at: r, visible: bounds) { code in
                // Solid colours, so the sea does not show through.
                let fill: NSColor
                switch self.fill {
                case .allowAll: fill = allowedLand
                case .blockAll: fill = blockedLand
                case .blockedOnly: fill = blocked.contains(code) ? blockedLand : land
                }
                guard code == selected?.country else { return fill }
                return fill.blended(withFraction: 0.35, of: .controlAccentColor) ?? fill
            }
            if camera.zoom > 2.5 { detail?.drawStates(in: ctx, at: r, visible: bounds) }

            // Dots scale with the map, so the smaller menu-bar map stays readable.
            let scale = min(1, max(0.6, Double(bounds.width) / 760))
            dots = MapDot.make(counts, scale: scale) { place in
                let p = self.point(lon: place.lon, lat: place.lat, in: r)
                return (Double(p.x), Double(p.y))
            }
            .filter { bounds.insetBy(dx: -20, dy: -20).contains(CGPoint(x: $0.x, y: $0.y)) }
            for d in dots { draw(d, in: ctx) }
            if camera.zoom > 2.5 { drawNames(detail, in: r) }
            ctx.restoreGState()
        }

        private func draw(_ d: MapDot, in ctx: CGContext) {
            let parts = Decision.allCases.filter { d.counts[$0] > 0 }
            // A dot of several kinds takes the shape of the commonest.
            guard let main = parts.max(by: { d.counts[$0] < d.counts[$1] }) else { return }
            let style = colors[main].marker
            let centre = CGPoint(x: d.x, y: d.y), radius = CGFloat(d.radius * style.size.scale)
            let outline = style.path(at: centre, radius: radius)
            if parts.count == 1 {
                ctx.setFillColor(colors.color(parts[0]).nsColor.cgColor)
                ctx.addPath(outline)
                ctx.fillPath()
            } else {
                // A pie, with a slice for each kind.
                ctx.saveGState()
                ctx.addPath(outline)
                ctx.clip()
                var angle = -CGFloat.pi / 2
                for p in parts {
                    let end = angle + 2 * .pi * CGFloat(d.counts[p]) / CGFloat(d.counts.total)
                    ctx.move(to: centre)
                    ctx.addArc(center: centre, radius: radius * 2, startAngle: angle, endAngle: end, clockwise: false)
                    ctx.closePath()
                    ctx.setFillColor(colors.color(p).nsColor.cgColor)
                    ctx.fillPath()
                    angle = end
                }
                ctx.restoreGState()
            }
            let isSelected = selected?.places.first.map(d.places.contains) == true
            if isSelected || style.border != .none {
                ctx.setStrokeColor(
                    isSelected
                        ? NSColor.labelColor.cgColor : (style.borderColor?.nsColor ?? sea).cgColor)
                ctx.setLineWidth(isSelected ? max(2, CGFloat(style.border.width)) : CGFloat(style.border.width))
                ctx.setLineJoin(.round)
                ctx.addPath(outline)
                ctx.strokePath()
            }
            // A mark, so that colour is not the only sign.
            guard parts.count == 1, radius > 3, parts[0] != .unasked else { return }
            let s = radius * 0.4
            ctx.setStrokeColor(NSColor.white.cgColor)
            ctx.setLineWidth(max(1, radius * 0.22))
            func line(_ a: (CGFloat, CGFloat), _ b: (CGFloat, CGFloat)) {
                ctx.strokeLineSegments(between: [
                    CGPoint(x: centre.x + a.0 * s, y: centre.y + a.1 * s),
                    CGPoint(x: centre.x + b.0 * s, y: centre.y + b.1 * s),
                ])
            }
            if parts[0] == .blocked {
                line((-1, -1), (1, 1))
                line((-1, 1), (1, -1))
            } else {
                line((-1.1, 0.1), (-0.3, 0.9))
                line((-0.3, 0.9), (1.1, -0.8))
            }
        }

        /// Names of the towns with dots, then of states wherever there is room left.
        private func drawNames(_ detail: MapDetail?, in r: CGRect) {
            var taken = dots.map {
                CGRect(x: $0.x - $0.radius, y: $0.y - $0.radius, width: $0.radius * 2, height: $0.radius * 2)
            }
            func write(_ text: String, _ size: CGFloat, _ color: NSColor, _ place: (CGSize) -> CGPoint) {
                let s = NSAttributedString(
                    string: text, attributes: [.font: NSFont.systemFont(ofSize: size), .foregroundColor: color])
                let box = CGRect(origin: place(s.size()), size: s.size())
                guard bounds.contains(box), !taken.contains(where: box.intersects) else { return }
                s.draw(at: box.origin)
                taken.append(box)
            }
            for d in dots {
                guard let first = d.places.first else { continue }
                let name =
                    first.town.isEmpty
                    ? first.local ?? "\(geo?.name(first.country) ?? first.country), exact place unknown" : first.town
                write(name, 11, .labelColor) { CGPoint(x: d.x + d.radius + 3, y: d.y - Double($0.height) / 2) }
            }
            var written = 0
            for l in detail?.labels ?? [] where written < 150 {
                let p = CGPoint(x: r.minX + l.x * r.width, y: r.minY + l.y * r.height)
                guard bounds.contains(p) else { continue }
                written += 1
                write(l.name, 10, .secondaryLabelColor) { CGPoint(x: p.x - $0.width / 2, y: p.y - $0.height / 2) }
            }
        }

        // Quiet colours for light and dark mode, so the coloured dots stand out.
        static let ocean = NSColor(name: nil) { a in
            a.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
                ? NSColor(calibratedWhite: 0.13, alpha: 1)
                : NSColor(calibratedRed: 0.95, green: 0.97, blue: 0.99, alpha: 1)
        }
        static let land = NSColor(name: nil) { a in
            a.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
                ? NSColor(calibratedWhite: 0.27, alpha: 1)
                : NSColor(calibratedRed: 0.78, green: 0.81, blue: 0.85, alpha: 1)
        }
        static let border = NSColor(name: nil) { a in
            a.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
                ? NSColor(calibratedWhite: 0.2, alpha: 1) : NSColor.white
        }

        // MARK: Pointer

        override func scrollWheel(with event: NSEvent) {
            guard zoomable else { return super.scrollWheel(with: event) }
            // Only while the fingers move, not while the scroll runs out.
            guard event.momentumPhase.isEmpty else { return }
            let step = Double(event.scrollingDeltaY) * (event.hasPreciseScrollingDeltas ? 0.01 : 0.12)
            zoom(by: exp(min(0.5, max(-0.5, step))), at: convert(event.locationInWindow, from: nil))
        }

        override func magnify(with event: NSEvent) {
            guard zoomable else { return }
            zoom(by: max(0.2, 1 + Double(event.magnification)), at: convert(event.locationInWindow, from: nil))
        }

        /// The first click counts, even if the window was in the background.
        override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

        override func mouseDown(with event: NSEvent) {
            pressed = convert(event.locationInWindow, from: nil)
            dragged = false
        }

        override func mouseDragged(with event: NSEvent) {
            guard zoomable, let from = pressed else { return }
            let p = convert(event.locationInWindow, from: nil)
            let dx = p.x - from.x, dy = p.y - from.y
            // A slightly shaky click is still a click.
            guard dragged || abs(dx) + abs(dy) > 4 else { return }
            dragged = true
            pressed = p
            camera.pan(
                dx: Double(dx), dy: Double(dy), width: Double(bounds.width), height: Double(bounds.height),
                inset: inset)
        }

        override func mouseUp(with event: NSEvent) {
            defer { pressed = nil }
            guard let p = pressed, !dragged else { return }
            if zoomable, event.clickCount == 2 { return zoom(by: 2, at: p) }
            if let d = MapDot.hit(dots, x: Double(p.x), y: Double(p.y)) {
                return onSelect?(MapSelection(country: d.places[0].country, places: d.places)) ?? ()
            }
            let shapes = camera.zoom > 2 ? geo?.detail?.shapes ?? world : world
            onSelect?(shapes?.country(at: p, map: mapRect()).map { MapSelection(country: $0) })
        }

        override func updateTrackingAreas() {
            super.updateTrackingAreas()
            // It follows the view by itself, so one is enough.
            guard !tracking else { return }
            tracking = true
            addTrackingArea(
                NSTrackingArea(
                    rect: .zero, options: [.mouseMoved, .mouseEnteredAndExited, .activeAlways, .inVisibleRect],
                    owner: self, userInfo: nil))
        }

        override func mouseMoved(with event: NSEvent) {
            let p = convert(event.locationInWindow, from: nil)
            guard let d = MapDot.hit(dots, x: Double(p.x), y: Double(p.y)), let first = d.places.first else {
                return hideHint()
            }
            let country = geo?.name(first.country) ?? first.country
            var name = first.local.map { "\($0), \(country)" } ?? "\(country) (exact place unknown)"
            if d.places.count > 1 { name += " and \(d.places.count - 1) more nearby" }
            showHint(name + "\n" + d.counts.summary, above: d)
        }

        override func mouseExited(with event: NSEvent) { hideHint() }

        private func showHint(_ text: String, above d: MapDot) {
            let label = hint ?? NSTextField(labelWithString: "")
            if hint == nil {
                label.drawsBackground = true
                label.backgroundColor = .windowBackgroundColor
                label.isBordered = true
                label.maximumNumberOfLines = 2
                label.font = .systemFont(ofSize: 12)
                addSubview(label)
                hint = label
            }
            label.stringValue = text
            let size = label.fittingSize
            let x = min(max(4, CGFloat(d.x) - size.width / 2), max(4, bounds.width - size.width - 4))
            var y = CGFloat(d.y - d.radius) - size.height - 6
            if y < 4 { y = CGFloat(d.y + d.radius) + 6 }
            label.frame = CGRect(origin: CGPoint(x: x, y: y), size: size)
            label.isHidden = false
        }

        private func hideHint() { hint?.isHidden = true }
    }

    /// Country outlines, made once at a fixed size and scaled to the view.
    final class MapShapes {
        static let width: CGFloat = 1000
        static let height = width / CGFloat(Robinson.aspect)
        /// Large ones first, so that a country inside another, such as Lesotho, is drawn on top.
        private let countries: [(code: String, path: CGPath, box: CGRect)]

        init(_ map: WorldMap) {
            countries = map.countries.map { c in
                let path = CGMutablePath()
                for ring in c.rings where ring.count > 2 { MapShapes.add(ring, to: path, closed: true) }
                return (c.code, path, path.boundingBoxOfPath)
            }
            .sorted { $0.box.width * $0.box.height > $1.box.width * $1.box.height }
        }

        static func add(_ points: [(Double, Double)], to path: CGMutablePath, closed: Bool) {
            path.addLines(
                between: points.map {
                    let p = Robinson.project(lon: $0.0, lat: $0.1)
                    return CGPoint(x: CGFloat(p.x) * width, y: CGFloat(p.y) * height)
                })
            if closed { path.closeSubpath() }
        }

        /// Draws in the map's own size. `body` gets the visible part and the width of one point.
        static func scaled(
            _ ctx: CGContext, at r: CGRect, visible: CGRect, _ body: (_ visible: CGRect, _ point: CGFloat) -> Void
        ) {
            // The map may be drawn a little taller than its true shape.
            let sx = r.width / width, sy = r.height / height
            ctx.saveGState()
            ctx.translateBy(x: r.minX, y: r.minY)
            ctx.scaleBy(x: sx, y: sy)
            body(
                CGRect(
                    x: (visible.minX - r.minX) / sx, y: (visible.minY - r.minY) / sy,
                    width: visible.width / sx, height: visible.height / sy), 1 / sx)
            ctx.restoreGState()
        }

        func draw(in ctx: CGContext, at r: CGRect, visible: CGRect, fill: (String) -> NSColor) {
            MapShapes.scaled(ctx, at: r, visible: visible) { area, point in
                ctx.setStrokeColor(WorldMapNSView.border.cgColor)
                ctx.setLineWidth((r.width > 1200 ? 1 : 0.6) * point)
                for c in countries where c.box.intersects(area) {
                    ctx.addPath(c.path)
                    ctx.setFillColor(fill(c.code).cgColor)
                    ctx.drawPath(using: .fillStroke)
                }
            }
        }

        func country(at p: CGPoint, map r: CGRect) -> String? {
            let q = CGPoint(
                x: (p.x - r.minX) / (r.width / MapShapes.width), y: (p.y - r.minY) / (r.height / MapShapes.height))
            return countries.last { $0.box.contains(q) && $0.path.contains(q) }?.code
        }
    }

    /// Finer outlines, and states. Loaded the first time the map is zoomed in.
    final class MapDetail {
        let shapes: MapShapes
        /// Names with their position as a fraction of the map.
        let labels: [(name: String, x: CGFloat, y: CGFloat)]
        /// State borders in squares, so that only those in view are drawn.
        private let borders: [(path: CGPath, box: CGRect)]

        init(_ map: WorldMap, _ states: StateMap) {
            shapes = MapShapes(map)
            labels = states.labels.map {
                let p = Robinson.project(lon: $0.lon, lat: $0.lat)
                return ($0.name, CGFloat(p.x), CGFloat(p.y))
            }
            var squares = [Int: CGMutablePath]()
            for line in states.lines {
                guard line.count > 1, let first = line.first else { continue }
                let square = Int((first.0 + 180) / 10) * 100 + Int((first.1 + 90) / 10)
                let path = squares[square] ?? CGMutablePath()
                MapShapes.add(line, to: path, closed: false)
                squares[square] = path
            }
            borders = squares.values.map { ($0, $0.boundingBoxOfPath) }
        }

        func drawStates(in ctx: CGContext, at r: CGRect, visible: CGRect) {
            MapShapes.scaled(ctx, at: r, visible: visible) { area, point in
                ctx.setStrokeColor(WorldMapNSView.border.cgColor)
                ctx.setLineWidth(0.7 * point)
                for b in borders where b.box.intersects(area) {
                    ctx.addPath(b.path)
                    ctx.strokePath()
                }
            }
        }
    }

    extension MarkerStyle {
        /// The marker's outline, drawn the same on both maps and in the legend.
        func path(at c: CGPoint, radius r: CGFloat) -> CGPath {
            let p = CGMutablePath()
            if let corners = corners(radius: Double(r)) {
                p.addLines(between: corners.map { CGPoint(x: c.x + CGFloat($0.x), y: c.y + CGFloat($0.y)) })
                p.closeSubpath()
            } else {
                p.addEllipse(in: CGRect(x: c.x - r, y: c.y - r, width: r * 2, height: r * 2))
            }
            return p
        }
    }
#endif
