/// Which part of the map is shown. Zoom 1 shows the whole world.
public struct MapCamera: Equatable, Sendable {
    public static let maxZoom = 40.0

    public private(set) var zoom = 1.0
    /// The middle of the view, as a fraction of the whole map.
    public private(set) var x = 0.5
    public private(set) var y = 0.5

    public init() {}

    /// Where the whole map lies in a view, in the view's coordinates. It is
    /// bigger than the view when zoomed in.
    public func frame(width w: Double, height h: Double, inset: Double) -> (
        x: Double, y: Double, width: Double, height: Double
    ) {
        let base = MapCamera.base(width: w, height: h, inset: inset)
        let mw = base.width * zoom, mh = base.height * zoom
        // A map smaller than the view stays in the middle of it. A bigger one covers it.
        func origin(_ centre: Double, _ size: Double, _ view: Double) -> Double {
            size <= view ? (view - size) / 2 : min(0, max(view - size, view / 2 - centre * size))
        }
        return (origin(x, mw, w), origin(y, mh, h), mw, mh)
    }

    /// How much taller than its true shape the map may be drawn, to fill a tall view.
    public static let maxStretch = 1.12

    private static func base(width w: Double, height h: Double, inset: Double) -> (width: Double, height: Double) {
        let bw = max(1, w - inset * 2), bh = max(1, h - inset * 2)
        let width = min(bw, bh * Robinson.aspect)
        return (width, min(bh, width / Robinson.aspect * maxStretch))
    }

    /// Zooms by a factor and keeps the point of the map at (px, py) where it is.
    public mutating func zoom(
        by factor: Double, atX px: Double, y py: Double, width w: Double, height h: Double, inset: Double
    ) {
        guard factor.isFinite, factor > 0 else { return }
        let f = frame(width: w, height: h, inset: inset)
        let fx = (px - f.x) / f.width, fy = (py - f.y) / f.height
        zoom = min(MapCamera.maxZoom, max(1, zoom * factor))
        let base = MapCamera.base(width: w, height: h, inset: inset)
        x = fx + (w / 2 - px) / (base.width * zoom)
        y = fy + (h / 2 - py) / (base.height * zoom)
        settle(width: w, height: h, inset: inset)
    }

    /// Moves the map with the pointer.
    public mutating func pan(dx: Double, dy: Double, width w: Double, height h: Double, inset: Double) {
        guard dx.isFinite, dy.isFinite else { return }
        let f = frame(width: w, height: h, inset: inset)
        x -= dx / f.width
        y -= dy / f.height
        settle(width: w, height: h, inset: inset)
    }

    /// Takes the centre from what is really shown, so that dragging past an
    /// edge does not have to be undone first.
    private mutating func settle(width w: Double, height h: Double, inset: Double) {
        let f = frame(width: w, height: h, inset: inset)
        x = (w / 2 - f.x) / f.width
        y = (h / 2 - f.y) / f.height
    }
}
