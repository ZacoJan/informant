import Foundation

/// The curved path of one traffic arrow, in map coordinates with y down.
/// Curves bow to the left of their direction, so the two directions between
/// the same places never cover each other.
public struct TrafficArrow {
    public struct Point: Equatable {
        public var x: Double
        public var y: Double

        public init(x: Double, y: Double) {
            self.x = x
            self.y = y
        }
    }

    /// Blocked arrows stop here.
    public static let blockedEnd = 0.6

    private let a: Point
    private let c1: Point
    private let c2: Point
    private let b: Point
    /// Horizontal shifts to draw the arrow at. There are two if it leaves the
    /// map on one side and comes back on the other, as across the Pacific.
    public let shifts: [Double]

    /// `unit` is the width of the map before zooming in, which sets the size of loops.
    public init(from: Point, to: Point, mapWidth w: Double, mapHeight h: Double, unit: Double? = nil) {
        let unit = unit ?? w
        a = from
        var end = to
        var shifts = [0.0]
        if abs(to.x - from.x) > w / 2 {
            let s = to.x > from.x ? -w : w
            end.x += s
            shifts.append(-s)
        }
        self.shifts = shifts
        b = end
        let dx = end.x - from.x, dy = end.y - from.y
        let length = (dx * dx + dy * dy).squareRoot()
        if length <= unit * 0.012 {
            // Too close to see: go round in a loop.
            let r = unit * 0.05
            c1 = Point(x: from.x - r, y: from.y - 1.4 * r)
            c2 = Point(x: end.x + r, y: end.y - 1.4 * r)
        } else {
            let bow = min(0.24 * length, 0.16 * w)
            let nx = dy / length * bow, ny = -dx / length * bow
            func inside(_ y: Double) -> Double { min(max(y, 0), h) }
            c1 = Point(x: from.x + dx / 3 + nx, y: inside(from.y + dy / 3 + ny))
            c2 = Point(x: from.x + dx * 2 / 3 + nx, y: inside(from.y + dy * 2 / 3 + ny))
        }
    }

    public func point(at t: Double) -> Point {
        let u = 1 - t
        func mix(_ a: Double, _ b: Double, _ c: Double, _ d: Double) -> Double {
            u * u * u * a + 3 * u * u * t * b + 3 * u * t * t * c + t * t * t * d
        }
        return Point(x: mix(a.x, c1.x, c2.x, b.x), y: mix(a.y, c1.y, c2.y, b.y))
    }

    /// Unit vector in the direction of flight.
    private func heading(at t: Double) -> Point {
        let p = point(at: max(0, t - 0.01)), q = point(at: min(1, t + 0.01))
        let dx = q.x - p.x, dy = q.y - p.y
        let l = (dx * dx + dy * dy).squareRoot()
        return l > 0 ? Point(x: dx / l, y: dy / l) : Point(x: 1, y: 0)
    }

    /// Outline of the line between two points of the path, with a width that
    /// changes evenly from one end to the other.
    public func ribbon(from t0: Double, to t1: Double, startWidth: Double, endWidth: Double) -> [Point] {
        // Zoomed in, a long path needs more points to stay smooth.
        let dx = b.x - a.x, dy = b.y - a.y
        let full = min(400, max(48, (dx * dx + dy * dy).squareRoot() / 25))
        let steps = max(2, Int((t1 - t0) * full))
        var left = [Point](), right = [Point]()
        for i in 0...steps {
            let f = Double(i) / Double(steps)
            let t = t0 + (t1 - t0) * f
            let p = point(at: t), d = heading(at: t)
            let half = (startWidth + (endWidth - startWidth) * f) / 2
            left.append(Point(x: p.x + d.y * half, y: p.y - d.x * half))
            right.append(Point(x: p.x - d.y * half, y: p.y + d.x * half))
        }
        return left + right.reversed()
    }

    /// An arrowhead with its tip at `t` along the path, pointing the way of flight.
    public func head(at t: Double = 1, size: Double) -> [Point] {
        let d = heading(at: t), b = point(at: t)
        return [
            b, Point(x: b.x - d.x * size - d.y * size * 0.6, y: b.y - d.y * size + d.x * size * 0.6),
            Point(x: b.x - d.x * size + d.y * size * 0.6, y: b.y - d.y * size - d.x * size * 0.6),
        ]
    }
}
