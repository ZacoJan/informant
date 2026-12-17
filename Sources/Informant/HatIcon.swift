#if os(macOS)
    import AppKit

    /// Informant's hat. The shapes match Resources/icon.svg.
    enum HatIcon {
        enum Style {
            case normal
            /// Fail-closed: the band is filled in.
            case solid
            /// Panic mode: only an outline, since nothing is filtered.
            case outline
        }

        /// Tipped forward, as in the icon.
        private static let tilt = CGAffineTransform(rotationAngle: 10 * .pi / 180)

        private static let crown = path(
            [270, 600],
            [
                [274, 500, 288, 388, 326, 316], [344, 280, 384, 268, 428, 280], [478, 294, 520, 296, 566, 272],
                [620, 244, 690, 244, 722, 292], [762, 356, 776, 470, 786, 586], [640, 634, 420, 644, 270, 600],
            ])
        private static let band = path(
            [270, 600],
            [
                [420, 644, 640, 634, 786, 586], [786, 586, 792, 634, 792, 634], [640, 684, 420, 694, 266, 648],
            ])
        private static let brim = path(
            [266, 648],
            [
                [420, 694, 640, 684, 792, 634], [868, 634, 938, 654, 990, 694], [1012, 714, 996, 732, 966, 730],
                [850, 722, 720, 790, 520, 792], [326, 794, 150, 742, 42, 634], [22, 608, 40, 592, 68, 602],
                [132, 626, 200, 640, 266, 648],
            ])

        private static let box = crown.boundingBoxOfPath.union(brim.boundingBoxOfPath)

        private static func path(_ start: [CGFloat], _ curves: [[CGFloat]]) -> CGPath {
            let p = CGMutablePath()
            p.move(to: CGPoint(x: start[0], y: start[1]), transform: tilt)
            for c in curves {
                p.addCurve(
                    to: CGPoint(x: c[4], y: c[5]), control1: CGPoint(x: c[0], y: c[1]),
                    control2: CGPoint(x: c[2], y: c[3]), transform: tilt)
            }
            p.closeSubpath()
            return p
        }

        /// A template image, which macOS tints for the menu bar, light or dark.
        static func image(_ style: Style = .normal, width: CGFloat = 20) -> NSImage {
            let scale = width / box.width
            let size = NSSize(width: width, height: (box.height * scale).rounded(.up))
            let image = NSImage(size: size, flipped: true) { _ in
                guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
                ctx.scaleBy(x: scale, y: scale)
                ctx.translateBy(x: -box.minX, y: -box.minY)
                for p in style == .normal ? [crown, brim] : [crown, band, brim] { ctx.addPath(p) }
                if style == .outline {
                    // Half of the line lies outside the shape, so keep it thin and inside the image.
                    ctx.clip()
                    for p in [crown, brim] { ctx.addPath(p) }
                    ctx.setStrokeColor(.black)
                    ctx.setLineWidth(2.2 / scale)
                    ctx.strokePath()
                } else {
                    ctx.setFillColor(.black)
                    ctx.fillPath()
                }
                return true
            }
            image.isTemplate = true
            image.accessibilityDescription = "Informant"
            return image
        }
    }
#endif
