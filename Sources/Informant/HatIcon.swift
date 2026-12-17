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

        /// The hat's bounds in the drawing.
        private static let box = CGRect(x: 60, y: 230, width: 904, height: 552)

        private static let crown = path(
            [262, 566],
            [
                [270, 430, 290, 310, 340, 256], [384, 210, 454, 244, 512, 280], [570, 244, 640, 210, 684, 256],
                [734, 310, 754, 430, 762, 566], [610, 612, 414, 612, 262, 566],
            ])
        private static let band = path(
            [262, 566],
            [
                [414, 612, 610, 612, 762, 566], [762, 566, 768, 656, 768, 656], [610, 704, 414, 704, 256, 656],
            ])
        private static let brim = path(
            [256, 656],
            [
                [414, 704, 610, 704, 768, 656], [836, 640, 900, 628, 944, 636], [968, 641, 966, 664, 946, 676],
                [830, 748, 680, 782, 512, 782], [344, 782, 194, 748, 78, 676], [58, 664, 56, 641, 80, 636],
                [124, 628, 188, 640, 256, 656],
            ])

        private static func path(_ start: [CGFloat], _ curves: [[CGFloat]]) -> CGPath {
            let p = CGMutablePath()
            p.move(to: CGPoint(x: start[0], y: start[1]))
            for c in curves {
                p.addCurve(
                    to: CGPoint(x: c[4], y: c[5]), control1: CGPoint(x: c[0], y: c[1]),
                    control2: CGPoint(x: c[2], y: c[3]))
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
