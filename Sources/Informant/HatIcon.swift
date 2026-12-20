#if os(macOS)
    import AppKit

    /// Informant's hat. The shapes match Resources/icon.svg.
    enum HatIcon {
        enum Style {
            case normal
            /// Fail-closed: the band is filled in.
            case solid
            /// Promiscuous mode: green, since everything is let through.
            case panic
            /// Paranoid mode: red.
            case paranoid
        }

        /// A fedora of straight lines, seen from the front. The band is the gap between
        /// the crown and the brim.
        private static let crown = path([(512, 240), (677, 296), (739, 542), (512, 621), (285, 542), (347, 296)])
        private static let band = path([(285, 542), (512, 621), (739, 542), (775, 576), (512, 666), (249, 576)])
        private static let brim = path([
            (221, 576), (249, 576), (512, 666), (775, 576), (803, 576), (954, 612), (658, 764), (557, 794),
            (467, 794), (366, 764), (70, 612),
        ])

        private static let box = crown.boundingBoxOfPath.union(brim.boundingBoxOfPath)

        private static func path(_ corners: [(CGFloat, CGFloat)]) -> CGPath {
            let p = CGMutablePath()
            p.addLines(between: corners.map { CGPoint(x: $0.0, y: $0.1) })
            p.closeSubpath()
            return p
        }

        /// For the menu bar. Normal and fail-closed are template images, which macOS tints for
        /// light and dark menu bars. Promiscuous mode is green and paranoid mode red, to be noticed.
        static func image(_ style: Style = .normal, width: CGFloat = 20) -> NSImage {
            let scale = width / box.width
            let size = NSSize(width: width, height: (box.height * scale).rounded(.up))
            let image = NSImage(size: size, flipped: true) { _ in
                guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
                ctx.scaleBy(x: scale, y: scale)
                ctx.translateBy(x: -box.minX, y: -box.minY)
                for p in style == .solid ? [crown, band, brim] : [crown, brim] { ctx.addPath(p) }
                let color: NSColor? = style == .panic ? .systemGreen : style == .paranoid ? .systemRed : nil
                ctx.setFillColor(color?.cgColor ?? .black)
                ctx.fillPath()
                return true
            }
            image.isTemplate = style != .panic && style != .paranoid
            image.accessibilityDescription =
                style == .panic
                ? "Informant, promiscuous mode" : style == .paranoid ? "Informant, paranoid mode" : "Informant"
            return image
        }
    }
#endif
