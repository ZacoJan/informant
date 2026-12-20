#if os(macOS)
    import AppKit
    import InformantCore
    import SwiftUI

    /// SwiftUI's `State`. Written as `@State`, newer SDKs use a macro that comes
    /// only with Xcode, so this keeps the Command Line Tools enough to build.
    typealias ViewState<Value> = SwiftUI.State<Value>

    /// This user's choices for the app: its looks, notifications and update checks.
    /// The daemon has no part in them, so changes need no admin approval.
    final class Preferences: ObservableObject {
        @Published var theme = AppTheme.system {
            didSet {
                store?.set(theme.rawValue, forKey: "theme")
                applyTheme()
            }
        }
        @Published var mapColors = MapColors() {
            didSet { if let d = try? JSONEncoder().encode(mapColors) { store?.set(d, forKey: "mapColors") } }
        }
        /// What a popup starts with.
        @Published var promptDefaults = PromptDefaults() {
            didSet { if let d = try? JSONEncoder().encode(promptDefaults) { store?.set(d, forKey: "promptDefaults") } }
        }
        /// The country this Mac is in. Nil means it is worked out from the time zone.
        @Published var homeCountry: String? { didSet { store?.set(homeCountry, forKey: "homeCountry") } }

        /// Shows the welcome message, once, after the first install.
        @Published var showWelcome = false

        /// Shows the connections beside the menu-bar map.
        @Published var popoverConnections = false {
            didSet { store?.set(popoverConnections, forKey: "popoverConnections") }
        }

        /// A notification when an app contacts a server on a threat list.
        @Published var threatAlerts = true { didSet { store?.set(threatAlerts, forKey: "threatAlerts") } }
        /// macOS does not let Informant show notifications. Not saved.
        @Published var notificationsOff = false

        @Published var checksForUpdates = true {
            didSet {
                store?.set(checksForUpdates, forKey: "checksForUpdates")
                if !checksForUpdates { newVersion = nil }
            }
        }
        /// A release newer than this one. Not saved.
        @Published var newVersion: String?
        var skippedVersion: String? { didSet { store?.set(skippedVersion, forKey: "skippedVersion") } }
        var lastUpdateCheck: Date? { didSet { store?.set(lastUpdateCheck, forKey: "lastUpdateCheck") } }

        /// The page shown in the window. Not saved.
        @Published var tab = MainTab.connections
        /// Which connections that page lists. Not saved.
        @Published var connectionFilter = ConnectionFilter.all

        private let store: UserDefaults?

        /// Without a store nothing is saved (used by `--cli render`).
        init(store: UserDefaults?) {
            self.store = store
            guard let s = store else { return }
            // Setting a property here does not run its didSet.
            if let t = s.string(forKey: "theme").flatMap({ AppTheme(rawValue: $0) }) { theme = t }
            if let d = s.data(forKey: "mapColors"), let c = try? IPC.decodeUntrusted(MapColors.self, from: d) {
                mapColors = c
            }
            if let d = s.data(forKey: "promptDefaults"),
                let p = try? IPC.decodeUntrusted(PromptDefaults.self, from: d)
            {
                promptDefaults = p
            }
            homeCountry = s.string(forKey: "homeCountry")
            popoverConnections = s.bool(forKey: "popoverConnections")
            if s.object(forKey: "threatAlerts") != nil { threatAlerts = s.bool(forKey: "threatAlerts") }
            if s.object(forKey: "checksForUpdates") != nil { checksForUpdates = s.bool(forKey: "checksForUpdates") }
            skippedVersion = s.string(forKey: "skippedVersion")
            lastUpdateCheck = s.object(forKey: "lastUpdateCheck") as? Date
        }

        /// True the first time it is called for this user.
        func isFirstRun() -> Bool {
            guard let s = store, !s.bool(forKey: "welcomed") else { return false }
            s.set(true, forKey: "welcomed")
            return true
        }

        func applyTheme() {
            switch theme {
            case .system: NSApp.appearance = nil
            case .light: NSApp.appearance = NSAppearance(named: .aqua)
            case .dark: NSApp.appearance = NSAppearance(named: .darkAqua)
            }
        }

        /// This Mac's position on the map, where arrows start or end.
        func home(_ geo: GeoNames) -> (lon: Double, lat: Double)? {
            if homeCountry == nil, let p = Preferences.timeZonePlace { return p }
            guard let code = homeCountry ?? Locale.current.regionCode, let c = geo.map?.country(code) else {
                return nil
            }
            return (c.labelLon, c.labelLat)
        }

        private static let timeZonePlace: (lon: Double, lat: Double)? = {
            guard let table = try? String(contentsOfFile: TimeZonePlace.table, encoding: .utf8) else { return nil }
            return TimeZonePlace.coordinate(zone: TimeZone.current.identifier, table: table)
        }()
    }

    extension HexColor {
        var color: Color { Color(.sRGB, red: red, green: green, blue: blue, opacity: 1) }
        var nsColor: NSColor {
            NSColor(srgbRed: CGFloat(red), green: CGFloat(green), blue: CGFloat(blue), alpha: 1)
        }

        init?(_ c: CGColor) {
            guard let space = CGColorSpace(name: CGColorSpace.sRGB),
                let parts = c.converted(to: space, intent: .defaultIntent, options: nil)?.components, parts.count >= 3
            else { return nil }
            self.init(red: Double(parts[0]), green: Double(parts[1]), blue: Double(parts[2]))
        }
    }

    /// A colour button that opens the macOS colour picker.
    struct ColorWell: View {
        let title: String
        let color: HexColor
        let set: (HexColor) -> Void

        var body: some View {
            ColorPicker(
                title,
                selection: Binding<CGColor>(
                    get: { color.nsColor.cgColor }, set: { if let c = HexColor($0), c != color { set(c) } }),
                supportsOpacity: false)
        }
    }
#endif
