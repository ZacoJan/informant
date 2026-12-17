#if os(macOS)
    import AppKit
    import SwiftUI

    /// A floating panel whose buttons work at the first click while another app is in front.
    /// macOS otherwise uses up that click to bring the panel or its app forward.
    final class ClickPanel: NSPanel {
        /// Called for Escape.
        var onEscape: (() -> Void)?

        override var canBecomeKey: Bool { true }

        override func sendEvent(_ event: NSEvent) {
            if event.type == .leftMouseDown && !isKeyWindow { makeKey() }
            super.sendEvent(event)
        }

        override func cancelOperation(_ sender: Any?) { onEscape?() }
    }

    /// The content of a `ClickPanel`.
    final class ClickHostingView<V: View>: NSHostingView<V> {
        override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    }

    /// The map under the menu-bar icon. Not an `NSPopover`: that only works properly if the app
    /// is activated, and macOS may do so late or not at all, which closed it or lost a click.
    final class MapPanel {
        let panel: ClickPanel
        private weak var button: NSStatusBarButton?
        private var monitors = [Any]()
        private var appSwitch: NSObjectProtocol?
        private let closed: () -> Void

        init<V: View>(_ view: V, size: NSSize, under button: NSStatusBarButton, closed: @escaping () -> Void) {
            self.button = button
            self.closed = closed
            let frame = NSRect(origin: .zero, size: size)
            panel = ClickPanel(
                contentRect: frame, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
            panel.title = "Informant map"
            panel.level = .statusBar  // below menus
            panel.isReleasedWhenClosed = false
            panel.hidesOnDeactivate = false
            panel.isOpaque = false
            panel.backgroundColor = .clear
            panel.hasShadow = true
            panel.collectionBehavior = [.transient, .fullScreenAuxiliary]
            let back = NSVisualEffectView(frame: frame)
            back.material = .popover
            back.state = .active
            back.wantsLayer = true
            back.layer?.cornerRadius = 10
            back.layer?.masksToBounds = true
            let host = ClickHostingView(rootView: view)
            host.frame = back.bounds
            host.autoresizingMask = [.width, .height]
            back.addSubview(host)
            panel.contentView = back
            panel.onEscape = { [weak self] in self?.close() }
        }

        func show(size: NSSize) {
            resize(to: size)
            panel.orderFrontRegardless()
            panel.makeKey()
            let opened = ProcessInfo.processInfo.systemUptime
            let clicks: NSEvent.EventTypeMask = [.leftMouseDown, .rightMouseDown]
            // A click in another app closes the map, but not the one that opened it.
            if let m = NSEvent.addGlobalMonitorForEvents(
                matching: clicks, handler: { [weak self] e in if e.timestamp > opened { self?.close() } })
            {
                monitors.append(m)
            }
            // So does one in another window of Informant. The icon opens and closes it by itself.
            if let m = NSEvent.addLocalMonitorForEvents(
                matching: clicks,
                handler: { [weak self] e in
                    if let self = self, let w = e.window, w !== self.panel, w !== self.button?.window { self.close() }
                    return e
                })
            {
                monitors.append(m)
            }
            appSwitch = NSWorkspace.shared.notificationCenter.addObserver(
                forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main
            ) { [weak self] _ in self?.close() }
        }

        /// Centred under the icon, as far as the screen allows.
        func resize(to size: NSSize) {
            guard let icon = button?.window?.frame else { return }
            let screen = (button?.window?.screen ?? NSScreen.main)?.visibleFrame ?? .zero
            let x = min(icon.midX - size.width / 2, screen.maxX - size.width - 8)
            panel.setFrame(
                NSRect(
                    x: max(screen.minX + 8, x), y: icon.minY - size.height - 6,
                    width: size.width, height: size.height), display: true)
        }

        func close() {
            guard !monitors.isEmpty || appSwitch != nil else { return }
            monitors.forEach(NSEvent.removeMonitor)
            monitors = []
            if let a = appSwitch { NSWorkspace.shared.notificationCenter.removeObserver(a) }
            appSwitch = nil
            panel.orderOut(nil)
            closed()
        }
    }
#endif
