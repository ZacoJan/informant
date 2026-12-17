#if os(macOS)
    import AppKit
    import InformantCore
    import UserNotifications

    /// Shows macOS notifications. Asks for permission the first time there is
    /// something to say, not at launch.
    final class Notifier: NSObject, UNUserNotificationCenterDelegate {
        enum Subject: String { case threat, update }

        private let prefs: Preferences
        private let open: (Subject) -> Void
        /// macOS ends a program that asks for this without being an app.
        private let available = Bundle.main.bundleIdentifier != nil

        init(prefs: Preferences, open: @escaping (Subject) -> Void) {
            self.prefs = prefs
            self.open = open
            super.init()
            if available { UNUserNotificationCenter.current().delegate = self }
        }

        func show(_ subject: Subject, title: String, body: String) {
            guard available else { return }
            let center = UNUserNotificationCenter.current()
            center.requestAuthorization(options: [.alert]) { [weak self] allowed, _ in
                DispatchQueue.main.async { self?.prefs.notificationsOff = !allowed }
                guard allowed else { return }
                let content = UNMutableNotificationContent()
                content.title = title
                content.body = body
                center.add(
                    UNNotificationRequest(
                        identifier: subject.rawValue + UUID().uuidString, content: content, trigger: nil))
            }
        }

        // Also while Informant's own window is in front.
        func userNotificationCenter(
            _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
            withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void
        ) { done([.banner, .list]) }

        func userNotificationCenter(
            _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
            withCompletionHandler done: @escaping () -> Void
        ) {
            let id = response.notification.request.identifier
            DispatchQueue.main.async { [open] in
                open(id.hasPrefix(Subject.update.rawValue) ? .update : .threat)
                done()
            }
        }
    }
#endif
