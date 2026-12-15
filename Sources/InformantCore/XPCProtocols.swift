#if canImport(ObjectiveC)
    import Foundation

    /// The daemon's XPC interface. Requests and replies are JSON-encoded.
    /// `authorization` carries admin approval for protected requests.
    @objc public protocol DaemonXPCProtocol {
        func request(_ data: Data, authorization: Data?, reply: @escaping (Data) -> Void)
    }

    /// The app's XPC interface, used by the daemon to push events.
    @objc public protocol ClientXPCProtocol {
        func event(_ data: Data)
    }
#endif
