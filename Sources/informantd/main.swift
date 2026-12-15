#if os(macOS)
    import Foundation

    guard getuid() == 0 else {
        FileHandle.standardError.write("informantd must run as root (it is started by launchd)\n".data(using: .utf8)!)
        exit(1)
    }
    signal(SIGPIPE, SIG_IGN)

    let daemon = Daemon()
    Daemon.queue.sync { daemon.start() }

    var signalSources: [DispatchSourceSignal] = []
    for sig in [SIGTERM, SIGINT] {
        signal(sig, SIG_IGN)
        let src = DispatchSource.makeSignalSource(signal: sig, queue: Daemon.queue)
        src.setEventHandler {
            daemon.shutdown()
            exit(0)
        }
        src.resume()
        signalSources.append(src)
    }

    dispatchMain()
#else
    print("informantd only runs on macOS")
#endif
