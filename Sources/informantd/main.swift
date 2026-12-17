#if os(macOS)
    import Foundation

    guard getuid() == 0 else {
        FileHandle.standardError.write("informantd must run as root (it is started by launchd)\n".data(using: .utf8)!)
        exit(1)
    }
    signal(SIGPIPE, SIG_IGN)

    let daemon = Daemon()
    // Before the start, which can take a while: a stop request during it waits for
    // the end, and then removes the pf rules that were just loaded.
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
    Daemon.queue.sync { daemon.start() }

    dispatchMain()
#else
    print("informantd only runs on macOS")
#endif
