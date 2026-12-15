#if os(macOS)
    import AppKit

    if CommandLine.arguments.count > 1, CommandLine.arguments[1] == "--cli" {
        exit(CLI.main(Array(CommandLine.arguments.dropFirst(2))))
    }

    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.delegate = delegate
    app.setActivationPolicy(.accessory)
    app.run()
#else
    print("Informant only runs on macOS")
#endif
