#if os(macOS)
    import CInformant
    import DNSParser
    import Foundation
    import InformantCore

    // informant-dns receives open BPF descriptors from informantd, switches to
    // `nobody`, enters a sandbox, and prints "A <ip> <ttl> <server> <name>" for each DNS
    // response that answers a query it saw.
    //
    // `--selftest <ifname>` checks that the sandbox blocks moving a descriptor
    // to another interface, then exits.

    struct Capture {
        var fd: Int32
        var linkHeader: Int
        var bufferLength: Int
    }

    func fail(_ msg: String) -> Never {
        FileHandle.standardError.write(("informant-dns: " + msg + "\n").data(using: .utf8)!)
        exit(1)
    }

    var captures = [Capture]()
    var selftestInterface: String?
    var argv = CommandLine.arguments.dropFirst()
    while let arg = argv.popFirst() {
        if arg == "--selftest" {
            guard let name = argv.popFirst(), PFCompiler.isValidInterfaceName(name) else { fail("bad --selftest") }
            selftestInterface = name
            continue
        }
        let p = arg.split(separator: ":").compactMap { Int($0) }
        guard p.count == 3, (3...18).contains(p[0]), [0, 4, 14].contains(p[1]), (4096...(1 << 20)).contains(p[2]) else {
            fail("bad argument \(arg)")
        }
        captures.append(Capture(fd: Int32(p[0]), linkHeader: p[1], bufferLength: p[2]))
    }
    guard !captures.isEmpty else { fail("no capture descriptors") }

    guard inf_drop_privileges() == 0 else { fail("could not drop privileges") }

    // No ioctls: the helper can read its descriptors but not change them.
    let profile = """
        (version 1)
        (deny default)
        (allow file-read-metadata)
        (allow file-read* (subpath "/usr/lib") (subpath "/System/Library") (subpath "/private/var/db/timezone"))
        (allow sysctl-read)
        """
    var err = [CChar](repeating: 0, count: 256)
    let errLen = err.count
    guard inf_sandbox(profile, &err, errLen) == 0 else { fail("sandbox: \(String(cString: err))") }

    if let name = selftestInterface {
        let rc = inf_bpf_try_reconfigure(captures[0].fd, name)
        print(rc == 0 ? "selftest: reconfigure ALLOWED" : "selftest: reconfigure denied (errno \(rc))")
        print("selftest: uid \(getuid()) euid \(geteuid())")
        exit(rc == 0 ? 2 : 0)
    }

    var pfds = captures.map { pollfd(fd: $0.fd, events: Int16(POLLIN), revents: 0) }
    var buffers = captures.map { [UInt8](repeating: 0, count: $0.bufferLength) }
    var tracker = DNSQueryTracker()
    let out = FileHandle.standardOutput

    while true {
        let count = nfds_t(pfds.count)
        let r = poll(&pfds, count, -1)
        if r < 0 {
            if errno == EINTR { continue }
            fail("poll failed")
        }
        var batch = ""
        let now = Date()
        for i in pfds.indices where pfds[i].revents != 0 {
            if pfds[i].revents & Int16(POLLIN) == 0 { fail("capture descriptor closed") }
            let n = buffers[i].withUnsafeMutableBytes { read(captures[i].fd, $0.baseAddress, $0.count) }
            if n <= 0 { continue }
            let buf = buffers[i][0..<n]
            for frame in PacketParser.bpfFrames(buf) {
                guard let d = PacketParser.udp(frame: frame, linkHeaderLength: captures[i].linkHeader) else { continue }
                for a in tracker.process(d, now: now) {
                    batch += HelperProtocol.dnsLine(ip: a.address, ttl: a.ttl, server: d.source, name: a.name)
                }
            }
        }
        if !batch.isEmpty { out.write(batch.data(using: .utf8)!) }
    }
#else
    print("informant-dns only runs on macOS")
#endif
