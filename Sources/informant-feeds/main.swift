#if os(macOS)
    import CInformant
    import Foundation
    import InformantCore

    // informant-feeds <https-url>
    // informant-feeds networks <number,number,...>
    //
    // Switches to `nobody` and enters a sandbox (outbound HTTPS only, no file
    // writes). The first form downloads one blocklist and prints its valid
    // entries, then "# end <count>". The second downloads the routing table and
    // prints the address ranges of those networks, then "# end <count>".

    func fail(_ msg: String) -> Never {
        print("error: \(msg)")
        exit(1)
    }

    let args = CommandLine.arguments
    let usage = "usage: informant-feeds https://... | networks <number,...>"
    var networks: Set<UInt32>?
    if args.count == 3, args[1] == "networks" {
        let parts = args[2].split(separator: ",")
        let numbers = parts.compactMap { ASN.parse(String($0)) }
        guard !numbers.isEmpty, numbers.count == parts.count else { fail(usage) }
        networks = Set(numbers)
    } else if args.count != 2 {
        fail(usage)
    }
    let address = networks == nil ? args[1] : FeedCatalog.networkTableURL
    let maxBytes = networks == nil ? FeedCatalog.maxDownloadBytes : FeedCatalog.maxTableDownloadBytes
    guard let url = try? ListSource.checkedURL(address) else { fail(usage) }

    /// Where the name leads right now. A public name can point at a private address.
    func leadsToPrivateAddress(_ url: URL) -> Bool {
        guard let host = url.host else { return true }
        let bare = host.hasPrefix("[") ? String(host.dropFirst().dropLast()) : host
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        var list: UnsafeMutablePointer<addrinfo>?
        // A name that does not resolve fails later, with a better message.
        guard getaddrinfo(bare, "443", &hints, &list) == 0 else { return false }
        defer { freeaddrinfo(list) }
        var next = list
        while let a = next {
            var text = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let size = socklen_t(text.count)
            guard getnameinfo(a.pointee.ai_addr, a.pointee.ai_addrlen, &text, size, nil, 0, NI_NUMERICHOST) == 0,
                isPublicAddress(String(cString: text))
            else { return true }
            next = a.pointee.ai_next
        }
        return false
    }

    func isPublicAddress(_ text: String) -> Bool {
        IPAddress(text.split(separator: "%").first.map(String.init) ?? "").map(ListSource.isPublic) ?? false
    }

    if getuid() == 0 {
        guard inf_drop_privileges() == 0 else { fail("could not drop privileges") }
    }

    let profile = """
        (version 1)
        (deny default)
        (import "system.sb")
        (allow file-read*)
        (allow sysctl-read)
        (allow network-outbound (remote tcp "*:443"))
        (allow network-outbound (literal "/private/var/run/mDNSResponder"))
        (allow mach-lookup
            (global-name "com.apple.trustd")
            (global-name "com.apple.trustd.agent")
            (global-name "com.apple.SecurityServer")
            (global-name "com.apple.dnssd.service")
            (global-name "com.apple.networkd")
            (global-name "com.apple.nehelper")
            (global-name "com.apple.nesessionmanager.content-filter")
            (global-name "com.apple.symptomsd")
            (global-name "com.apple.usymptomsd")
            (global-name "com.apple.cfnetwork.cfnetworkagent")
            (global-name "com.apple.system.opendirectoryd.libinfo")
            (global-name "com.apple.SystemConfiguration.configd")
            (global-name "com.apple.SystemConfiguration.DNSConfiguration")
            (global-name "com.apple.logd")
            (global-name "com.apple.diagnosticd"))
        (allow ipc-posix-shm-read*)
        """
    var err = [CChar](repeating: 0, count: 256)
    let errLen = err.count
    guard inf_sandbox(profile, &err, errLen) == 0 else { fail("sandbox: \(String(cString: err))") }

    let privateAddress = "the link leads to a private address"

    final class Downloader: NSObject, URLSessionDataDelegate {
        private var redirects = 0
        var data = Data()
        var error: String?
        let done = DispatchSemaphore(value: 0)

        func urlSession(
            _ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                error = "HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)"
                return completionHandler(.cancel)
            }
            // Asked for uncompressed data. Anything else could unpack to far more than it looks.
            if let e = http.value(forHTTPHeaderField: "Content-Encoding")?.lowercased(), !e.isEmpty, e != "identity" {
                error = "unexpected compression"
                return completionHandler(.cancel)
            }
            if response.expectedContentLength > Int64(maxBytes) {
                error = "feed larger than \(maxBytes) bytes"
                return completionHandler(.cancel)
            }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
            guard error == nil else { return }
            guard data.count + chunk.count <= maxBytes else {
                error = "feed larger than \(maxBytes) bytes"
                data = Data()
                return dataTask.cancel()
            }
            data.append(chunk)
        }

        // Certificates are checked as usual. Requests to sign in are refused.
        func urlSession(
            _ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust {
                return completionHandler(.performDefaultHandling, nil)
            }
            error = "the link needs a sign-in"
            completionHandler(.cancelAuthenticationChallenge, nil)
        }

        // A redirect must pass the same checks as the link itself.
        func urlSession(
            _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
        ) {
            redirects += 1
            guard redirects <= 5, let next = request.url, (try? ListSource.checkedURL(next.absoluteString)) != nil,
                !leadsToPrivateAddress(next)
            else {
                error = "the link redirects somewhere that is not allowed"
                completionHandler(nil)
                return task.cancel()
            }
            completionHandler(request)
        }

        // The name may have changed its address since it was checked, so check
        // the one that was really used. Called before didCompleteWithError.
        func urlSession(
            _ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics
        ) {
            for t in metrics.transactionMetrics where !t.isProxyConnection {
                if let a = t.remoteAddress, !isPublicAddress(a) { error = privateAddress }
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError e: Error?) {
            if let e = e, error == nil { error = e.localizedDescription }
            done.signal()
        }
    }

    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = 30
    config.timeoutIntervalForResource = networks == nil ? 60 : 240
    config.httpCookieStorage = nil
    config.urlCache = nil
    config.urlCredentialStorage = nil
    config.tlsMinimumSupportedProtocolVersion = .TLSv12
    config.httpAdditionalHeaders = ["User-Agent": "Informant-feeds/1", "Accept-Encoding": "identity"]
    if leadsToPrivateAddress(url) { fail(privateAddress) }
    let delegate = Downloader()
    let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    session.dataTask(with: url).resume()
    if delegate.done.wait(timeout: .now() + config.timeoutIntervalForResource + 5) == .timedOut { fail("timed out") }

    if let e = delegate.error { fail(e) }
    var out: String
    let count: Int
    if let wanted = networks {
        final class Scan { var table: ASNTableScanner; init(_ t: ASNTableScanner) { table = t } }
        let scan = Scan(ASNTableScanner(wanted: wanted))
        let size = delegate.data.withUnsafeBytes { raw in
            inf_gunzip(
                raw.bindMemory(to: UInt8.self).baseAddress, raw.count, FeedCatalog.maxTableBytes,
                Unmanaged.passUnretained(scan).toOpaque()
            ) { ctx, bytes, n in
                Unmanaged<Scan>.fromOpaque(ctx!).takeUnretainedValue().table.consume(
                    UnsafeBufferPointer(start: bytes, count: n))
            }
        }
        guard size > 0 else { fail("the network table is damaged") }
        let found = scan.table.finish()
        guard scan.table.rows >= FeedCatalog.minTableRows else { fail("the network table is incomplete") }
        out = ASNRanges.text(found)
        count = ASNRanges.parse(out)?.values.reduce(0) { $0 + $1.cidrs.count } ?? -1
    } else {
        var parsed = FeedParser.read(delegate.data)
        // Only the user's own lists keep notes. Here they can be most of the file.
        parsed.notes = [:]
        out = parsed.text
        count = parsed.count
    }
    out += "# end \(count)\n"
    FileHandle.standardOutput.write(out.data(using: .utf8)!)
    exit(0)
#else
    print("informant-feeds only runs on macOS")
#endif
