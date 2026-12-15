#if os(macOS)
    import CInformant
    import Foundation
    import InformantCore

    // informant-feeds <https-url>
    // Switches to `nobody`, enters a sandbox (outbound HTTPS only, no file
    // writes), downloads one blocklist and prints its valid entries, then
    // "# end <count>".

    func fail(_ msg: String) -> Never {
        print("error: \(msg)")
        exit(1)
    }

    let args = CommandLine.arguments
    guard args.count == 2, args[1].utf8.count <= 512, let url = URL(string: args[1]), url.scheme == "https",
        url.host != nil, url.user == nil
    else { fail("usage: informant-feeds https://...") }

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

    final class Downloader: NSObject, URLSessionDataDelegate {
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
            if response.expectedContentLength > Int64(FeedCatalog.maxDownloadBytes) {
                error = "feed larger than \(FeedCatalog.maxDownloadBytes) bytes"
                return completionHandler(.cancel)
            }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
            data.append(chunk)
            if data.count > FeedCatalog.maxDownloadBytes {
                error = "feed larger than \(FeedCatalog.maxDownloadBytes) bytes"
                dataTask.cancel()
            }
        }

        // Follow redirects only to HTTPS URLs.
        func urlSession(
            _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
        ) {
            completionHandler(request.url?.scheme == "https" ? request : nil)
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError e: Error?) {
            if let e = e, error == nil { error = e.localizedDescription }
            done.signal()
        }
    }

    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = 30
    config.timeoutIntervalForResource = 60
    config.httpCookieStorage = nil
    config.urlCache = nil
    config.httpAdditionalHeaders = ["User-Agent": "Informant-feeds/1"]
    let delegate = Downloader()
    let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    session.dataTask(with: url).resume()
    delegate.done.wait()

    if let e = delegate.error { fail(e) }
    let parsed = FeedParser.parse(String(decoding: delegate.data, as: UTF8.self))
    var out = PFCompiler.tableFile(parsed.entries)
    if parsed.entries.isEmpty { out = "" }
    out += "# end \(parsed.entries.count)\n"
    FileHandle.standardOutput.write(out.data(using: .utf8)!)
    exit(0)
#else
    print("informant-feeds only runs on macOS")
#endif
