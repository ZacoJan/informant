# Security

Informant runs a root daemon on your Mac, so its design aims to keep that
daemon small and to put untrusted input somewhere else.

## Reporting a vulnerability
Please open a private security advisory on this repository (Security → Report a
vulnerability) instead of a public issue.

## Threat model

**In scope**
- Unprivileged local processes trying to control or abuse the daemon.
- Malicious network data: DNS responses, threat-feed contents, and the feed servers themselves.
- Feeds that would block essential addresses (for example, bogon lists that include your LAN).
- Locking yourself out of the network.

**Out of scope**
- Malware that already has root. It can unload any firewall.
- Malware running as an administrator. Any admin's program can rename `/Applications/Informant.app` and put its own in its place without a password, so a later `sudo …/Informant --cli` runs that program as root. Such malware can already catch your `sudo` password in other ways, for example through your shell's startup files.
- Guaranteed per-app enforcement. macOS only allows that through the Network Extension entitlement, which needs a paid Developer ID. Rules for one app are best-effort (see Known limitations).

## Controls

| Risk | Mitigation |
|---|---|
| Rogue process talking to the root daemon | XPC peers must match the **cdhash** of the installed app, which the installer pins in a root-owned file. They must also run from `/Applications/Informant.app` with the hardened runtime, every folder from the app down to the program must belong to root and be writable by no one else, and the app's resources must match its signature. On macOS 13+, `setCodeSigningRequirement` enforces this as well. The installer checks the app it put in `/Applications` again before running anything from it, and the daemon logs to a folder only root can write. |
| Weakening protection (removing rules, adding allows, changing settings, promiscuous mode, paranoid mode) | Also requires an Authorization Services right (`com.informant.daemon.modify`): an admin password or Touch ID prompt, cached for 5 minutes. |
| Parsing hostile DNS packets as root | The root daemon never parses packets. It opens BPF devices, installs a kernel filter (UDP to or from port 53 only), and hands them to `informant-dns`. That helper drops to `nobody` (verified to be irreversible) and enters a deny-by-default sandbox before reading a single byte. Its output is re-validated by the daemon. |
| Forged DNS answers (fake names in prompts, addresses smuggled into domain rules) | A reply is used only if it matches an outstanding query the helper saw: same server, client address and port, transaction id and question, within 15 s, once. Only A/AAAA records on the CNAME chain from the question count. Labels containing dots are rejected. An attacker spraying UDP from port 53 from outside gets nothing in (see Known limitations for someone on your own network). |
| Stopping helpers | Helpers start with default signal handlers and an empty signal mask (the daemon itself ignores SIGTERM and handles it through dispatch). Stopping one sends SIGTERM, then SIGKILL after one second, so the daemon can never hang waiting for a child. |
| Hostile or compromised feed servers | `informant-feeds` runs as `nobody` in a sandbox that allows outbound TCP 443 only and no file writes. It accepts HTTPS only (including redirects), with a 5 MB cap and timeouts. Every entry is parsed strictly. Reserved, private and multicast ranges are dropped, as are IPv4 prefixes broader than /8 and IPv6 prefixes broader than /16. Updates that grow more than 5×, are empty, or exceed 100k entries are refused, and the last good list is kept. The daemon repeats the parsing and the checks. |
| Hostile list files and links | Only ordinary files up to 5 MB are read, off the main thread; pipes, devices and folders are refused. Lists are scanned as raw bytes, in time that grows only in step with their size, and only addresses, network numbers and valid domain names come out, so nothing in a list can reach pf or a shell. Links must be HTTPS on port 443 and lead to a public host. Addresses in disguise (`127.1`, `2130706433`, `localhost.`) are refused, and the address behind a name is checked before connecting, at each of at most five redirects, and again for the connection really used. A link that changes its address in between can still receive one HTTPS request on your local network, but its answer is thrown away. No cookies, sign-ins or compressed answers are accepted. At most two downloads run at a time. |
| Hostile settings or rules files | An import takes ordinary files up to 6 MB, valid text only. Every country, address, domain, app name and link passes the same checks as one typed by hand, and one bad entry refuses the whole file. The app shows what the file would change, pointing out protection that would end, wide allow rules and the program each is for, allow lists, sites it would download from and fail-closed; then macOS asks for an administrator. The daemon checks everything again and applies all of it or nothing. A file cannot turn on promiscuous or paranoid mode, and imported fail-closed always needs the 60-second confirmation. |
| Bad or poisoned threat lists | Lists, imported or downloaded, cannot block networks that much of the internet runs on (Apple, Google, Cloudflare, Amazon and others) by number; you can still do that by hand. A list that covers more than 67 million IPv4 addresses (1.5 % of the internet), or the IPv6 equivalent of a /18, is refused. Your own allow rules, DNS servers and gateway win over every list. Nor can they block many of those providers' addresses one by one, or wide ranges of them; single servers there can still be listed. Nor can they block domains that macOS or much of the internet depends on (such as `apple.com` or `github.com`), or everyone at a hosting service at once (`github.io`). Whoever runs a listed domain chooses its address: answers that point to your own network or this Mac are ignored, but one could point at another site's address, which then stays blocked until an hour after the last lookup, or for as long as the DNS answer says, up to a day. One domain can add at most 256 addresses, and only ever replaces its own. The table of network addresses is downloaded and decompressed by the same sandboxed helper, with size limits, and the daemon accepts ranges only for the networks it asked about. Adding a list needs admin approval. An allow list from a link opens whatever that page says, for every app and past the blocklists (never past your block rules), so it is only as trustworthy as the site; the same size limit applies. |
| Other software removing Informant's rules | Every 30 s the daemon checks that pf is enabled and its anchor is loaded, and restores either if needed (counted in the status as repairs). Rules and table contents load in one pfctl transaction, so fail-closed never runs with empty allow tables. If another program replaced the main pf ruleset (some VPN kill switches do), Informant leaves it alone and reports that blocking is unavailable rather than breaking that program. Blocking resumes by itself once the system ruleset is back. |
| Hostile network settings | Local subnets count as "essential" (always passed), but the netmask comes from whoever runs the network. A public address therefore only gets a /20 (IPv4) or /56 (IPv6), and a private one at most the private range it is in, so a hostile Wi-Fi cannot exempt a whole /8 from country or feed blocking. Custom feed URLs must be public HTTPS hosts (no localhost, `.local`, or private, link-local or metadata addresses). |
| Blocking yourself out | Loopback, DHCP, ICMPv6, NTP, the gateway, DNS servers, local subnets (and, if you turn them on, private ranges and VPN ports) are passed *before* any block rule. Fail-open is the default. Enabling fail-closed reverts automatically after 60 seconds unless you confirm it. *Promiscuous* in the menu allows all traffic. *Paranoid* mode blocks everything on purpose, these too, apart from loopback, DHCP and ICMPv6, and ends from the same menu. Rebooting clears the kernel rules. `sudo pfctl -a com.apple/informant -F all` removes them instantly. |
| pf rule injection | Rules are generated from typed values only: validated CIDRs, port numbers, and interface names matching `[a-z]+[0-9]+`. `pfctl` is started with `posix_spawn`, an argv array, a fixed environment, and `POSIX_SPAWN_CLOEXEC_DEFAULT`, never through a shell. |
| Tampered helper binaries | The daemon only spawns helpers whose path, and every parent directory, is root-owned and not group- or world-writable. |
| Corrupt config | Config files are root-owned with mode 0600 and written atomically. A corrupt file is set aside and the daemon starts with fail-open defaults. Every change is applied to a copy, validated and written before it becomes live, so a refused change leaves nothing half-applied. |
| Requests without admin approval | Only these need no admin prompt: reading state, statistics and your own lists, checking which addresses are on a list, adding a block, answering a prompt (which can allow everything for the app that asked, but never past a blocklist or block rule: an answer that would open a blocked address, or a range with one in it, is refused, and what an answer allows is checked after every block rule, country, network and list, also for addresses a website gets later; a website allowed this way never opens reserved or local addresses unless private networks are allowed, so DNS rebinding cannot reach your network through it; an answer for a while ends on time, and a rule with an end time sent any other way needs an administrator), and the two answers to "is your internet still working?". The daemon accepts those two answers only while that question is open (60 s). Feed refreshes are rate-limited to one a minute. A root caller (the pinned app run with `sudo`) needs no prompt, because root could edit the config file anyway. |
| Accidental or scripted prompt answers | The command-line tool answers prompts only with `sudo`, so a program cannot use it to approve itself. Prompt buttons arm one second after the prompt appears, so a click or keystroke meant for something else cannot answer it. The same goes for *Allow all* and *Block all* whenever the list moves, and they only cover prompts that were visible for a second. When too many prompts wait, the app with the most loses its oldest. |
| Apps disguising themselves in prompts | A team ID or Apple identifier counts only if Apple issued the signing certificate, and a team ID only if it is the one in that certificate. A connection keeps the identity of the program that made it: a process that hands its connection on and then runs another program, or a pid that now belongs to another process, gets no identity a rule can match. Every other program is shown as unsigned and recognised by its path. Names are stripped of control, invisible and bidirectional-override characters and truncated. A program can still sit in a folder named like another app, so the prompt also shows who signed it and under which identifier, or the path if nobody did. Hostnames are shown exactly as resolved (punycode stays `xn--…`), so look-alike Unicode domains are visible as such. |
| Resource exhaustion | pf table entries are capped at 180 000 in total, below the kernel's limit. Threat feeds are trimmed first, then countries; your own rules are never trimmed. The DNS cache, query tracker, flow table, prompt queue and event buffers are all bounded. A client that stops reading is disconnected once 32 MB wait for it, and a helper that hangs is stopped. Addresses from DNS answers that arrive together reach pf in one `pfctl` call, and past 50 calls a second they wait a fifth of a second and go together. Above 50 000 connections, new ones are no longer tracked (apps with rules of their own up to twice that), instead of being counted again on every refresh. A clock that jumps back cannot make a short exception last longer than an hour. |
| Saved history changed by another program | The history file belongs to your user, so any of your programs can change it. Reading it stops after a time limit, so a file made to never end cannot hold up the app. Names and addresses from it are checked again before they are shown in a notification or compared with the lists. |
| Download swapped during installation | The one-line installer gives root only the archive. Root makes its own copy, checks the SHA-256 again and unpacks that, so a program of yours cannot swap the files while macOS waits for the password. |
| Supply chain | No third-party code dependencies. CI actions are pinned by commit SHA. Releases ship SHA-256 checksums, and `install.sh --sha256` verifies them. |
| Build and supply chain | The code uses no outside packages: only Apple's frameworks and the system's zlib. The GitHub Actions it uses are pinned to exact commits, the release job's token is only given to the step that publishes, and the installer checks the archive against the SHA-256 built into it. The country, town and map tables in `Resources/` are generated files: `make ip-tables` and `make worldmap` rebuild them byte for byte from public sources at a fixed commit, and refuse downloads whose SHA-256 is not in `scripts/data.sha256`. JSON from outside is refused if it is nested deeper than any real message. System libraries are patched by macOS updates, so keep macOS up to date. gzip is only unpacked by the sandboxed, unprivileged list helper, with a size limit, and the history database uses no SQLite extensions (no FTS5, JSON or zipfile) and turns off `trusted_schema`. |
| Privacy | Connection history stays in your own Library folder and is pruned after 7 days. The daemon keeps hourly traffic totals for 30 days in a root-only folder, without addresses or hostnames. Informant makes no network requests except a daily check for a new release (can be turned off), threat lists you enable or add by link and, for blocking networks by number, a public routing table. |

## Known limitations
- Without a Developer ID the app is ad-hoc signed. Gatekeeper does not vouch for
  it; you trust this source and the checksum instead. Building from source is supported.
- NetworkStatistics is a private framework. If a future macOS changes it, the
  daemon automatically falls back to polling public libproc APIs. Polling every 2 s
  can miss connections that last less than 2 s.
- macOS cannot lock a BPF filter (there is no `BIOCLOCK`). Instead, the
  `informant-dns` sandbox denies all ioctls, so the helper cannot change the
  filter or attach a descriptor to another interface. The helper's `--selftest`
  tries exactly that after sandboxing, and must be refused. Even without that, the helper has no privileges, no network access
  and no file-write access.
- Someone on the same local network can send this Mac a forged query together with a
  forged answer, or change the answers on their way, because ordinary DNS is not
  encrypted. That can put a wrong name on a connection, or add an address to a domain
  rule or a listed domain. Answers count only from the DNS servers in your
  network settings, so a program cannot get them from a server of its own. (If one of
  those is on this Mac, or only named in `/etc/resolver`, that check cannot help, but a query this
  Mac seems to send to itself never counts, so this needs someone on your network.) It can never change other rules, and addresses on your own
  network are never taken from a list. For a guarantee, use rules for addresses.
- If several people use this Mac, everyone who opens Informant sees the connections of
  all of them, because the firewall is shared. Anyone of them can also answer prompts,
  add blocks and confirm or undo a switch to fail-closed, without an administrator.
- Another program of yours can draw its own window over Informant's, as over any app's.
- A program is known by the program that made its connection. One that exits first, or
  that runs another program in its place, cannot be identified, so no rule for one app
  alone can be made for it or match it, and blocking it once blocks the address for
  every app for 15 minutes.
- If the daemon stops while fail-closed is confirmed, its rules stay, including answers
  for a while, until it starts again or the Mac restarts.
- In paranoid mode only broadcast DHCP leaves the Mac, so a lease is renewed by
  broadcast. In the other modes DHCP is passed before the blocklists.
- DNS names come from passive capture, so names resolved over DoH/DoT, or in the rare
  answers too long for UDP, are not seen and those flows show only the IP.
- The daily check for a new release tells GitHub your IP address, like any visit to a
  website. Only a version number is taken from the answer; the link always leads to
  the project's own release page. It can be turned off in Settings.
- The exported connection log shows which servers and websites your apps used. It is
  written readable by you only. In CSV, names that start like a formula get an
  apostrophe in front, so a spreadsheet does not run them.
- **Domain rules in fail-open mode can let the very first request through.**
  pf blocks addresses, and a domain's addresses are learned from the DNS answer
  the app itself receives. The daemon adds a new address to pf with a single
  `pfctl` call as soon as the answer is seen (a few milliseconds), and from then
  on every packet to it is dropped, including the rest of that connection.
  But a short HTTPS request to a nearby server can complete within that time.
  Measured: later connections are always blocked, while the very first one
  sometimes completes. For a guarantee, block by IP/CIDR or country, or use
  fail-closed mode, where unknown addresses are blocked until allowed.
- **Rules for one app act just after a connection starts.** pf cannot see
  processes, so the daemon adds a pf rule for each of the app's connections once
  macOS reports it, usually within a few hundredths of a second. A very short
  connection can finish first. Unconnected UDP sockets are matched by local port
  when an app is set to block everything else, except port 5353 (shared between apps)
  and ports below 1024. For a guarantee, block the destination for every app.
- **Very many connections.** pf gets at most 4,000 rules for single connections, shared
  fairly between apps. A blocked app that opens more is not fully covered; the status says so.
- On networks that only offer IPv6 (NAT64), IPv4 rules, countries and lists do not match.
- **Strict mode has exits.** With fail-closed and separate approvals, an unapproved
  app still reaches what is always allowed: DNS servers, the local network, NTP, ping,
  and any server on the ports of enabled VPN presets. DNS can carry data out.
  Turn off presets you do not use. Rules also start only once the daemon does.
- **App rules follow the program, not its intentions.** An app you block can still
  reach the network through another program, such as `curl`, or a system service
  that downloads for it. A rule for an interpreter like `python3` covers every script it runs.
  Unsigned programs are recognised by their path.
