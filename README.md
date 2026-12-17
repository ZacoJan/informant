<img src="Resources/icon.svg" alt="" width="96">

# Informant

A lightweight, open-source network monitor and firewall for **Apple Silicon Macs
running macOS 11 Big Sur or later**. Informant shows which app talks to where, puts
every destination on a world map, asks you about new connections, and blocks
destinations, countries and known-malicious IPs. All blocking is enforced by the
kernel's own packet filter.

It needs **no Apple Developer ID**, either to build or to install.

## Features
- **Per-app connection monitor.** See every TCP/UDP connection with the app, code-signing identity, hostname, country and traffic.
- **Ask mode.** A prompt appears for each new app → destination pair: *Allow once*, *Allow*, or *Block*. A choice can cover the website (every server it uses), the whole domain, one address, the nearby network (256 addresses), a wider network (65,536), the whole country, or everything the app connects to. *Block* can apply to every app or only the one asking. When several connections are waiting, *+N more* lists them all, grouped by app.
- **Rules for everyone, or per app.** Add a rule for a website, an address or a range of addresses in plain language, or type CIDR notation such as `210.0.0.0/18`. Each app can also be set to allow or block everything else, for example "allow 10.0.0.1, block the rest".
- **Statistics.** Top countries, apps, kinds of traffic and protocols, data volume and the busiest times of day, over 24 hours, 7 days or 30 days. Only totals are stored, on your Mac.
- **Offline world map.** Each destination is plotted at its town or state, as far as its address tells, or in the middle of the country if only that is known. Scroll to zoom in to states and towns. Location and map data ship with the app, so no lookups leave your Mac. Address locations are estimates: a big content network may answer from somewhere closer than the map shows, and through a VPN traffic really leaves at the VPN server.
- **Colours that mean something.** Green dots were approved by you, red ones blocked, and blue ones let through without asking (fail-open or monitoring only).
- **Live traffic.** Arrows fly between you and each place while data moves, and get thicker with volume: purple for inbound, blue for outbound. You can change both, or give countries their own colours. Your position comes from the Mac's time zone, or you can set it.
- **Light and dark.** Follows macOS, or choose one in Settings.
- **Country blocklist.** Block any country, from the list or straight from the map.
- **Threat intelligence (opt-in).** Block known attacker servers (C2IntelFeeds, abuse.ch Feodo Tracker), criminal-run address ranges and whole networks (Spamhaus DROP, DROPv6 and ASN-DROP), and compromised hosts (Emerging Threats, FireHOL level 1).
- **Your own threat lists, and allow lists.** For honeypot findings or other intelligence: *Blocking & threat lists → Add your own list*. From a file, pasted text, or any HTTPS web page that shows IP addresses, read again every 12 hours. Each list can **block**, or **only flag**: matches get a flag in *Connections* and still go through, which is the safe way to try out a new list. Entries can be added later, also from a script: `sudo /Applications/Informant.app/Contents/MacOS/Informant --cli extend "My honeypot" new.txt`. Allow lists win over blocked countries, networks and threat lists, but not over your block rules. Reads IP addresses, ranges, network numbers (ASNs) and domains in plain text, CSV, JSON, STIX or hosts files. A domain covers its subdomains. Inside a longer text, only domains written as `evil[.]example` or marked as a domain in their record count. File hashes, and links to a single page, are not used.
- **Block a whole provider by network number (ASN).** Type `AS` and the number; Informant finds its current addresses.
- **Fail-open by default; fail-closed if you want it.** Fail-closed is enforced in the kernel and keeps working even if Informant crashes.
- **VPN friendly.** Informant never touches routes, DNS or the system VPN slot, and VPN presets, which you turn on in Settings, keep tunnels reachable in fail-closed mode.
- **Threat alerts.** A macOS notification when an app contacts a server on one of your threat lists, at most once an hour per app and list. Can be turned off in Settings.
- **Looking back.** When a list is added or updated, it is checked against the last 7 days of your history, and you are told if an app was already in touch with something on it. This happens on your Mac.
- **Notes and expiry dates.** Entries of your own lists can have both, for example `45.9.148.1 # until 2027-01-31 SSH attacks`. After the last day an entry stops counting by itself. *Entries…* shows, changes and removes them.
- **Connection log export.** *Settings → Advanced* saves up to 7 days of connections as JSON lines (for Splunk, Elastic or scripts) or CSV, with the app, address, website, decision and matching threat list. From a script: `/Applications/Informant.app/Contents/MacOS/Informant --cli log 24 csv > connections.csv`. The log covers the time the app was running.
- **Export and import.** Save your settings, your rules or both to a JSON file, and load them on another Mac. A file is checked completely, and you see what it would change before anything is applied.

## How it works

```
Informant.app (menu bar, you)  ──XPC, pinned cdhash + admin auth──▶  informantd (root daemon)
                                                                      ├─ NetworkStatistics / libproc: who connects where
                                                                      ├─ pf anchor com.apple/informant: kernel enforcement
                                                                      ├─ informant-dns  (nobody, sandboxed): passive DNS names
                                                                      └─ informant-feeds (nobody, sandboxed): blocklist downloads
```

- **Monitoring is passive.** Socket events come from macOS's NetworkStatistics, the same source `nettop` uses, with a fallback to polling public libproc APIs. No traffic flows through Informant, so there is no proxy overhead and nothing in the path to break.
- **Blocking happens in pf, macOS's built-in packet filter.** The daemon loads rules into its own anchor, `com.apple/informant`. The stock `/etc/pf.conf` already evaluates `com.apple/*` anchors, so **no system file is ever modified**. Addresses live in pf tables (kernel radix trees), so lookups cost almost nothing. Rules keep no state, so a new block also cuts existing connections.
- **Hostnames come from passive DNS capture.** A BPF filter in the kernel passes only DNS traffic (UDP port 53), and an unprivileged, sandboxed helper parses it. A reply is believed only if it answers a query the helper saw: same server, port, transaction id and question, and only the records on the CNAME chain from that question. A forged reply alone therefore can't put a fake name in a prompt or slip addresses into a domain rule. Someone on your own network can still forge more than that (see SECURITY.md). Informant never sends DNS queries of its own.
- **Listed domains need a visible DNS lookup.** The same goes for domains on threat lists. Apps and browsers that use encrypted DNS hide the names they look up, so only the IP addresses on your lists catch those. A listed domain's addresses stay blocked for an hour after the last lookup (longer if the DNS answer says so), and lists can't block shared services such as `github.com` or all of `github.io`.
- **Domain rules apply to addresses.** pf works on IP addresses, so blocking a domain blocks the addresses it resolved to. If a CDN serves other sites from the same address, those are blocked too. In fail-open mode the very first request to a newly resolved address can finish before the address reaches pf (see SECURITY.md).

### Why not a proxy, or a "real" Little Snitch-style filter?
- **Little Snitch and LuLu** use Apple's Network Extension, which requires a paid Developer ID entitlement. Without one, the extension only loads after you disable System Integrity Protection, which is unacceptable for a security tool.
- **A local proxy** fed by pf redirects would copy every byte through user space and break QUIC. It would also clash with VPN clients, and cut you off if the proxy crashed.

**Rules for one app work connection by connection.** pf cannot see processes. For a rule that covers one app, the daemon watches for that app's connections and adds a pf rule for each one, matching its local port and remote address. Other apps are not affected, but the rule can only be added once the connection has started, usually within a few hundredths of a second. A very short connection, such as one small web request on a fast line, can finish first. To stop every packet to a destination, block it for every app. To hold back everything an app does until you allow it, use strict mode (below), where the kernel blocks first. Apps that use helper processes (Chrome, Safari) connect under the helper's name, so make the rule for the helper. The DNS and network configuration services cannot be blocked this way, because every app depends on them.

## Modes
| | What happens to unknown destinations | If Informant stops |
|---|---|---|
| **Fail-open** (default) | Allowed. In Ask mode you get a prompt, and *Block* takes effect immediately, including on the live connection. | Existing blocks stay and everything else passes. A clean stop removes all rules. |
| **Fail-closed** | Dropped by the kernel. In Ask mode the connection is held (TCP keeps retrying) until you answer. | Still enforced: the kernel keeps the rules. |

**Strict mode** is fail-closed plus *Settings → When you allow a destination, open it for → Only the app that asked*. By default, allowing an address opens it for every app. In strict mode YouTube and Spotify each need their own approval, even for the same address. Two costs: pf cannot see apps, so each new connection is dropped until the daemon has identified it, which can add about a second even for allowed apps; and if Informant stops, approved apps are cut off too. You can also use separate approvals in fail-open mode, where apps connect while you decide.

**Always allowed**, so you can't lock yourself out: loopback, DHCP, IPv6 neighbour discovery, NTP, your gateway, your DNS servers, and the subnets your Mac is on. Two more exceptions are off until you turn them on in *Settings → Never block*: all private networks (which includes Tailscale's 100.64/10), and VPN presets (WireGuard, Tailscale, IPsec/IKEv2, OpenVPN). If you use a VPN, turn its preset on before you choose fail-closed.

**Safety nets:**
- Switching to fail-closed reverts after 60 seconds unless you confirm that your connection still works.
- The menu bar has **Panic: allow all traffic**.
- A reboot clears every rule until the daemon reloads them.
- `sudo pfctl -a com.apple/informant -F all` removes all rules instantly.

## Install

You need an Apple Silicon Mac (M1 or later) with macOS 11 or later, and an administrator account. Open **Terminal** and paste:

```sh
curl -fsSL https://github.com/ZacoJan/informant/releases/latest/download/install.sh | bash
```

That's it. Enter your Mac password when asked. The installer checks that Informant is running, then its window opens and asks whether you want to be asked about new connections or just watch. After that, click the hat icon in the menu bar for the live map, or right-click it for the options. Informant starts in fail-open mode, so nothing is blocked until you decide. Running the same command again upgrades Informant and keeps your rules and settings.

What the command does:
1. It downloads the archive of the latest release from GitHub over HTTPS.
2. It checks the archive against the SHA-256 checksum built into the installer. If they differ, nothing is installed.
3. It runs the installer from the archive. The installer copies files only to the places listed at the top of `install.sh`. It never edits `/etc/pf.conf`.

You don't need git, Xcode or an Apple Developer account. Files downloaded with `curl` don't get the quarantine flag, so Gatekeeper does not block the ad-hoc-signed app. On macOS 13 and later you'll see a "Background item added" notice, which is expected.

To uninstall, choose *Uninstall* in Settings, or run:
```sh
sudo "/Library/Application Support/Informant/uninstall.sh"
```
Add `--purge` to also delete the local history and preferences.

**Building from source** (needs the Xcode Command Line Tools, but no paid account):
```sh
git clone https://github.com/ZacoJan/informant.git && cd informant
make install
```

## Privacy
- Connection history is stored in `~/Library/Application Support/Informant/history.sqlite` (mode 0600) and pruned after 7 days.
- Informant sends no telemetry, fetches no map tiles, and does no online GeoIP lookups.
- Once a day Informant asks GitHub for the number of its newest release, and tells you if it is newer than yours. It never installs anything by itself. You can turn this off in Settings. In Ask mode you may be asked about this connection too, like any other.
- The only other traffic Informant itself makes is downloading the threat lists **you** enable or add by link, roughly every 12 hours, and, if you block networks by number or use a list that does, a public routing table from iptoasn.com (about 11 MB, weekly, or when networks are added). The table is searched on your Mac, so nobody learns which networks you block.

## Security
See [SECURITY.md](SECURITY.md) for the threat model.

In short:
- The root daemon never reads packets or downloads itself. Helpers that run as `nobody` inside sandboxes do, and the daemon checks what they return.
- Only the exact app build pinned at install time can talk to the daemon.
- Settings changes need administrator approval.

## Development
```sh
swift build           # all targets
swift test            # core, DNS parser, GeoIP and map tests (also run on Linux)
scripts/bundle.sh     # release build + ad-hoc signed app bundle in dist/
swift format --in-place --recursive Sources Tests   # formatting (CI checks it)
scripts/check-compat.sh   # still builds without Xcode (CI checks it)
```
CI runs the unit tests on Linux (with a coverage report) and macOS. It then installs Informant on a macOS runner and drives it through `Informant --cli`, the same XPC path the app uses, checking end to end:
- **XPC trust:** only the pinned app at `/Applications` can connect. A copy elsewhere, a re-signed app, or the pinned hash without the hardened runtime are all rejected. Changes without admin approval are refused.
- **Monitoring:** the NetworkStatistics monitor reports each connection with its app, hostname (from matched DNS) and country.
- **Ask mode:** prompts arrive and are answered, and *Block* cuts the destination.
- **Blocking:** domain, IP, country and threat-feed blocking are enforced by pf, and panic mode lifts them.
- **Rules for one app:** only that app is cut off, also mid-download, and a self-signed program cannot pass as another app.
- **Lists and statistics:** imported block and allow lists and networks by number reach pf, and traffic totals add up.
- **Fail-closed:** it reverts by itself after 60 seconds, survives the daemon being killed, and the recovery command works.
- **Recovery:** pf and the anchor are restored if something removes them, and another program's main pf ruleset is left alone.
- **Helpers:** the DNS helper restarts after a crash and after network changes, runs as `nobody`, and its sandbox stops it from reconfiguring packet capture.
- **Prompt decisions:** allow always, block a whole country, unanswered prompts expiring, and a held fail-closed connection released by *Allow once*.
- **Hostile input:** malformed, oversized and forged-authorization requests are refused; a missing pin locks everyone out; a tampered (group-writable) helper is never started; a corrupt config falls back to fail-open.
- **Fallbacks:** the libproc polling monitor, an empty main pf ruleset, and the revert deadline surviving a daemon restart.
- **Lifecycle:** the daemon refuses to run without root, stops within seconds, and uninstall leaves nothing behind.
- **UI:** every screen, banner and alert, light and dark, is rendered to PNG (`Informant --cli render <dir>`). The real app is also driven through macOS UI scripting (status menu, a prompt's *Block* button, the fail-closed confirmation, a cancelled admin prompt) and screenshotted. Images are uploaded as a CI artifact.

Layout:
- `Sources/InformantCore`: rules, CIDR math, policy evaluation, pf rule compiler, feed parsing, IPC types
- `Sources/DNSParser`, `Sources/GeoIP`, `Sources/WorldMap`: bounds-checked parsers for untrusted or bundled data
- `Sources/CInformant`: a thin C layer over libproc, BPF, sandbox, posix_spawn and NetworkStatistics
- `Sources/informantd`, `Sources/informant-dns`, `Sources/informant-feeds`: the daemon and its helpers
- `Sources/Informant`: the SwiftUI/AppKit menu bar app

## License
GPL-3.0. IP location data © DB-IP (CC BY 4.0). Map data from Natural Earth (public domain). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
