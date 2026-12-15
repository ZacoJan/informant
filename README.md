# Informant

A lightweight, open-source network monitor and firewall for **Apple Silicon Macs
running macOS 11 Big Sur or later**. Informant shows which app talks to where, puts
every destination on a world map, asks you about new connections, and blocks
destinations, countries and known-malicious IPs. All blocking is enforced by the
kernel's own packet filter.

It needs **no Apple Developer ID**, either to build or to install.

## Features
- **Per-app connection monitor.** See every TCP/UDP connection with the app, code-signing identity, hostname, country and traffic.
- **Ask mode.** A prompt appears for each new app → destination pair: *Allow once*, *Allow*, or *Block*. A choice can cover the website (every server it uses), the whole domain, one address, the nearby network (256 addresses), a wider network (65,536) or the whole country. When several connections are waiting, *+N more* lists them all, grouped by app.
- **Rules for everyone, or per app.** Add a rule for a website, an address or a range of addresses in plain language, or type CIDR notation such as `210.0.0.0/18`. Rules are grouped by the app they were made for.
- **Offline world map.** Destinations are plotted by country. GeoIP and map data ship with the app, so no lookups leave your Mac.
- **Country blocklist.** For example, one click blocks Russia and North Korea.
- **Threat-feed blocklists (opt-in).** abuse.ch Feodo Tracker, Spamhaus DROP/DROPv6, Emerging Threats compromised hosts, FireHOL level 1, or your own HTTPS list.
- **Fail-open by default; fail-closed if you want it.** Fail-closed is enforced in the kernel and keeps working even if Informant crashes.
- **VPN friendly.** Informant never touches routes, DNS or the system VPN slot, and VPN presets keep tunnels reachable in fail-closed mode.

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
- **Hostnames come from passive DNS capture.** A BPF filter in the kernel passes only DNS traffic (UDP port 53), and an unprivileged, sandboxed helper parses it. A reply is believed only if it answers a query this Mac actually sent: same server, port, transaction id and question, and only the records on the CNAME chain from that question. Forged packets therefore can't put a fake name in a prompt or slip addresses into a domain rule. Informant never sends DNS queries of its own.
- **Domain rules apply to addresses.** pf works on IP addresses, so blocking a domain blocks the addresses it resolved to. If a CDN serves other sites from the same address, those are blocked too. In fail-open mode the very first request to a newly resolved address can finish before the address reaches pf (see SECURITY.md).

### Why not a proxy, or a "real" Little Snitch-style filter?
- **Little Snitch and LuLu** use Apple's Network Extension, which requires a paid Developer ID entitlement. Without one, the extension only loads after you disable System Integrity Protection, which is unacceptable for a security tool.
- **A local proxy** fed by pf redirects would copy every byte through user space and break QUIC. It would also clash with VPN clients, and cut you off if the proxy crashed.

**The trade-off: blocking is per destination, not per app.** Informant always shows *which app* is connecting, but pf cannot see processes. Blocking `example.com` therefore blocks it for every app, and the prompts say so. "Allow" decisions remember the app, so you are asked again when a different app connects there.

## Modes
| | What happens to unknown destinations | If Informant stops |
|---|---|---|
| **Fail-open** (default) | Allowed. In Ask mode you get a prompt, and *Block* takes effect immediately, including on the live connection. | Existing blocks stay and everything else passes. A clean stop removes all rules. |
| **Fail-closed** | Dropped by the kernel. In Ask mode the connection is held (TCP keeps retrying) until you answer. | Still enforced: the kernel keeps the rules. |

**Always allowed**, so you can't lock yourself out: loopback, DHCP, IPv6 neighbour discovery, NTP, your gateway, your DNS servers, local subnets, private networks (configurable, which keeps Tailscale's 100.64/10 working), and the VPN presets you keep enabled (WireGuard, Tailscale, IPsec/IKEv2, OpenVPN).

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

That's it. Enter your Mac password when asked, then look for the ◉ icon in the menu bar. Informant starts in fail-open mode, so nothing is blocked until you decide. Running the same command again upgrades Informant and keeps your rules and settings.

What the command does:
1. It downloads the archive of the latest release from GitHub over HTTPS.
2. It checks the archive against the SHA-256 checksum built into the installer. If they differ, nothing is installed.
3. It runs the installer from the archive. The installer copies files only to the places listed at the top of `install.sh`. It never edits `/etc/pf.conf`.

You don't need git, Xcode or an Apple Developer account. Files downloaded with `curl` don't get the quarantine flag, so Gatekeeper does not block the ad-hoc-signed app. On macOS 13 and later you'll see a "Background item added" notice, which is expected.

To uninstall, choose *Uninstall* in Settings, or run:
```sh
sudo "/Library/Application Support/Informant/uninstall.sh"
```
Add `--purge` to also delete the local history.

**Building from source** (needs the Xcode Command Line Tools, but no paid account):
```sh
git clone https://github.com/ZacoJan/informant.git && cd informant
make install
```

## Privacy
- Connection history is stored in `~/Library/Application Support/Informant/history.sqlite` (mode 0600) and pruned after 7 days.
- Informant sends no telemetry, makes no update checks, fetches no map tiles, and does no online GeoIP lookups.
- The only traffic Informant itself makes is downloading the threat feeds **you** enable, roughly every 12 hours.

## Security
See [SECURITY.md](SECURITY.md) for the threat model.

In short:
- The root daemon parses no untrusted data. DNS packets and feeds are handled by helpers that run as `nobody` inside sandboxes.
- Only the exact app build pinned at install time can talk to the daemon.
- Settings changes need administrator approval.

## Development
```sh
swift build           # all targets
swift test            # core, DNS parser, GeoIP and map tests (also run on Linux)
scripts/bundle.sh     # release build + ad-hoc signed app bundle in dist/
swift format --in-place --recursive Sources Tests   # formatting (CI checks it)
```
CI runs the unit tests on Linux (with a coverage report) and macOS. It then installs Informant on a macOS runner and drives it through `Informant --cli`, the same XPC path the app uses, checking end to end:
- **XPC trust:** only the pinned app at `/Applications` can connect. A copy elsewhere, a re-signed app, or the pinned hash without the hardened runtime are all rejected. Changes without admin approval are refused.
- **Monitoring:** the NetworkStatistics monitor reports each connection with its app, hostname (from matched DNS) and country.
- **Ask mode:** prompts arrive and are answered, and *Block* cuts the destination.
- **Blocking:** domain, IP, country and threat-feed blocking are enforced by pf, and panic mode lifts them.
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
GPL-3.0. GeoIP data © DB-IP (CC BY 4.0). Map data from Natural Earth (public domain). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
