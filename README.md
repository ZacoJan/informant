<p align="center"><img src="Resources/icon.svg" alt="" width="128"></p>
<h1 align="center">Informant</h1>
<p align="center"><b>See who your Mac is talking to. Stop the ones you don't like.</b><br>
Free, open-source firewall and live connection map for Apple Silicon Macs.</p>

![Live map: allowed traffic flies between you and the world, blocked connections stop on the way](docs/images/live-map.svg)

## Install in one line

Open **Terminal**, paste this, and enter your Mac password:

```sh
curl -fsSL https://github.com/ZacoJan/informant/releases/latest/download/install.sh | bash
```

That's it: no account, no Xcode, no restart. Look for the hat in your menu bar. **Nothing is blocked until you say so.**
Run the same line again to upgrade; your rules stay.

<sub>Needs an Apple Silicon Mac (M1 or later), macOS 11 or later, and an administrator account.
[What the command does](docs/GUIDE.md#the-install-command) · [Uninstall](#uninstall)</sub>

## Why you'll like it

- 🗺️ **Watch it live.** Every connection on a world map, down to the town, in a window or full screen. Red means blocked.
- ✋ **Be asked first.** A new app wants to go online? Allow or block it once, for an hour, a week or for good: just that site, its network, or the whole country. Choose what the popup starts with in Settings.
- 🚫 **Block known attackers.** Switch on free threat lists, or add your own from a file or link.
- 🎯 **Rules per app.** "Let this app reach only that server" takes a few clicks.
- 📊 **See where your data goes.** Top apps, countries and busiest hours.
- 🪶 **Light and private.** No traffic passes through Informant, and there is no telemetry. Your history stays on your Mac.
- 🛟 **Hard to lock yourself out.** Strict settings undo themselves unless you confirm, *Promiscuous* in the menu allows everything again, and *Paranoid* blocks everything at once.

## A closer look

| Every connection, and why it was allowed or blocked | You decide |
|---|---|
| ![List of connections with app, destination, country and reason](docs/images/connections.png) | ![Prompt asking whether curl may connect](docs/images/prompt.png) |

<details><summary><b>Statistics</b></summary>

![Data by time of day, country, app and kind of traffic](docs/images/statistics.png)
</details>

<sub>Screens of the app with sample data.</sub>

## For security people

- Import IPs, ranges, ASNs and domains from text, CSV, JSON, STIX or hosts files. **Block**, or **only flag** to try a list out.
- Built-in lists: abuse.ch Feodo Tracker, Spamhaus DROP, C2IntelFeeds, Emerging Threats and FireHOL.
- Connection log as JSON lines or CSV for Splunk, Elastic or scripts, and a command line.
- Alerts, a look back through 7 days of history when a list changes, and notes with expiry dates.
- Fail-closed and strict modes, enforced by macOS's own packet filter even if Informant stops.

## Good to know

- Apps that use encrypted DNS hide website names, so those connections are matched by IP address only.
- A rule for a single app takes effect a moment after a connection starts. Blocking an address or country for every app works from the first packet.

[**Full guide**](docs/GUIDE.md): all features, modes, how it works and its limits · [**Security**](SECURITY.md): the threat model

## Uninstall

Choose *Uninstall* in Settings, or run:
```sh
sudo "/Library/Application Support/Informant/uninstall.sh"
```
Add `--purge` to also delete the local history and preferences.

## Build it yourself

Needs the Xcode Command Line Tools, but no paid account:
```sh
git clone https://github.com/ZacoJan/informant.git && cd informant
make install
```

## License
GPL-3.0. IP location data © DB-IP (CC BY 4.0). Map data from Natural Earth (public domain). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
