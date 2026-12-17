# Third-party data

## DB-IP IP to Country Lite
`Resources/countries.bin` is made from this database by [DB-IP](https://db-ip.com), licensed under
[Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/).
IP Geolocation by DB-IP. Changed: converted to a smaller format with the same
country for every address (`scripts/make-ip-tables.py`).

## DB-IP IP to City Lite
`Resources/places.bin` is made from this database by [DB-IP](https://db-ip.com), licensed under
[Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/).
IP Geolocation by DB-IP. Changed: reduced to one place per 256 IPv4 addresses or IPv6 /40, with nearby
towns merged (`scripts/make-ip-tables.py`).

## Natural Earth
`Resources/world.bin`, `world-detail.bin` and `states.bin` are derived from Natural Earth 1:110m and 1:50m
Admin 0 – Countries and 1:10m Admin 1 – States and Provinces
([naturalearthdata.com](https://www.naturalearthdata.com)), which is in the public domain.

## Threat feeds (downloaded only if you enable them)
Informant ships no feed data. When you enable a feed, your Mac downloads it directly from its publisher,
and the publisher's terms apply:
- abuse.ch Feodo Tracker – CC0
- Spamhaus DROP / DROPv6 / ASN-DROP – https://www.spamhaus.org/drop/terms/, © The Spamhaus Project
- C2IntelFeeds – https://github.com/drb-ra/C2IntelFeeds (no license stated)
- Proofpoint Emerging Threats compromised IPs – https://rules.emergingthreats.net/
- FireHOL level 1 – https://github.com/firehol/blocklist-ipsets

## IP to ASN table (downloaded only if you block networks by number, or use a list that does)
From [iptoasn.com](https://iptoasn.com), in the public domain (PDDL 1.0).
