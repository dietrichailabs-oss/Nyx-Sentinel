# Candidate threat intelligence — enrollment is disabled in M0

Do **not** ship a mandatory or automatic live feed until legal rights,
redistribution, service terms, source freshness and false-positive controls
are verified. Manual local imports are indicators only; M0 cannot enforce.

| Candidate | Data | Condition before use |
|---|---|---|
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | Dangerous network ranges | Verify download pacing, attribution, terms, list date, IPv4/IPv6 coverage, and whether license allows embedding/resale; no blind automatic blocking. |
| [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | Botnet C2 IPs | Recheck current data freshness, availability, exact URL and CC0 terms before enabling. |
| [ThreatFox](https://threatfox.abuse.ch/api/) | Various recent malware IOCs | Community API requires key and is subject to fair-use/commercial conditions; cannot quietly build a paid service dependency into a free app. |
| User-managed local P2P/P2B/DAT/CIDR | Legacy/manual ranges | Distinguish legacy P2P labels from verified modern threat evidence; admission checks required. |

The feeds are **candidates**, not presently validated, redistributed, or
bundled. In particular, neither "known scanner" nor "IP on an old P2P list"
implies a confirmed active attack. Threat matching must be explainable.

Updater design must use HTTPS, constrained redirects/download sizes, ETags,
origin identity, freshness timestamps, content hashing, bounded retry/backoff,
transactional swap, and last-known-good behavior. No feed request may include
local network events or destination history. Private IP lookups are prohibited.
