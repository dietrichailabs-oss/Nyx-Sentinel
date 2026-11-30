# Country IP blocking — M0.1 implementation and release gates

## Goal

Allow users to enable **inbound**, **outbound**, or both-direction country-IP
policies, monitor policy matches, exempt vital local infrastructure, and recover
quickly from mistakes. A registered country prefix is **not** proof an IP is
malicious or that its user is physically located in that country.

## What this engineering preview actually does

- Choose from 249 ISO 3166-1 alpha-2 countries in a dark/light desktop UI.
- Explicitly download a chosen country's public IPv4 **and** IPv6 prefix
  catalogue from `ipverse/geo-ip-blocks` using HTTPS. No local event history or
  remote IP observations are included in any network request.
- Validate the country code and exact source location, enforce download size
  and record caps, reject malformed or dangerously broad ranges, subtract
  protected network space, deduplicate, and calculate SHA-256.
- Atomically replace only validated local cache files. Failed downloads,
  malformed updates, and corrupted manifests do not silently replace a
  previous valid download.
- Stage a selected country in a JSON **inactive** desired-policy file. Show
  country-prefix indicators in passively observed connections when staged.
- Expose CLI equivalents (`country-inspect`, `country-refresh`,
  `country-stage`, `country-unstage`, `country-match`, `country-staged`).

**No operating system firewall rules are created or changed by M0.1.**
"Stage" is not a euphemism for "block": the screen and CLI must say
"NOT ACTIVE" and the Verified Blocks counter stays unavailable.

## Provider provenance

Source: [ipverse/geo-ip-blocks](https://github.com/ipverse/geo-ip-blocks)

Data license: [CC0 1.0](https://github.com/ipverse/geo-ip-blocks/blob/master/LICENSE).

Updates are published daily upstream. Local files have separate timestamps for
last successful download; no automatic refresh is implemented yet. The source
is based on country codes in network-registration data. That is an approximation
and can differ from real traffic geography, especially with VPNs, proxies,
CDNs, reassigned blocks and anycast networks.

`country-ip-blocks` is a future fallback candidate: fewer prefixes from RIR
delegation data, but less granular. It must be separately reviewed before
adding an alternative source selector.

## Required enforcement architecture (not implemented yet)

### Windows 10/11 x64

- Use a dedicated, authenticated, minimal-privilege service with Windows
  Filtering Platform / supported Windows Firewall APIs, **not** PeerBlock's
  historical kernel driver. Keep the GUI unprivileged.
- Sentinel-owned filter/provider/sub-layer identity only. Maintain durable
  manifest of rules, epochs, previous policy and rollback journal.
- Normalize and subtract allowlisted/protected ranges before generating block
  filters. Other Windows Firewall rules remain untouched and authoritative.
- Stage, validate, commit and restore country-prefix sets with hard limits,
  explicit user approval and a dedicated emergency suspension mechanism.
- Large-country prefix performance must be measured; naïvely creating one
  Windows Firewall rule per prefix is not an acceptable production design.

### Ubuntu 24.04 / Lubuntu 26.04 x64

- Use an authenticated root-owned service and owned nftables table/chains with
  interval sets for IPv4/IPv6; never flush other tables or chains.
- Validate and commit an atomic ruleset transaction with syntax checks,
  ownership checks and a rollback plan. Respect existing base-chain verdicts.
- Test failure, disconnect, VPN route changes, IPv6 RA, DNS/DHCP and interface
  renumbering. No iptables-legacy assumptions.

### Both platforms

- Automatic enforcement OFF by default. Select monitor-only or reviewed
  inbound/outbound/bidirectional policy per country.
- Explain warnings for large policies and possible false positives. Warn that
  some OS updates or legitimate services can be hosted inside blocked ranges.
- Exempt loopback, private/local networks, actual gateways, configured DNS,
  DHCP and VPN health dependencies; support user exceptions, timeouts and rollback.
- Enforce service authentication, atomic policy revision, watchdog/repair,
  uninstallation cleanup and persistence disclosures.
- **Independent QA must observe traffic being blocked**, and verify positive
  permitted-connection tests, before UI controls may say "Block now".

## Acceptance scenarios

1. Authorized synthetic server reached when monitoring-only; denied when
   country policy enabled, independently measured for both IPv4 and IPv6.
2. Country selection can be staged, suspended, rolled back, and removed.
3. Inbound and outbound tests independently confirm policy direction.
4. DNS, gateway, DHCP, VPN health, loopback and selected OS updates survive.
5. A deliberately corrupt provider update retains last-good data and policy.
6. Non-country background sockets do not become "attacks".
7. Other firewall protections and rules remain unchanged.
8. Login/session crash, service restart, network switch, upgrade/uninstall and
   stale-list behavior are tested on all supported OS versions.
