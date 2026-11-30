# Nyx Sentinel cross-platform architecture

## Trust boundaries

```
Unprivileged desktop GUI       Unprivileged list updater / parser
        |                                   |
        +------------ local IPC -----------+
                      |
               privilege broker
                  [OS ACLs]
                      |
              native OS policy adapter
               /                  \
      Windows Firewall/WFP     Linux nftables
```

**M0.5 reality:** the desktop/parser and passive snapshot observer are
implemented. Native lab adapter source exists but remains unverified on native
traffic. A Linux kernel-peer-credential, connection-scoped review prototype
exists in `service_admission.py`; it does not invoke any native adapter. No
desktop code path can elevate or alter a host firewall. The manually launched
native helpers are separate isolated-lab tools, not production services.

## Shared services and future modules

| Module | M0 | v1 intent |
|---|---|---|
| `ranges.py` | Implemented | Validated P2P/P2Bv1–3/DAT/CIDR parsers and attribution |
| `policy.py` | Implemented | Safe feed admission; future OS-level essential-traffic guard |
| `feeds.py` | Implemented | Atomic local storage; future opt-in authenticated HTTPS updates |
| `monitor.py` | Partial | Snapshot observer; future OS network-event collection |
| `gui.py` | Experimental | Dashboard; future native tray/alerts/history/installer |
| Detection engine | Not started | Explainable attempt-based heuristics on corroborated telemetry |
| Windows adapter | Lab source only | Supported Windows Firewall / WFP user-mode controls |
| Linux adapter | Lab source only | Dedicated `inet nyx_sentinel` nftables table and sets |
| Privileged broker | Offline review prototype; no privileged service | Authenticated, narrowly scoped IPC; no arbitrary commands |
| Event storage | Opt-in bounded SQLite observations | Local SQLite with opt-in bounded retention and manual export |

### Evidence rules

- Source list match ≠ malicious host verdict.
- A socket snapshot ≠ a new connection attempt.
- A process ID may be absent due to OS permissions.
- Connection direction is **unknown** from a generic socket snapshot.
- Firewall block count is unavailable until an actual native verdict stream
  and controlled-block verification exist.
- Live attempted inbound connection detection requires suitable OS events,
  not inferred from the absence of an established socket.

## Windows enforcement design (future)

Use a dedicated service with a restricted ACL and a generated identity for
Sentinel-owned firewall rules. Prefer documented Windows Firewall APIs / WFP
user-mode management for IPv4 and IPv6; no custom callout or kernel driver.
Do not allow the UI to pass raw PowerShell or unvalidated commands to the
service. Service accepts well-typed requests only: preview, apply, expire,
revert, suspend, status. Rules must be attributable and removable without
touching third-party rules. Test supported Windows 10/11 editions and VPNs.

## Linux enforcement design (future)

Use `nftables` atomically with an owned `inet nyx_sentinel` table, typed
IPv4/IPv6 sets, bounded rule counts, narrowly scoped input/output hooks and
safe priority ordering. Do not flush system rulesets or issue unconditional
`accept` that could override another firewall. Run broker with minimum
necessary privileges; use a protected Unix-domain socket and polkit or an
appropriate distribution policy. Explicitly design shutdown persistence.

## Policy and recovery gates (must precede enforcement)

1. Default state **monitor-only**; explicit per-device opt-in required.
2. Safety validation before a privileged call: syntax, source, coverage,
   protected addresses, local subnet, interface, VPN, gateway, DNS and DHCP.
3. Every request includes policy version, generation/expiry, owner identity,
   provenance, and an idempotency key; privileged broker revalidates.
4. Snapshot previous Sentinel-owned rules; apply new sets atomically and
   establish a confirmation window with automatic rollback on loss of health.
5. Emergency suspension targets only Sentinel-owned rules; never disables
   native firewall protections. Existing unrelated `deny` rules remain deny.
6. Reconcile rules after service restart, network change, policy expiration
   and uninstall; recover from partial updates without a persistent lockout.
7. Controlled QA must prove real inbound/outbound IPv4+IPv6 blocking while
   confirming permitted traffic and firewall coexistence.

## Engineering constraints

No external telemetry, accounts, cloud analysis, or payload collection. Feed
updates must not include browsing history or observed destinations. No
automatic lookup of private addresses. No historical drivers or old binaries.

### M0.17 native Linux change observation

The standalone read-only `native/linux/network_events.py` latch is a future
service input, with actual isolated kernel link/address/route/rule evidence.
The service must bind the latch to essential endpoint inventory and explicit
approval; a change or notification loss must invalidate that generation.
A separate safe settlement path must be qualified before activation. See
`M0.17-network-events.md`. No desktop/service wiring or firewall verdicts yet.
