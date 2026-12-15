# Nyx Sentinel

**Project Resurrection** · **Dietrich AI Labs** · Engineering charter **NS-ENG-001**  
**Engineering preview M0.17 / 0.0.18** · Planned public release **1.0.0**

Nyx Sentinel is an independently developed, local-first successor **in spirit**
to PeerGuardian and PeerBlock. It is being built to combine recognizable IP
blocking, **country-IP blocking**, live socket observations, modern OS
firewalls, and a polished unified desktop interface on Windows and Linux.

> **Engineering preview.** The normal Windows and Linux desktop packages are
> monitor-only. The separate Linux lab has verified temporary blocking and
> rollback in an isolated environment. Full-country enforcement in the
> installed Windows app and production Linux enforcement are not available.

## Quick start

1. Install the package for your platform and open Nyx Sentinel as your normal
   user. The [user guide](USER-GUIDE.md) covers Windows setup, the Linux DEB,
   privacy controls, and uninstall.
2. Open **Connections** to inspect live socket observations. These show what
   the OS reports, not a firewall verdict.
3. In **Country blocking**, type a country name or two-letter code, choose a
   result, and download its list. **Stage** saves an inactive selection.
4. Use **Policy draft** to review exceptions and backend capacity. Exported
   drafts do not activate rules.

[End-user license and preview notice](EULA.txt) · [MIT license](LICENSE) ·
[Isolated Linux lab](docs/DESKTOP_NATIVE_LAB.md) ·
[Release acceptance](docs/RELEASE_ACCEPTANCE.md)

## M0.2 dashboard

- Modern navy/blue single-window UI, side navigation, live-activity graph,
  observed-socket counters, connection-search screen, and light/dark themes.
- On supported Windows 11 versions, the **real Windows title bar** is tinted
  to match the application chrome, including caption text and frame. This
  retains the native Minimize, Maximize, Close, taskbar and Snap behavior.
  Older Windows and Linux may use OS-managed titlebar colors.
- Passive IPv4/IPv6 TCP/UDP socket snapshots with local/remote endpoints, PID
  where the OS permits, and the first *observation* time (not true start time).
- No fabricated blocked-connection counter: **Verified Blocks: unavailable**.

## Country IP blocking screen (new)

- Choose a country from 249 ISO country codes.
- **Explicit download** of free daily-updated IPv4 and IPv6 country network
  ranges from [ipverse/geo-ip-blocks](https://github.com/ipverse/geo-ip-blocks)
  (CC0-1.0 data). The application requests only a country-specific public file;
  it does not upload any local network events or connection destinations.
- Strict JSON/identity and CIDR checks; reject malformed/broad lists, carve
  out protected space, deduplicate, and display source and last-success time.
- Transactional local cache; preserve last good catalogue if update fails.
- Stage chosen country policies and show list matches in observed connections.
  **Stage = INACTIVE desired policy; it does not block any traffic.**

Country identification is based on registration metadata and can be wrong about
physical location. VPNs, proxies, cloud providers and anycast complicate this.
Never assume a country-list match means that an address is malicious.

## PeerBlock-style list support

- PeerGuardian P2P, binary P2B v1–3, eMule DAT and IPv4/IPv6 CIDR.
- Strict malformed input rejection, local/reserved address protections,
  source-aware matching, imported-feed checksums and atomic storage.
- Currently supported for **monitoring and lookup only**.

## Run locally — Windows 10/11 x64

Requires Python **3.11+** with Tk and `psutil` (installed by package metadata).

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m nyx_sentinel gui
```

Or, after installation, `nyx-sentinel gui`. Running as an Administrator is **not
required** and is not recommended for the UI.

## Run locally — Ubuntu 24.04 / Lubuntu 26.04 x64

```bash
sudo apt install python3 python3-venv python3-tk
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m nyx_sentinel gui
```

Some Linux or Windows socket fields may not be visible without additional OS
permissions; Sentinel does not silently elevate to obtain them.

## Country CLI (all commands safe / no rule changes)

```bash
# Explicit download and validation of public US country-prefix data
python -m nyx_sentinel country-refresh US

# Inspect local cache, without network access
python -m nyx_sentinel country-inspect US

# Save desired inactive country selection (DOES NOT BLOCK)
python -m nyx_sentinel country-stage US
python -m nyx_sentinel country-staged

# Check whether a remote IP would match one of the staged country lists
python -m nyx_sentinel country-match 8.8.8.8
python -m nyx_sentinel country-unstage US
```

Use `country-inspect US --file ./us.json` to validate an offline download. The
GUI never automatically downloads any country data. IPv4+IPv6 list updates and
staging can be performed entirely locally after the initial file is available.

## Classic CLI

```bash
python -m nyx_sentinel monitor --once
python -m nyx_sentinel inspect ./list.p2p --format p2p
python -m nyx_sentinel lookup ./list.p2p 8.8.8.8 --format p2p
python -m nyx_sentinel import my-list ./list.p2p --format p2p --provider "manual"
```

## Verification

```bash
python -m unittest discover -s tests -v
```

Tests run fully offline without firewall privileges. UI smoke tests can run
in a headless Linux Xvfb session. Windows-native titlebar integration, real
network traffic blocking, packaging, upgrade and uninstall require independent
physical-platform QA; neither unit tests nor containerized rendering replace it.

For the actual isolated Linux connectivity-only baseline and its limitations, see [M0.17 lab supplement](docs/M0.17-lab-supplement.md). This is not firewall enforcement evidence.

## Next engineering milestones

1. Protected service design, outbound/inbound Windows WFP and Linux nftables
   adapters, authentication, atomic commit and emergency suspend/rollback.
2. Country policy preview, allowlists, gateway/DNS/DHCP/VPN protection, large
   IPv4/IPv6 country updates, policy expiry and updater scheduler.
3. Verified real blocking on Windows and Linux, tray/background service,
   local event history, and app lifetime management.
4. Windows installer and standalone EXE, Linux DEB, source, license inventory,
   SHA-256, attribution, signed release as available, and independent QA.

See [country-blocking engineering plan](docs/COUNTRY_BLOCKING.md),
[historical source review](docs/HISTORICAL_SOURCES.md),
[architecture](docs/ARCHITECTURE.md), and
[QA handoff protocol](docs/QA_HANDOFF.md).

## Privacy and licensing

No accounts, subscriptions, telemetry, network-payload capture, cloud analysis,
or uploads of user network history. By default socket observations stay in memory and are cleared on exit. Users may explicitly enable bounded local disk history or export observations. No legacy executable, driver or source code is bundled. The new Sentinel
source is licensed **MIT**. Optional IP-prefix data from ipverse is identified
as **CC0-1.0** and is downloaded, not bundled. The separate bundled country-code
and display-name catalogue has unresolved upstream attribution; redistribution
remains held pending compliance review. Runtime `psutil`, Python, Tk and other
dependencies require their own attribution and inventory at release.

Historical credit: **PeerGuardian / Phoenix Labs / Cory Nelson; Tim Leonard;
PeerBlock / Mark Bulas, PeerBlock LLC, and contributors.** Historical licensing
is not overwritten by the new code's MIT license.

**No public release until independent QA, security/compliance review, and
Chairman authorization.**

## M0.2 native enforcement development

The shared compiler now combines local/country ranges, removes built-in
protected networks and explicit essential endpoints/allowlist exceptions,
deduplicates, rejects excessive coverage, and renders deterministic IPv4/IPv6
inbound/outbound policies. The desktop remains monitor-only. Use the preview
command to inspect an inactive policy; nothing is applied by this command.

```bash
python -m nyx_sentinel policy-preview --list ./approved-list.txt --essential 192.168.1.0/24 --essential 8.8.8.8 --lease 60
```

These example essential addresses are **not** a complete inventory for a real
computer. Actual DNS, gateways, interfaces, VPN and update/control endpoints
must be reviewed on the intended lab host. An example cannot substitute for
that review. See [Native trial status](docs/NATIVE_TRIAL.md).

**Engineering verification:** 41 offline unit tests passed in the development
environment. No Windows build or Windows/Linux real traffic enforcement
verification is claimed. Independent QA is deferred until the complete candidate.

## M0.3 engineering checkpoint

Digest-bound native trial admission, explicit uncertain-cleanup reporting, and a
controlled Linux traffic harness are implemented. The application remains
monitor-only. See [M0.3 status and instructions](docs/M0.3.md).

## M0.4 — observation and local history

The History & privacy page provides opt-in per-session SQLite recording, 1–90-day retention persisted in the database, a 50,000-row maximum, searchable saved observations, deletion, and explicit JSONL export. Recording is disabled on startup and after exit. Previously saved records remain until the next database open/prune or explicit deletion; no claim is made about erasing backup copies.

The passive frequency indicator counts newly observed socket identities to a public address in a rolling 60-second window (20 or more). It is not a packet counter, intrusion finding, scan detector, or firewall verdict. Initial snapshots and monitoring resets establish a baseline. No automatic block is triggered.

Engineering verification: 72/72 unit tests passed; all six views opened in both themes under Linux Xvfb (12 view checks); opt-in recording, stop and delete UI lifecycle smoke check passed using an isolated temporary data directory and a synthetic observation. Windows rendering and native network enforcement remain unverified. The Windows WFP and Linux nftables trial helpers are still lab-only, not production-service integrations.

**Independent QA handoff remains deferred. No testing-ready or release-ready claim.**

## M0.5 — local service admission prototype

The offline review protocol pins a trusted administrator's validated policy,
requires an explicit OS UID and matching semantic digest, bounds framed
requests, rejects unknown commands and client-supplied paths/identity, and
clears review on cancellation, disconnect or expiry. Linux tests use actual
AF_UNIX SO_PEERCRED. The protocol cannot apply or change firewall rules.
See [service admission status](docs/M0.5.md) and the exact engineering log.

The broker is not an installed daemon, Windows authentication is not yet
implemented, and cross-session authorization/replay protection, protected
listener ownership, native adapter integration and real network tests remain
mandatory. Independent QA is deferred.

## M0.6 — protected local review transport

A Linux review-only listener now requires an administrator-provisioned protected
socket directory, checks the peer UID in both directions, binds review to a
fresh connection challenge, and permits at most one consumed review per service
generation. Existing socket paths are never removed on startup. The owned socket
is removed on orderly shutdown. No firewall actions, service installation or
client UI enforcement are enabled. See [M0.6 evidence](docs/M0.6.md).

## M0.7 — bounded Linux review process and explicit IPC recovery

The review-only broker can now run as a separate, explicitly admitted Linux
process with a private fixed-name policy file, semantic digest approval,
single-instance lock, bounded runtime and signal-driven shutdown. Explicit
administrator recovery checks socket identity, kernel inventory and connection
refusal before removing a stale review socket. No activation operation, firewall
mutation, automatic restart or system service installation is included.
See [M0.7 instructions and evidence](docs/M0.7.md).

## M0.8 — authenticated local review client and desktop inspection

The operator can explicitly supply the protected Linux endpoint and independently
approved digest to the unprivileged desktop. The About & safety page offers a
one-shot status inspection; it never approves or activates rules. The CLI also
supports a separately explicit review/cancel exercise. Both verify kernel peer
identity and strictly validate inactive state, digest, challenge and metadata,
with bounded I/O, no retries and guaranteed connection closure. See [M0.8
instructions and exact evidence](docs/M0.8.md). Windows transport, native
firewall execution and installation remain unverified and incomplete.

## M0.9 — Windows named-pipe review source

A one-shot Windows review-only named-pipe prototype now implements a fixed
local endpoint, protected SYSTEM-owned DACL, restricted client rights, exact
account-token checks, digest/challenge validation and bounded request handling.
The Win32 path has **not been run on Windows**. This source-only lab increment
adds no firewall operation or installed service; Windows desktop integration
remains pending. See [M0.9 source, evidence and native acceptance gates](docs/M0.9.md).

## M0.10 — bounded lifecycle simulation

An internal, in-memory-only adapter/controller models a one-shot digest-bound
lease, pre-commit inventory, commit acknowledgement, cancellation, disconnect,
shutdown, expiration and post-removal inventory. Ambiguous or foreign state
causes a terminal unconfirmed stop without a blind delete or retry. The desktop
and review IPC are unchanged. No native adapter is selectable or invoked by
this simulator. See [M0.10 evidence and integration gates](docs/M0.10.md).

## M0.11 — deferred lifecycle simulation

Engineering-only, event-driven fake adapter and controller. Pending commit
cancellation is sticky; replies require exact ticket correlation and a bounded
reply deadline, and uncertain settlement remains terminal. The fake does not
run native I/O or a real watchdog. Desktop/service review remains inactive.
229 regression tests and six real Linux review-only smoke checks passed.
See [M0.11 evidence and native acceptance contract](docs/M0.11.md).

## M0.12 — Linux engineering DEB

A monitor-only amd64 DEB is included for internal packaging tests. It contains
no native helper, privileged service or enforcement controls. Eight build and
extraction smoke cases passed; actual Ubuntu/Lubuntu package installation and
native enforcement are not yet verified. See [M0.12 evidence](docs/M0.12.md)
and [preview install/removal instructions](packaging/linux/INSTALL.md).

## M0.13 — Linux lab table identity hardening

The isolated experimental nftables runner now checks pre-commit absence,
correlates successful commit with the observed table handle, rechecks identity
before handle-targeted deletion, and verifies subsequent absence. Its traffic
harness requires an exact child readiness identity. 247 regression cases pass
(18 new); nft output is mocked, not native evidence. The current 0.0.14 DEB is
still monitor-only; 0.0.13 is retained as historical. See [M0.13 evidence and
limitations](docs/M0.13.md). No production activation or QA handoff.

## M0.14 — Windows monitor-only packaging source

Prepared a restricted GUI-only Windows x64 source stage, PyInstaller spec,
per-user Inno Setup recipe and native build/acceptance instructions. 262/262
regression tests PASS (15 new), plus 12 staged GUI view/theme combinations
under lower-UID Linux/Xvfb. No Windows executable or installer built or
executed. The 0.0.15 monitor-only DEB was current for M0.14; older DEBs are historical.
See [M0.14 evidence and limitations](docs/M0.14.md) and the
[Windows packaging instructions](packaging/windows/INSTALL.md).
No production activation or QA handoff.

## M0.15 — WFP known-object readback source

The lab-only Windows worker uses explicit planned GUIDs, exact filter-ID
readback via a separate read-only WFP session and known-key absence after
normal dynamic-session close. The V2 transcript rejects legacy and ambiguous
reports. Native compilation, real packet tests and crash rollback are NOT RUN.
280/280 regression tests passed, including 18 new transcript cases. The
0.0.16 monitor-only DEB was current for M0.15; earlier DEBs are historical.
See [M0.15 evidence and limitations](docs/M0.15.md). Desktop enforcement is
disabled; no independent QA handoff or public release.

## M0.16 — Linux drop-counter acceptance source

The isolated traffic harness independently brackets read-only chain snapshots
with table-identity checks, validates the expected match/counter/drop rules,
requires positive IPv4/IPv6 packet and byte deltas during controlled traffic,
and checks table absence after cleanup. Counts are aggregate packet matches,
not connection counts or attack events. Mocked JSON and command tests only;
native nft and packet testing remain NOT RUN. See [M0.16](docs/M0.16.md).
Desktop activation remains disabled.

## M0.17 — independent WFP crash inventory source

Added a dedicated read-only known-GUID inventory executable source and strict
operator-side inspection of pinned raw trial transcripts. The lab wrapper can
capture stdout directly to a new file before mutation. 320/320 offline Python
regression tests passed; Windows native build, crash cleanup and packet proof
remain NOT RUN. See [M0.17](docs/M0.17.md). No desktop enforcement or QA handoff.

### Internal inactive review-service package supplement

A separate opt-in Linux review-only engineering DEB and static systemd unit
are available in the M0.17 review-package supplement. See
`docs/M0.17-review-package.md` and `packaging/linux/review/README.md`. This is not
an enforcement service, does not auto-start, and has not been installed on a
target systemd host. The monitor-only desktop DEB remains unchanged.

### M0.17 native network-change supplement (engineering only)

Linux route-netlink observer now has 14/14 actual isolated kernel notification
and latch checks, with zero-capability observer processes. It is a read-only
building block for future service inventory invalidation; not connected to
activation, not a firewall verdict stream, and not proof of blocking. See
[`docs/M0.17-network-events.md`](docs/M0.17-network-events.md).
Both packages are unchanged. QA and release remain held.

### M0.17 authenticated client endpoint integration

The optional Linux review CLI can now combine an explicitly digest-pinned local
plan, real read-only interface/gateway coverage, sticky network invalidation and
authenticated inactive review/cancel. The separate service remains unchanged.
New desktop engineering DEB revision `0.0.18-2`; earlier packages preserved.
Eight actual isolated extracted client/service checks passed. This is not
service-side host inventory or activation authority. See
[`docs/M0.17-client-endpoint-integration.md`](docs/M0.17-client-endpoint-integration.md).
Native enforcement and QA/release remain held.

## Public development-source import

This tree is derived from the verified M0.17 Client Endpoint Integration
checkpoint (0.0.18), SHA-256
`e312db287dc8e000680baf04f94d601c47beb499e19d890bdb4eb8494b409ee1`.
Historical binary packages and local raw evidence logs are intentionally
excluded from this public source import; references to those files in older
engineering documents describe the separately preserved local checkpoint.
The engineering CI workflow compiles the Windows lab helpers without running
them and tests Linux enforcement only on the explicitly authorized disposable
GitHub-hosted Ubuntu runner using the original isolation guard. Missing
prerequisites or a guard refusal are failures, not passes. Native CI results
are not established by the presence of the workflow. No formal release,
production activation, or independent QA clearance is implied.
