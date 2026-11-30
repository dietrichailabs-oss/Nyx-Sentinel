# NS-ENG-001 — Milestone roadmap / release gates

| Milestone | Engineering proof | State |
|---|---|---|
| M0 — research and safe foundation | Source/license inventory, local list parsers, conservative validation, passive connection snapshots, experimental UI, unit tests | Local engineering PASS; not independent QA |
| M1 — event adapters | Windows 10/11 and Ubuntu/Lubuntu real event capture; distinguish observed/attempted/blocked and permissions | NOT STARTED |
| M2 — privileged enforcement | Windows Firewall/WFP user-mode and nftables; IPv4/IPv6, inbound/outbound, temporary/permanent, allowlists, rollback, essential traffic | IN PROGRESS: shared compiler + isolated-lab adapter source; live tests pending |
| M3 — products & lifecycle | Tray, notifications, local history, threat-feed update scheduler, installer, DEB, uninstall cleanup, persistence disclosure | NOT STARTED |
| M4 — release evidence | Actual controlled network block/allow proofs, adversarial input checks, upgrade/reboot/VPN/firewall coexistence, independent QA and compliance | NOT STARTED |
| v1.0.0 — authorized release | Source + Windows EXE + Linux DEB + SHA-256 + license inventory + README/banner/icon + Chairman approval | BLOCKED |

## Highest-risk dependencies

- Firewall lockouts and policy coexistence require an independent rollback design.
- WFP/Windows event observations must not depend on installing old kernel drivers.
- Linux nftables event capture must be tested for kernel/version support.
- New remote threat feeds need legal/licensing/freshness approvals. No default
  feeds ship in M0.
- Windows 10/11, Ubuntu 24.04, and Lubuntu 26.04 require actual test hosts;
  Linux container tests and GitHub Actions do not substitute for them.
- Development of Windows and Linux backends proceeds in parallel with the
  shared data contracts, rather than Windows-only followed by a port.

## Release rule

No public release before independent QA, applicable security and compliance
review, and explicit Chairman authorization. Passing M0 unit tests does not
constitute blocking verification or release approval.

## M0.1 country/UI increment (2026-11-29)

- Unified dark/light dashboard with Windows 11 DWM-native matching caption.
- Country IPv4/IPv6 HTTPS data with CC0 source provenance, strict validation, atomic cache and inactive policy staging.
- Country CLI and offline tests; no real traffic enforcement.
- Windows caption appearance and live platform performance require on-device QA.
- M2 real enforcement remains NOT STARTED / release blocked.

## M0.2 engineering increment

- Shared deterministic policy compiler and adapter boundary revalidation.
- Windows dynamic WFP transaction helper (source only; SDK compilation and real packet proof pending).
- Linux isolated-namespace nftables trial runner (not executed; native runtime unavailable).
- 41 offline unit tests passed; no system firewall modifications.
- Owner-directed consolidated independent QA only after candidate completion. No QA_READY posted.

## M0.4 engineering increment

- Passive frequency indicators and opt-in local history implemented; 72 offline tests and 12 theme/view smoke checks passed.
- Native enforcement remains blocked pending OS-specific compilation, controlled traffic tests, safe authenticated privileged service, and recovery.
- Complete candidate also requires approved threat feeds/updater, permanent/temporary rule management, verified event adapters, background/tray operation, installers, and engineering evidence.
- No independent QA handoff or public release authorized.

## M0.5 engineering increment

- Bounded local review protocol with Linux kernel peer identity, fixed
  reviewed-policy digest, one-shot connection lifecycle and inactive status.
- No installed service, Windows authentication, or native enforcement added.
- Independent QA remains deferred; no QA_READY or release authorization.

## M0.7 engineering increment

- Separate Linux review-only process, fixed private policy, singleton lock,
  bounded lifetime, controlled shutdown and explicit inert socket recovery.
- 133/133 regression tests; 3/3 real cross-UID process smoke checks passed.
- No service installation, Windows transport, native activation or traffic
  proof. Independent QA handoff remains deferred.

## M0.8 engineering increment

- Explicit Linux authenticated offline client with pinned semantic digest,
  strict response validation and one-shot review/cancel CLI exercise.
- Unprivileged desktop status-only integration, no auto-connect or approval.
- 147/147 regression tests, 6/6 real cross-UID service/client smoke checks
  including an Xvfb desktop test. No native activation; no QA_READY.

## M0.9 engineering increment

- Windows review-only named-pipe source, explicit SYSTEM and approved-account
  identities, protected exact DACL, first-instance/remote-client restrictions,
  per-read token verification and strict shared review protocol.
- 171/171 regression tests, including mocked Windows API calls, and 6/6 live
  Linux cross-UID CLI/service/desktop smoke checks passed. Windows native path
  NOT RUN. No installed service or native firewall execution, no QA_READY.

## M0.10 engineering increment

- One-shot internal lifecycle simulation with explicit fake backend, immutable
  lease identity, absolute deadline and conservative unknown-state handling.
- 195/195 regression tests (24 new), 6/6 live Linux review-only cross-UID smoke
  checks. No native enforcement, installed service or QA_READY.

## M0.11 engineering increment

Deferred in-memory operation admission/poll/settlement model; one-shot
cancellation while commit is pending, per-operation deadlines and correlated
replies. 229/229 tests PASS (34 new), 6/6 existing real cross-UID Linux review
smoke checks PASS. No native backend accepted or exposed. Native tests and
independent QA remain outstanding; see M0.11.md.

## M0.12 engineering increment

Built a real monitor-only Debian package; 8/8 build/extract smoke cases PASS,
including reproducibility, lower-UID actual CLI launch and 12 packaged GUI
view/theme combinations under alternate test interpreter. 229/229 unchanged
regression tests and 6/6 existing live Linux review checks rerun PASS.
No target distro installation, native enforcement or QA_READY. See M0.12.md.

## M0.13 engineering increment

Isolated Linux lab source checks pre-commit table absence, correlates the
observed table name/handle with successful commit, rechecks before deleting
by handle, and requires verified absence. Traffic harness uses exact readiness
identity. 247/247 regression tests PASS (18 new), 6/6 existing real Linux
review-only checks PASS, 8/8 existing DEB cases rerun PASS on 0.0.14. No native
nft execution or production service, no QA_READY. See M0.13.md.

## M0.14 engineering increment

Restricted Windows monitor-only source stage, PyInstaller recipe, per-user
Inno Setup recipe and native acceptance checklist. 262/262 regression tests
PASS (15 new), 12 staged GUI navigation/theme combinations PASS under Linux,
6/6 existing Linux review checks and 8/8 DEB cases rerun PASS. Real 0.0.15 DEB
built. Windows binary/installer NOT BUILT/NOT RUN; no native firewall changes,
production service or QA_READY. See M0.14.md.

### M0.15 / 0.0.16

WFP known-object inventory/settlement source and strict V2 transcript parser.
280/280 regression tests PASS, 18 new transcript cases, 6/6 existing real
Linux review cases and 8/8 DEB cases rerun PASS. Monitor-only 0.0.16 DEB built.
Windows native compilation/readback/traffic and crash rollback NOT RUN.
