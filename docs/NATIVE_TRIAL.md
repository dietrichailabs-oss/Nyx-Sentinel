# M0.2 — Native trial implementation status

Engineering development only. No QA handoff, release approval, or production
activation. The desktop and public CLI are intentionally monitor-only.

## Architecture

`nyx_sentinel/enforcement.py` compiles block records and country prefixes into
canonical disjoint IPv4/IPv6 intervals. Explicit essential addresses and
user exceptions are subtracted, not represented as OS permit rules. Built-in
reserved/local space is protected. Both adapters use drop-only rules. The
policy digest binds the ranges, directions, exceptions, essential inventory,
and lease. Plans must be independently revalidated before enforcement.

The Linux experimental runner requires an isolated network namespace distinct
from PID 1 and without default routes, a manually approved plan digest, trusted
administrator-controlled code and root privileges. These guardrails are not a
proof of physical isolation. It creates a randomly named exclusive inet table
in a single nft batch after `--check`. Separate input/output hooks use only
Sentinel-owned timed interval sets and counter/drop rules. Never flush an
existing ruleset or create a broad permit rule. On confirmed commit, attempt
exact-table removal on normal exit/SIGINT/SIGTERM; on hard kill, timed elements
are intended to expire. Uncertain create/cleanup must be investigated in the
lab, not treated as verified. Native syntax and kernel timeout semantics have
not been exercised in this development environment.

Windows source uses the supported Windows SDK WFP management APIs in user
mode. A dedicated dynamic session and sublayer are created in a transaction,
with separate ALE receive/accept and connect filters for IPv4 and IPv6.
Session closure/process termination should remove dynamic WFP objects. No
kernel driver, persistent/boot-time filter or permit rule is added. The
native helper is not an installed service or a production privilege boundary.
It accepts a manually reviewed, trusted administrator's isolated-lab input;
its independent static checks are not a substitute for the planner's full
essential endpoint review. It caps the experiment at 4096 filters, so full
large-country Windows enforcement is **not implemented or qualified** yet.
The Windows CI workflow includes compilation only (not real firewall tests).
The SDK compile was not executed here.

## Required before enabling enforcement in the app

- Trusted installed service and authenticated IPC, including client identity,
  request limits, validation, access controls and explicit user consent.
- Actual interface/gateway/DNS/VPN/OS update endpoint inventory and network
  change handling, especially public addresses and dynamic DNS/CDN changes.
- Full-country scale on Windows, verified live IPv4/IPv6 packet blocking,
  direction semantics, blocked event attribution, and correct coexistence.
- Manual/permanent/temporary policy lifecycle, emergency suspension, crash
  recovery and installer/upgrade/removal cleanup on both platforms.
- Windows 10/11 and Ubuntu/Lubuntu tests on authorized isolated hosts, including
  expected allowed traffic, rollback after kill/reboot, and existing firewall
  restrictions. A rendered plan or counter is not sufficient evidence.

Official implementation references:
- https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
- https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0
- https://wiki.nftables.org/wiki-nftables/index.php/Sets
- https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts

No historical source or binaries were copied into these implementations.

M0.13 supersedes the earlier name-only cleanup procedure: the isolated lab
source now requires pre-commit name absence and observed name/handle after
successful commit, verifies identity before deletion by handle, and confirms
subsequent name/handle absence. This is correlation under a controlled lab
assumption, not atomic ownership enforcement against a privileged peer.
Actual nft execution is still NOT RUN. See M0.13.md for exact limitations.

M0.15 supersedes the earlier WFP acknowledgment-only protocol with V2
known-key inventory readback and absence reporting after dynamic-session
close. The C++ path remains uncompiled and untested on Windows; see
M0.15.md for the native gate and explicit limitations. Use no V1 workers.
