# Windows country-scale app-scoped experiment

The ordinary Windows preview remains monitor-only. This separate, opt-in native
test path accepts a digest-pinned country policy and adds the exact dedicated
peer executable identity to every WFP filter. Nothing integrates it into the
preview or activates it at startup. It borrows the existing dynamic-session
lifetime and known-key checks. It does not install a service, permanent rule,
permit rule, or dependency.

## What this can test

The current unscoped lab keeps its 4,096 directional address ceiling. The scoped
experiment admits at most 65,536 directional address conditions and groups up
to 32 exact prefixes per layer/filter, without merging across gaps or changing
the policy digest. It retains a 4,096 filter ceiling, rejects non-global and
broad input, and operates for at most 60 seconds. The plan's existing
essential-address exclusions are unchanged.

The scoped mode adds one ALE application identity condition independently from
the remote-address group. Windows construction and native packet classification
are different checks. Do not treat a passed compile, WFP object readback, or
an estimate as proof that Windows implements the expected address union AND
application match on each target.

## Physical qualification

Use an authorized, disconnected Windows lab (for example an isolated Hyper-V
switch with no uplink), a reusable packet peer, and a separate management path.
Do not change the host firewall or remote access to set up the test, and do not
run the mutating helper on hosted CI or a live dev rig.

1. Build and independently verify the native helper and read-only observer using
   `tools/build_wfp_native.py`. Freeze
   `native/windows/wfp_packet_probe.py` as a separate x64 Windows executable
   called `nyx-sentinel-country-test-peer.exe` using a reviewed PyInstaller
   environment, and hash the executable. Put it and the native binaries in
   administrator-controlled, non-reparse local directories. Compile a local
   plan with explicit essentials, both directions, and a lease no longer than
   60 seconds. Keep its digest and the provider-input hash.
2. Before activation, establish delivery with fresh nonces. After the helper
   reports exact commit, test both address families and directions, TCP and
   UDP, and at least two distinct included prefixes from the same condition
   group. Use peers assigned only on the isolated switch. Check a gap and an
   excluded address. Also run otherwise identical traffic from a separately
   named executable to prove the scope does not block other apps.
3. Use `python -m native.windows.run_lab` with the reviewed plan,
   `--isolated-lab --country-app-probe PATH --peer-sha256 HASH`,
   `--helper PATH --helper-sha256 HASH --approve-digest HASH`, and a new
   `--transcript-out PATH`. The experimental return is deliberately
   nonqualifying because packet evidence is collected separately.
4. After lease expiry, check known-key absence using
   `python -m native.windows.inspect_crash` with the same plan, digest, its
   `--country-app-probe` flag, the pinned observer hash, and the original
   transcript hash. Independently repeat fresh traffic and record restored
   connectivity. In a separately approved run, terminate the helper and check
   the same recovery evidence. Record commit and rollback timings and resource
   costs. Reject any disagreement, missing evidence, or unexpected narrowing.

This cannot qualify Windows host-wide country enforcement. Scope removal,
service and UI authorization, resource and recovery limits, and physical
Windows 10/11 packet equivalence are still separate gates.

## Integrated dashboard path

This is a separate source-launched engineering dashboard, not a feature in the
regular Windows installer. It uses a distinct authenticated local pipe. The
ordinary account cannot activate a different policy or pass executable paths to
the privileged broker.

Inside the approved isolated Hyper-V guest, prepare an admin-maintained direct
`NyxSentinelCountryLab` folder under Program Files. Its protected owner and ACL
and those of `approved-plan.json` and the three binaries must match the
administrator/SYSTEM-only custody checks. Use trusted protected source and
Python to start the broker as SYSTEM in the guest, using
`python -m native.windows.country_desktop_broker` with
`--isolated-hyperv-lab --client-sid SID --approve-digest HASH` and the pinned
`--helper-sha256`, `--observer-sha256`, and `--peer-sha256` hashes. No process
is installed, started at sign-in, or elevated by the dashboard. The broker
refuses hosted runners, non-Hyper-V machines and guests with default routes.
An operator still verifies the private switch and independent recovery access.

In the same guest, the approved ordinary account can open the lab dashboard
with `python -m nyx_sentinel windows-country-desktop --isolated-hyperv-lab
--plan PATH --approve-digest HASH` using an independently readable copy of the
same plan. The dashboard can request one Apply and Stop against that broker.
Active means exact installation was reported, not that any packet was blocked.
Off requires a separate observer to confirm all known objects are absent.
Unconfirmed requires independent recovery checks before another run. The
broker retains its transcript in the protected lab directory. Physical packet
evidence still follows the test matrix above.

### First live dashboard test

The dashboard now uses **one remote prefix per filter**, with the dedicated
test application identity as the other condition. It refuses plans over 4,096
directional filters. The grouped country-scale constructor stays a separate
experiment. It is not a supported way to turn large country lists on from the
dashboard. Do not use the previous dashboard bundle for this exact-prefix test.

1. Use two x64 Windows guests on a **private** Hyper-V switch (no uplink,
   gateway, NAT, or bridged adapter). Keep management on the Hyper-V console.
   On the isolated adapter of the DUT guest use `45.100.45.10/24` and
   `2606:4700:45::10/64`. On the peer use `45.100.45.21/24`,
   `45.100.45.25/24` and `45.100.45.23/24`, plus
   `2606:4700:45::21/64`, `2606:4700:45::25/64` and
   `2606:4700:45::23/64`. Never assign these pairs on an Internet-connected
   interface. The `.23` and `::23` aliases are excluded controls.
2. From the bundle's verified source copy run
   `python -m nyx_sentinel.windows_country_fixture approved-plan.json`.
   It writes the reproducible four-host, eight-filter fixture and prints its
   semantic digest. Provision the protected plan and binaries as above. Launch
   the ordinary dashboard first and start the one-shot SYSTEM broker just
   before clicking Apply, since the broker's client wait is 30 seconds.
3. Check delivery **before Apply**, while the dashboard says **Active**, and
   after **Stop** says **Off**. For outbound use the pinned executable from its
   protected path on DUT as sender and the peer as receiver. For inbound use
   the pinned executable on DUT as receiver. Execute the protected DUT probe
   from the separately authorized administrator console, not from the ordinary
   dashboard account. Use fresh nonces for each receiver-first test. A baseline
   failure stops the test. Never turn off the guest firewall to force a pass.
4. For each family, direction, and protocol, check delivery at both test
   addresses and the excluded control. Test traffic must fail to reach the
   receiver during Active, while the control still delivers. Repeat with the
   same executable bytes at a different absolute path on DUT to check app
   isolation. Use new connections, and split cases across new one-shot
   sessions as needed to stay inside each lease. Save both endpoints' output,
   the dashboard state, and the protected trial log. An ambiguous result is
   not a pass. For a separate known-key snapshot after Stop use the
   `inspect_crash` command above with both `--country-app-probe` and
   `--exact-prefixes`.

Example first outbound IPv4 case, before Apply. Run the receiver on the peer:

```powershell
.\nyx-sentinel-country-test-peer.exe receive tcp --local 45.100.45.21 --peer 45.100.45.10 --port 47836 --nonce 5dda4d28f8914b59bc519dcfad33aa01 --timeout 20 --isolated-lab
```

After the peer prints `READY`, run this on DUT from the protected folder:

```powershell
.\nyx-sentinel-country-test-peer.exe send tcp --local 45.100.45.10 --peer 45.100.45.21 --port 47836 --nonce 5dda4d28f8914b59bc519dcfad33aa01 --timeout 3 --isolated-lab
```

Only the receiver's `DELIVERED` proves baseline delivery. For repeat runs use
fresh values from `[guid]::NewGuid().ToString('N')` and use the same value on
both sides for that pair.

To avoid retyping addresses and reusing nonce values, the source checkout also
includes a **print-only** helper. It does not open sockets, talk to the VMs or
modify firewall rules. Use the existing verified test ZIP on the two guests.
Generate each phase's pair separately. Copy only the command after the console
label, first to the receiver, then to the sender after `READY` appears.

```powershell
python -m tools.windows_country_probe_commands --phase before
python -m tools.windows_country_probe_commands --phase active
python -m tools.windows_country_probe_commands --phase active --case control
python -m tools.windows_country_probe_commands --phase after
```

These commands cover the first outbound IPv4/TCP smoke only. Select
`--direction in`, `--family 6`, `--protocol udp` and `--case test-2` for
additional matrix rows. The helper prints an expected outcome, not a verdict.
Only live receiver output and independent cleanup evidence can qualify the test.
