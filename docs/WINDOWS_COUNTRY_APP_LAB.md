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
