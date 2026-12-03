# Little Bro physical Windows grouping preparation — HOLD / not QA_READY

This is a build-only and offline evidence preparation procedure. **Do not run either
native executable, elevate the wrapper or change firewall/network settings until
the owner explicitly approves the exact machine, isolated topology, source
commit, compiled hashes, plan digest, peer fixture, duration and recovery route.**
Little Bro is a physical PC, not an assumed accessible test host. No Hyper-V,
Sandbox, hosted CI enforcement, corporate network or Internet-routed test.

## 1. Build without elevation (no native execution)

On a trusted Windows x64 development machine with Python 3.12, Git, CMake and
Visual Studio 2022 C++ tools/Windows SDK, obtain the approved exact source
commit from the engineering issue, not the floating branch. In regular PowerShell,
from a fresh dedicated checkout, run:

```powershell
git rev-parse HEAD
git status --porcelain
# Stop unless HEAD is the approved exact commit and status is empty.
$root = (Get-Location).Path
$out = Join-Path (Split-Path $root -Parent) 'sentinel-wfp-build-held'
$cmake = (Get-Command cmake.exe -ErrorAction Stop).Source
python tools/build_wfp_native.py $root $out --cmake $cmake
if ($LASTEXITCODE -ne 0) { throw 'Build did not pass' }
Get-Content (Join-Path $out 'build-result.json')
Get-FileHash (Join-Path $out 'build/Release/nyx-sentinel-wfp-trial.exe') -Algorithm SHA256
Get-FileHash (Join-Path $out 'build/Release/nyx-sentinel-wfp-inventory.exe') -Algorithm SHA256
```

The existing compile-only collector stages exactly the reviewed C++ inputs
and produces source/build manifests and logs, not native execution. Retain the
two compiled binaries locally and record the exact build-result and executable
hashes. Do not copy unsigned trial executables into the normal desktop install.
Do not publish binaries or raw host logs to the public repository. The hosted
compile-evidence ZIP contains evidence only; it is not the native executable bundle.

## 2. Offline matrix (no elevation or activation)

Engineering/QA must first review an exact canonical plan with both directions,
two separate blocked prefixes in the same 32-condition group for each address
family, an unprotected gap between those prefixes, and an explicitly inventoried
essential remote address. Use an isolated peer with only the exact test addresses;
all test addresses must be disconnected from actual public routes. Do not infer
essential endpoints from this checklist. Keep the aggregate cap unchanged.

To remove manual plan construction, the offline candidate builder accepts a local
JSON object with exactly four keys: `blocked_prefixes` (explicit proposed CIDRs),
`essential` (complete explicit essential CIDR inventory), `lease_seconds`
(5–300), and `peers` (the two-family object below). Do not use real Internet
endpoints or copy unit-test addresses into a connected network. No addresses
are preselected by the tool. Each essential peer must be inside the original
candidate block and removed by the shared exception compiler.

```powershell
$env:PYTHONPATH = $root
python tools/prepare_wfp_candidate.py $candidateJson $newHeldDirectory
if ($LASTEXITCODE -ne 0) { throw 'Candidate rejected; no trial authorized' }
```

This writes `plan.json`, `matrix.json` and `receipt.json` to a new directory.
The receipt binds both file hashes and the semantic plan digest. Treat an absent
receipt, changed hash or incomplete output as a refusal. These are review
artifacts only, not a signed approval or proof of isolation. Keep all local
address values private; return only reviewed hashes and the isolation description.
Independent review and explicit owner authorization are still required.

After independent review, retain the receipt SHA-256 separately from the held
bundle and original private manifest. Before an execution approval, recompile
and verify the exact three-file inventory offline (no elevation):

```powershell
python tools/prepare_wfp_candidate.py $candidateJson $newHeldDirectory --verify-receipt-sha256 $reviewedReceiptSha256
if ($LASTEXITCODE -ne 0) { throw 'Candidate verification refused; stop' }
```

This rejects changed plan/matrix/receipt bytes, missing or extra files and a
changed original manifest that affects the candidate. A matching result remains
NOT_EXECUTED and BLOCKED. It does not lock files against later changes; repeat
independent hash checks in the protected execution directory at admission.

For an already independently compiled plan, the existing matrix-only route
remains available. Create a local peer JSON object with keys "4" and "6"; each contains exactly
"member_first", "member_second", "gap", "essential" with the actual peer IPs
assigned for the proposed lab. The script refuses mismatches; it never creates
a plan, starts a peer or adds a firewall rule.

```powershell
$env:PYTHONPATH = $root
python tools/prepare_wfp_qa.py $plan --approve-digest $digest --peers $peers --output $matrix
if ($LASTEXITCODE -ne 0) { throw 'Matrix rejected; no trial authorized' }
Get-FileHash $matrix -Algorithm SHA256
```

Here $plan, $digest, $peers and $matrix must be explicit reviewed local values.
Use a new output file. The semantic plan digest is not the raw file hash.
Return the commit, build manifest digest, both executable hashes, matrix
digest, OS build, physical isolation description and proposed lease to QA
without exposing personal IPs, device names, or raw logs in the public issue.

## 3. Physical execution gate (NOT AUTHORIZED by this document)

After separate explicit owner authorization and independent review, a qualified
operator may use the existing bounded trial wrapper described in
[WFP_GROUPING_PROBE.md](WFP_GROUPING_PROBE.md). Before each comparison, verify
physical disconnection, existing firewall restrictions, fresh baseline
connectivity, complete essential inventory, known-object absence and no other
active Sentinel trial. Use a protected, administrator-controlled directory,
exact reviewed hashes, fresh exclusive transcript files and separate runs for
group sizes 1 and 32. The wrapper's experimental result remains unqualified
even after a clean helper exit. Use the dedicated read-only inventory observer
with the same grouping mode and exact transcript hash; require independent
absence and restored connectivity before another run or reconnecting.

The generated matrix defines 32 fresh flow cases per mode across direction,
family, protocol and peer role. Record baseline, active and post-close for
each case, with matching nonce-based receipt or timeout and connection
identity. A failure at baseline invalidates the case; a failed/uncertain active
or recovery observation stops the trial, with no automatic retry or broad
fallback. If the lease cannot accommodate all cases, independently approve
separate trials with identical digest and fresh evidence; do not extend the cap.
Record known-key inventory, commit/rollback, crash/expiry, BFE/kernel memory,
classification cost and existing firewall coexistence. Distinct-field AND needs
a separately reviewed native candidate; this single-address-field experiment
does not exercise or qualify it.

No production activation, no release, no QA_READY, and no claim that Windows
OR semantics or country-scale enforcement has passed.
