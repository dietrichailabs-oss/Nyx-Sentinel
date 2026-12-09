# Windows engineering preview: native build and acceptance

Monitor only. Not a public release, firewall, installed service or independent
QA candidate. This recipe does not download tooling, sign or elevate. Build on
an authorized x64 Windows 10/11 host in a clean user-owned build directory with
trusted Python 3.11+ x64, Tk, psutil, PyInstaller 6.x and Inno Setup 6.3+ (6.x) already
installed. Use an isolated, pinned, reviewed dependency environment; preserve
exact wheel hashes, transitive dependencies and all required redistribution
notices. The build script records installed versions and file hashes, not a
complete SBOM or an independent verification of tool provenance.

```powershell
# From the source root, using the trusted build interpreter:
python -I packaging/windows/build_preview.py C:\Engineering\NyxPreview015 `
  --iscc 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe' `
  --notices C:\Engineering\ReviewedThirdPartyNotices
```

The output directory must not exist. The notices directory must contain the
reviewed notices for the actual Python/Tcl/Tk/psutil/PyInstaller bundle. Both
Windows build paths accept only a bounded plain-text notice inventory; executable,
binary and changed notice files are refused. The desktop build manifest records
the exact notice hashes and NOT VERIFIED review status; it is not a license
approval. Inspect
`source-manifest.json`, the generated bundle, the PyInstaller analysis/archive
inventory, and `build-manifest.json`. Verify all installed file hashes against
the manifest. The EULA is shown by Setup. The installed README is the user guide and is
also available from Start. The script emits an unsigned installer only after the native
build succeeds; no successful build is claimed by source staging alone.

On Linux, `python packaging/windows/build_preview.py /tmp/new-stage --stage-only`
creates source inputs only; it cannot produce a Windows binary.

## Hosted installer lifecycle evidence (engineering only)

The disposable Windows Server 2022 workflow exercises the compiled preview
installer using a verified non-elevated token on a private desktop and a bounded
process job. It compares all installed payload hashes with the built bundle,
allows only generated Inno uninstaller files, runs the installed frozen desktop
smoke, and verifies per-user uninstall and absence of the install directory and
registrations. See the separate installer-lifecycle receipt; a compile receipt
alone is not an install PASS. No installer is distributed.
This installer is not a service installer, signed distribution or physical Windows acceptance.
Separately, hosted Windows Server 2022 engineering tests exercise the fixed
production-identity manual-start LocalSystem status-only service, protected plan
custody, explicit provisioning, authenticated restricted GUI exchanges, recovery
and stopped-service removal. This is not physical Windows packet enforcement.

## Build the separate status-only service (engineering hold)

In the same trusted pinned Windows build environment, from an exact reviewed clean
Git checkout, use the same non-installing builder as hosted CI:

```powershell
python -I packaging/windows/build_preview.py C:\\Engineering\\SentinelStatusHeld `
  --status-only --source-commit $approvedCommit
```

The output must be new and outside the checkout. The `NyxSentinelStatus` executable bundle, `status-admin` directory (the exact
administrator provisioning script, instructions and project license), and adjacent
`status-service-build.json` receipt are separate from the desktop installer.
The receipt inventories the executable and administrator bundles separately.
The status payload includes the project license. To include separately reviewed
third-party text notices for the exact build environment, add
`--notices C:\Engineering\ReviewedStatusNotices` to the status-only build command.
The builder copies the exact text inventory into the service payload and records
its hashes in the receipt. An omitted directory is explicitly recorded as
`NOT PROVIDED`; a supplied directory is recorded as `NOT VERIFIED` because
copying notices is not a license or completeness review. In both cases the
engineering package remains release-blocked.
Keep both in trusted administrator-controlled staging and compare every file
against the independently pinned receipt before any authorized execution. Preserve the receipt SHA-256 independently along with the approved
source commit and independently reviewed policy digest. No approved plan is
bundled; this command neither registers nor starts a service. The packaged
`status-admin/status_provision.ps1` is a separately authorized administrator
procedure, not part of the per-user installer. Hosted lifecycle testing uses
that packaged script only after verifying its exact inventory. The provisioning
entry also refuses a mismatched administrator package before installation or
removal. This is an additional consistency check, not a substitute for
authenticating the script from the independently pinned receipt before running it. No distribution or end-user execution approval
is implied; dependencies/notices, signing and physical acceptance remain held.

If an authorized stopped-service removal deleted the SCM entry but left the
complete protected payload, a separately approved `-RemoveOrphaned` recovery
mode uses the same pinned build receipt, source, administrator inventory and
original approved plan bytes. Its distinct approval is `REMOVE ORPHANED STATUS
PAYLOAD ONLY`. It refuses any existing SCM/registry entry or status process,
changed plan, changed inventory, or unprotected/reparse object. This mode does
not launch a helper, validate a new policy, register/delete a service, or touch
firewall settings. The independently supplied approved plan and receipt must be
retained from the original installation. Serialize administrator maintenance;
partial or mixed payloads remain held for individual review. Both removal modes
also refuse unexpected empty directories: the pinned file inventory does not
authorize deleting unrelated directory objects. Provisioning and stopped-service
removal also refuse an existing process named NyxSentinelStatus.exe (even
outside the installation); a stopped SCM entry alone is not proof of process
absence. If rollback cannot prove the SCM identity and process are absent,
retain the payload for individual administrator review rather than delete it.
Any failure after successful SCM registration retains both the service and
payload; provisioning does not automatically delete a potentially ambiguous
SCM entry. An administrator must inspect the real service configuration and
the pinned inventory, then separately authorize exact stopped-service removal
if every removal prerequisite is satisfied.
No process is stopped by these guards. This is a held
engineering procedure, not authorization to run it on a physical machine.

## Native acceptance (NOT RUN in M0.14)

On a disposable authorized Windows test machine (not an ambient production
host), test with an ordinary account, including an account without admin
membership. Record OS build, architecture, Python/tool versions, exact installer
SHA-256, Authenticode status, and screenshots/logs with synthetic data only.

1. Verify PE architecture and embedded `asInvoker` manifest of the app; inspect
   bundled application-module list using PyInstaller archive viewer. No WFP helper, service entrypoint, policy activation or lifecycle simulator
   should be bundled. The shared named-pipe adapter and status-only client are
   included for explicitly configured inactive status inspection. Confirm the installer uses per-user paths and does not
   request elevation, register a service, modify firewall or autostart entries.
2. Install, launch from Start menu, and verify asset display, live observations,
   offline list import, staged country indicators, history off by default,
   explicit history enable/disable, clean exit, and all six views in both themes.
   Check title bar, minimize/maximize, Snap and supported DWM colors. Record
   access-denied/partial socket data honestly. Service inspection must remain disabled on ordinary launch. Verify no unexpected network traffic; country refresh only on click.
3. Launch with arbitrary arguments (should refuse), except explicit
   `--review-status SID SHA256` (independently supplied account and policy digest;
   no connection until the About & safety inspection button is clicked). A wrong
   SID, unavailable or unauthenticated pipe, or wrong digest must refuse without
   fallback. Hosted SYSTEM-owned status exchange is distinct from installed production service qualification. Launch and explicitly test elevated
   invocation only on the isolated host (should refuse before GUI initialization).
   Do not elevate during normal install or use.
4. Uninstall via Settings/Apps or the registered uninstaller while the app is
   closed. Verify Start menu and installed payload removal and no service or
   firewall changes. User-created cache/history intentionally remains; remove
   only after explicit approval and backup if desired. For preview replacements,
   uninstall before installing a new build; in-place upgrade is not qualified.
5. Repeat on both supported Windows versions. Record all failures; do not turn
   source or mock tests into native acceptance evidence. No release or QA_READY
   until the complete product and native enforcement are independently qualified.
