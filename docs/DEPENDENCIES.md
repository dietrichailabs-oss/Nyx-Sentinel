# Development dependency and license inventory

| Component | Purpose | Status and license |
|---|---|---|
| Python 3.11+ | Application runtime | PSF-2.0 + upstream notices; distribution review needed |
| `psutil` 5.9–8.x | OS socket snapshots | BSD-3-Clause (verify exact wheel dependency license) |
| `tkinter` / Tk | Current cross-platform UI | Python stdlib + Tcl/Tk BSD-style license; inspect bundled installers |
| `iproute2` (Ubuntu package) | Optional Linux endpoint review via `ip -j`; declared DEB dependency | External distro-provided dependency; not bundled. See the [Ubuntu package](https://packages.ubuntu.com/noble-updates/iproute2) and installed `/usr/share/doc/iproute2/copyright` for applicable terms. |
| Windows DWM APIs | Native titlebar matching on Windows 11 | System API, not a redistributable dependency |
| `ipverse/geo-ip-blocks` | Optional downloadable country IP data | CC0-1.0 (public-domain dedication), not bundled |
| Python stdlib (`ipaddress`, `urllib`, `json`, `hashlib`) | List admission, storage, checksums | Part of Python distribution |

The bundled country-code/display-name catalogue is distinct from optional IP-prefix downloads. Its upstream attribution and redistribution terms remain unresolved; redistribution is held pending compliance review.

No legacy PeerBlock/PeerGuardian source or binary dependencies are imported.
These entries are *not* a complete binary-release SBOM. Build-time wheels,
Tk libs, OS packaging components, and their notices need final QA/compliance.
