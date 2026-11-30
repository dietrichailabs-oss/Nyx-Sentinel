# Development dependency and license inventory

| Component | Purpose | Status and license |
|---|---|---|
| Python 3.11+ | Application runtime | PSF-2.0 + upstream notices; distribution review needed |
| `psutil` 5.9–8.x | OS socket snapshots | BSD-3-Clause (verify exact wheel dependency license) |
| `tkinter` / Tk | Current cross-platform UI | Python stdlib + Tcl/Tk BSD-style license; inspect bundled installers |
| Windows DWM APIs | Native titlebar matching on Windows 11 | System API, not a redistributable dependency |
| `ipverse/geo-ip-blocks` | Optional downloadable country IP data | CC0-1.0 (public-domain dedication), not bundled |
| Python stdlib (`ipaddress`, `urllib`, `json`, `hashlib`) | List admission, storage, checksums | Part of Python distribution |

Generated offline country names come from an ISO-3166 country display dataset;
licensing and downstream attribution should be re-checked before release.

No legacy PeerBlock/PeerGuardian source or binary dependencies are imported.
These entries are *not* a complete binary-release SBOM. Build-time wheels,
Tk libs, OS packaging components, and their notices need final QA/compliance.
