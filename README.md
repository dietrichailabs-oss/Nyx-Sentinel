# Nyx Sentinel

**Project Resurrection** · **Dietrich AI Labs** · NS-ENG-001  
Target: **1.0.0** · Status: **IN DEVELOPMENT**

Nyx Sentinel is a modern, lightweight, local-first successor in spirit to PeerGuardian and PeerBlock. It is intended to be free, open source and subscription-free.

## Planned capabilities

- Windows 10/11 x64 and Ubuntu 24.04 / Lubuntu 26.04 x64, developed in parallel.
- Unified desktop interface with native window controls and consistent light/dark themes.
- Live network activity, IPv4/IPv6, local event history, legacy IP lists and country IP ranges.
- OS-native enforcement using Windows Filtering Platform and Linux nftables; no custom kernel drivers.
- Manual blocking, opt-in automatic enforcement, allowlists, expiry, emergency suspension and rollback.
- No telemetry, mandatory accounts or upload of network activity.

## Development status

The existing M0.4 engineering checkpoint was packaged locally. Its reported offline unit suite passed 72/72 tests and Linux desktop smoke checks passed 12/12. Native traffic blocking, privileged-service integration and installers remain incomplete and unverified.

**This repository has just been initialized. The complete M0.4 source tree has not yet been imported. Do not treat this repository as an installable product or an independent QA candidate.**

The public source-development repository is not a public software release. No release or QA-ready handoff is authorized until the complete candidate and required engineering evidence are available.

## Attribution

Inspired by PeerGuardian (Phoenix Labs, Cory Nelson and Tim Leonard) and PeerBlock (PeerBlock LLC, Mark Bulas and contributors). Independent Sentinel code is intended to use the MIT license; historical or third-party material retains its own licensing requirements.
