# Release acceptance

Evaluate an immutable artifact set, not whichever build happens to be on a
machine. Record the source commit, installer SHA-256, policy digest, OS build,
and which function is actually bundled. Record PASS, FAIL, BLOCKED, or NOT RUN
for each row below. A synthetic, hosted, or isolated pass should retain its scope.

| Gate | Evidence to collect | Current limit |
|---|---|---|
| Package and onboarding | Windows EULA accept and decline, installed guide and Start shortcuts. Linux installed guide and copyright. Match package receipts and dependency notices. | Windows unattended installation does not test the visible accept/decline flow. |
| Desktop features | Test live updates and country name/code search, local list import, staged state, policy preview, history default-off and opt-in, export, and clean exit on target OSes. Check tray and notifications if shipped. | Monitor-only UI does not qualify as enforcement. |
| Native policy | Install and apply a supported full country policy. Exercise inbound/outbound, TCP/UDP, IPv4/IPv6 with listed and unlisted peers and confirm native verdict attribution. Verify review/consent, authenticated service, and refusal of altered plans or untrusted clients. | Windows full-country backend and installed production activation are not available. Linux enforcement is an isolated lab only. |
| Connectivity and recovery | Establish a fresh baseline. Verify allowed traffic, DNS, VPN and existing firewall controls. Read back owned rule removal or expected persistence after Stop, expiry, process loss, network changes and reboot. Test uninstall under active and inactive states. | Lab packet and expiry evidence is not a host connectivity, boot or production coexistence test. |
| Platform lifecycle | Install, launch from the OS menu, upgrade with user data preserved, uninstall and verify only intended files, rules and services remain. Windows 10/11 and Ubuntu 24.04/Lubuntu 26.04 on target hosts. | Hosted Windows Server and Ubuntu are engineering evidence, not the physical matrix. |
| Release disposition | Exact installers and checksums, verified signature status, complete third-party notices and redistribution review, independent QA and owner release decision. | Not a release or authorization to publish binaries. |

Windows enforcement acceptance belongs on the authorized isolated Little Bro
fixture. The main dev rig is not part of this test. Use the existing
[Little Bro preparation](LITTLE_BRO_WFP_PREPARATION.md) for the bounded WFP
grouping experiment, but keep its evidence separate from production acceptance.

Run Linux packaging and the installed isolated lab independently of the
Windows backend. The regular DEB remains monitor-only. Installed lab CI tests both a synthetic
policy and a full-size public country policy inside disconnected namespaces.
The lab DEB keeps a
separate package identity and has no automatic activation or service.
