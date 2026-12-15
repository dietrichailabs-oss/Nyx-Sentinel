# Nyx Sentinel — monitor-only engineering DEB

Internal engineering preview, not the requested complete candidate. This package
contains no installed service, native firewall helper, privilege policy, kernel
module, activation UI, or maintainer scripts. It cannot enforce firewall rules.
Country selections and list matches are inactive indicators only.

Target: Ubuntu 24.04 / Lubuntu 26.04 amd64. Native distro install/upgrade/remove
and desktop menu integration remain to be verified on controlled target hosts.
System dependencies: Python 3.11+, Tk, psutil and iproute2, supplied by the distro.

Revision -5 is a proposed, unbuilt successor; redistribution and installation
remain held pending data-license disposition and exact package acceptance.
Do not use a historical archive as a substitute. Only after explicit authorization,
on a disposable target host, verify the exact approved artifact SHA-256 from the
engineering manifest, then run:

```sh
sudo apt install ./nyx-sentinel-preview_0.0.18-5_amd64.deb
```

Launch as a regular user, never with sudo: `nyx-sentinel-preview` opens the GUI.
`nyx-sentinel-preview --help` lists the offline CLI commands. The desktop menu
entry is Nyx Sentinel (Engineering Preview). No service is started at login.
The installed user guide, license and dependency inventory are under
/usr/share/doc/nyx-sentinel-preview.
No automatic list download or activation is performed by the launcher.

Removal: `sudo apt remove nyx-sentinel-preview`. The package intentionally has
no scripts that touch your home directory; removal preserves per-user data in
`${XDG_DATA_HOME:-$HOME/.local/share}/nyx-sentinel`. If desired, review and remove
that directory manually, after exporting anything you wish to preserve. No
firewall rollback is needed for this monitor-only package.

Build from the source tree without elevation:
`python3 packaging/linux/build_deb.py OUTPUT_DIRECTORY --epoch 1795996800`.
This requires dpkg-deb; it does not install the result. Keep it internal until
Engineering and QA authorize a complete candidate.

The optional `review-client --exercise-review --endpoint-plan FILE` also takes
all four existing explicit review endpoint settings. FILE is a readable local
copy of the same administrator-reviewed plan, verified by semantic digest. It
checks observed interface/on-link gateway coverage in the client network
namespace before consuming the review and after cancellation. Missing coverage,
network-change notification or uncertain inventory stops the command. No plan is
uploaded to the service; no automatic allowlist or firewall change occurs. The
separate service remains review-only in its own private network namespace.
Success is not service-attested host coverage, DNS/VPN completeness or activation
approval. Do not treat it as such. The prior revision -1 DEB is preserved as the
previous checkpoint, not the package containing this optional feature.
