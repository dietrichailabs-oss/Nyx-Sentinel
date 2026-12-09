# Native lab package — engineering only

This separate amd64 DEB installs the exact authenticated native lab code and
its existing launcher under /usr/lib/nyx-sentinel-native-lab. It contains no
systemd unit, maintainer script, automatic start, desktop menu entry, or
production enforcement permission. It is not a distributable release.

Only an explicitly authorized disposable Ubuntu 24.04 host with existing
administrator access, CAP_NET_ADMIN, CAP_SYS_ADMIN and the listed dependencies
may run the existing launcher. The launcher creates private network and mount
namespaces, refuses PID 1's network namespace and default routes, and retains
the original worker guard. Do not execute the worker directly or change the
host firewall. On a disposable hosted CI runner, install the package, invoke
the installed launcher in desktop-authenticated mode and remove the package after the
lab has settled. The CI job checks root ownership, package inventory and
removal; existing independent packet, counter, table and recovery checks run
against the installed files. The runtime includes the isolated Tk test client; it is not linked to the
ordinary monitor-only desktop and does not add a menu item. See
DESKTOP_NATIVE_LAB.md, USER-GUIDE.md and EULA.txt in the installed
documentation. No systemd enforcement acceptance is implied.
