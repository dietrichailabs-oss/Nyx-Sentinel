#!/bin/sh
# Explicit engineering-only native target launcher; no elevation or host rules.
set -eu
if [ "$#" -eq 1 ] && [ "$1" = --help ]; then
    printf '%s\n' 'Usage (existing root on an authorized disposable host only):' \
        '  tools/linux_native_acceptance.sh --authorized-disposable-host --traffic' \
        '  tools/linux_native_acceptance.sh --authorized-disposable-host --authenticated' \
        '  tools/linux_native_acceptance.sh --authorized-disposable-host --desktop-authenticated [--country-scale-ru FILE]' \
        '  tools/linux_native_acceptance.sh --authorized-disposable-host --crash-lease in|out'
    exit 0
fi
[ "$#" -ge 2 ] && [ "$1" = --authorized-disposable-host ] || { echo 'Explicit disposable-host authorization required' >&2; exit 2; }
shift
case "$1:$#" in
    --traffic:1) shift ;;
    --authenticated:1|--desktop-authenticated:1) ;;
    --authenticated:3|--desktop-authenticated:3) [ "$2" = --country-scale-ru ] && [ -f "$3" ] || exit 2 ;;
    --crash-lease:2) [ "$2" = in ] || [ "$2" = out ] || exit 2 ;;
    *) echo 'Invalid acceptance mode' >&2; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo 'Existing authorized administrator required; no elevation' >&2; exit 2; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
[ -x /usr/bin/python3 ] && [ -x /usr/bin/unshare ] || { echo 'System Python and unshare required' >&2; exit 2; }
# Use the actual lab's trusted binary and capability checks before entering.
cd "$root"
/usr/bin/python3 -I -B -c '
import sys
sys.path.insert(0, sys.argv[1])
from native.linux.lab_trial import system_binary
system_binary("nft"); system_binary("ip")
with open("/proc/self/status") as f:
    caps = int(next(line.split()[1] for line in f if line.startswith("CapEff:")), 16)
if caps & ((1 << 12) | (1 << 21)) != ((1 << 12) | (1 << 21)):
    raise SystemExit("Existing CAP_NET_ADMIN and CAP_SYS_ADMIN required; no elevation")
' "$root"
outer_net=$(readlink /proc/self/ns/net)
outer_mnt=$(readlink /proc/self/ns/mnt)
pid1_net=$(readlink /proc/1/ns/net)
# No new user namespace or permission workaround. The original worker guard
# must still succeed inside the actual private test namespace.
exec /usr/bin/unshare --net --mount --propagation private /bin/sh -eu -c '
    [ "$(readlink /proc/self/ns/net)" != "$1" ]
    [ "$(readlink /proc/self/ns/mnt)" != "$2" ]
    [ "$(readlink /proc/self/ns/net)" != "$3" ]
    cd "$4"
    shift 4
    export PYTHONPATH="$PWD"
    export PYTHONDONTWRITEBYTECODE=1
    /usr/bin/python3 -c "from native.linux.lab_trial import verify_isolation; verify_isolation()"
    mount -t tmpfs -o mode=0755,nodev,nosuid tmpfs /run
    mkdir /run/netns
    exec /usr/bin/python3 native/linux/traffic_lab.py --isolated-lab "$@"
' sh "$outer_net" "$outer_mnt" "$pid1_net" "$root" "$@"
