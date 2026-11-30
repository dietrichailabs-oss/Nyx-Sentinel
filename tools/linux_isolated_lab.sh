#!/bin/sh
# Authorized engineering connectivity-only lab. No firewall operation. No sudo.
set -eu
if [ "$#" -ne 1 ] || [ "$1" != --baseline-only ]; then
    echo 'Usage: tools/linux_isolated_lab.sh --baseline-only' >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
python=$(command -v python3)
case "$python" in /*) ;; *) echo 'Absolute python3 path required' >&2; exit 2 ;; esac
outer_net=$(readlink /proc/self/ns/net)
outer_mnt=$(readlink /proc/self/ns/mnt)
# The private user namespace grants capabilities only over its own child
# namespaces. No privilege elevation in the original host namespace.
exec unshare --user --map-root-user --net --mount --propagation private sh -eu -c '
    inner_net=$(readlink /proc/self/ns/net)
    inner_mnt=$(readlink /proc/self/ns/mnt)
    [ "$inner_net" != "$1" ]
    [ "$inner_mnt" != "$2" ]
    printf "outer net=%s inner net=%s\nouter mount=%s inner mount=%s\n" "$1" "$inner_net" "$2" "$inner_mnt"
    # The fresh private /run isolates ip netns mount bookkeeping.
    mount -t tmpfs -o mode=0755,nodev,nosuid tmpfs /run
    mkdir /run/netns
    cd "$3"
    export PYTHONPATH="$3"
    exec "$4" native/linux/traffic_lab.py --isolated-lab --baseline-only
' sh "$outer_net" "$outer_mnt" "$root" "$python"
