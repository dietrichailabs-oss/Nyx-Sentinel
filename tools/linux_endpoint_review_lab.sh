#!/bin/sh
# Private user/network namespace only; no elevated host capabilities or nft.
set -eu
[ "$#" -eq 1 ] && [ "$1" = --isolated-lab ] || { echo 'Usage: tools/linux_endpoint_review_lab.sh --isolated-lab' >&2; exit 2; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
outer=$(readlink /proc/self/ns/net)
outer_user=$(readlink /proc/self/ns/user)
cd "$root"
export PYTHONPATH="$root"
exec unshare --user --map-root-user --net /usr/bin/python3 tools/smoke_linux_endpoint_review.py --outer-net "$outer" --outer-user "$outer_user"
