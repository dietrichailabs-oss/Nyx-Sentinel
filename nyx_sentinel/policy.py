"""Conservative, fail-closed threat-list input checks.

This is admission validation, NOT OS firewall enforcement. A future privileged
service must independently revalidate and apply strict essential-traffic rules.
"""
from __future__ import annotations
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from .ranges import ListError, RangeRecord

PROTECTED_V4 = tuple(ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
))
PROTECTED_V6 = tuple(ip_network(n) for n in (
    "::/128", "::1/128", "::ffff:0:0/96", "fc00::/7", "fe80::/10",
    "ff00::/8", "2001:db8::/32",
))
# Deliberate conservative upper bounds; tune only after independent QA.
MAX_V4_RANGE = 1 << 24  # Reject an entire /8 or larger.
MAX_V6_RANGE = 1 << 96  # Reject an entire /32 or larger.


@dataclass(frozen=True)
class AdmissionResult:
    records: int
    blocked: int
    allowed: int
    duplicates: int
    families: tuple[int, ...]


def _overlaps_protected(item: RangeRecord) -> bool:
    protected = PROTECTED_V4 if item.version == 4 else PROTECTED_V6
    return any(item.start <= int(net.broadcast_address) and
               item.end >= int(net.network_address) for net in protected)


def validate_list(records: tuple[RangeRecord, ...] | list[RangeRecord]) -> AdmissionResult:
    if not records:
        raise ListError("no records for admission")
    # No source-provided range alone can cause an actual firewall rule. This
    # protects the additional step of promoting an approved feed to enforcement.
    blocked = allowed = 0
    observed = set()
    for idx, item in enumerate(records, 1):
        if item.action == "allow":
            allowed += 1
            continue
        blocked += 1
        limit = MAX_V4_RANGE if item.version == 4 else MAX_V6_RANGE
        if item.end - item.start + 1 >= limit:
            raise ListError(f"range {idx}: dangerously broad block")
        if _overlaps_protected(item):
            raise ListError(f"range {idx}: crosses a protected/local network")
        lo = ip_address(item.start.to_bytes(4 if item.version == 4 else 16, "big"))
        hi = ip_address(item.end.to_bytes(4 if item.version == 4 else 16, "big"))
        if not (lo.is_global and hi.is_global):
            raise ListError(f"range {idx}: non-global addresses require explicit exception review")
        observed.add((item.version, item.start, item.end))
    if not blocked:
        raise ListError("no blocking indicators in feed")
    if len(records) > 1_000_000:
        raise ListError("too many records")
    return AdmissionResult(len(records), blocked, allowed, blocked - len(observed),
                           tuple(sorted({x.version for x in records})))
