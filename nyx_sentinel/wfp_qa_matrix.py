"""Offline physical-Windows packet expectation manifest. Never launches a helper.

The input addresses must be assigned only to an authorized disconnected lab peer.
This is a test oracle for the approved plan, not an assertion about WFP semantics.
"""
from ipaddress import ip_address, ip_network
from .enforcement import validate_plan
from .lab_control import wfp_probe_filter_count
from .ranges import ListError

ROLES = ("member_first", "member_second", "gap", "essential")


def prepare_matrix(plan, peers):
    validate_plan(plan)
    if plan.directions != ("in", "out"):
        raise ListError("comparison requires both ALE directions")
    counts = {str(n): wfp_probe_filter_count(plan, n) for n in (1, 32)}
    if not isinstance(peers, dict) or set(peers) != {"4", "6"}:
        raise ListError("explicit IPv4 and IPv6 peer addresses required")
    essential = tuple(ip_network(n) for n in plan.essential)
    protected = tuple(ip_network(n) for n in plan.protected)
    cases = []
    normalized = {}
    for family, prefixes in ((4, plan.ipv4), (6, plan.ipv6)):
        nets = tuple(ip_network(n) for n in prefixes)
        group = peers[str(family)]
        if not isinstance(group, dict) or set(group) != set(ROLES):
            raise ListError("exact peer roles required per family")
        addresses = {}
        for role in ROLES:
            value = group[role]
            if type(value) is not str or len(value) > 45 or "%" in value:
                raise ListError("invalid explicit peer address")
            address = ip_address(value)
            if address.version != family or address.is_multicast or address.is_unspecified:
                raise ListError("invalid peer address family or scope")
            addresses[role] = address
        if len(set(addresses.values())) != len(ROLES):
            raise ListError("peer roles must use distinct addresses")
        hits = {role: tuple(i for i, n in enumerate(nets) if addr in n)
                for role, addr in addresses.items()}
        first, second = hits["member_first"], hits["member_second"]
        if len(first) != 1 or len(second) != 1 or first == second:
            raise ListError("two different blocked prefixes required")
        # Prove both addresses land in the same 32-condition group so a
        # multi-member comparison actually exercises candidate OR semantics.
        if first[0] // 32 != second[0] // 32:
            raise ListError("members must share one experimental group")
        gap = addresses["gap"]
        low, high = sorted((nets[first[0]], nets[second[0]]),
                           key=lambda n: int(n.network_address))
        if (hits["gap"] or not int(low.broadcast_address) < int(gap) < int(high.network_address)
                or any(gap in n for n in protected if n.version == family)):
            raise ListError("unprotected gap strictly between selected prefixes required")
        exception = addresses["essential"]
        if hits["essential"] or not any(exception in n for n in essential if n.version == family):
            raise ListError("essential exception must be in explicit inventory and not blocked")
        normalized[str(family)] = {role: str(addr) for role, addr in addresses.items()}
        for direction in plan.directions:
            for protocol in ("tcp", "udp"):
                for role in ROLES:
                    cases.append({"id": f"{direction}-v{family}-{protocol}-{role}",
                                  "direction": direction, "family": family,
                                  "protocol": protocol, "role": role,
                                  "remote_address": str(addresses[role]),
                                  "baseline": "DELIVER", "active": "BLOCK" if hits[role] else "DELIVER",
                                  "after_close": "DELIVER"})
    return {"status": "NOT_EXECUTED", "scope": "expected results only; no native evidence or authorization",
            "plan_digest": plan.digest, "lease_seconds": plan.lease_seconds,
            "condition_count": plan.prefix_count * len(plan.directions),
            "expected_filters_by_group_size": counts, "group_sizes": [1, 32],
            "peers": normalized, "cases": cases,
            "remaining_independent_checks": ["distinct-field AND (separate candidate required)",
                "known-object absence", "crash and expiry", "existing firewall coexistence",
                "BFE/kernel memory", "classification latency", "all phases with fresh flows"]}
