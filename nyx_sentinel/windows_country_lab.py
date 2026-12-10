"""Exact, bounded experimental country policy for a dedicated WFP test app.

Not a production renderer. Never truncates a policy or emits unscoped filters.
"""
from ipaddress import ip_network
from secrets import compare_digest

from .enforcement import MAX_WINDOWS_FILTERS, validate_plan
from .ranges import ListError

COUNTRY_GROUP_SIZE = 32
COUNTRY_CONDITION_LIMIT = 65536
COUNTRY_MAX_LEASE = 60
COUNTRY_PEER_EXE = 'nyx-sentinel-country-test-peer.exe'


def country_app_payload(plan, approved_digest, *, exact=False):
    validate_plan(plan)
    if (type(approved_digest) is not str or not approved_digest.isascii()
            or not compare_digest(plan.digest, approved_digest)):
        raise ListError('reviewed plan digest does not match')
    count = plan.prefix_count * len(plan.directions)
    if not 1 <= count <= COUNTRY_CONDITION_LIMIT or plan.lease_seconds > COUNTRY_MAX_LEASE:
        raise ListError('dedicated-app lab condition or lease budget exceeded')
    group_size = 1 if exact else COUNTRY_GROUP_SIZE
    filters = len(plan.directions) * sum(
        (len(nets) + group_size - 1) // group_size
        for nets in (plan.ipv4, plan.ipv6))
    if not 1 <= filters <= MAX_WINDOWS_FILTERS:
        raise ListError('dedicated-app lab filter budget exceeded')
    for family, prefixes in ((4, plan.ipv4), (6, plan.ipv6)):
        for value in prefixes:
            net = ip_network(value, strict=True)
            if net.prefixlen < (8 if family == 4 else 28) or (
                    family == 6 and int(net.network_address) >> 125 != 1):
                raise ListError('Windows lab cannot admit a protected or broad prefix exactly')
    rows = [f'NYX_SENTINEL_COUNTRY_APP_V1 {plan.lease_seconds} {count}']
    rows.extend(f'{direction} {prefix}' for direction in plan.directions
                for prefixes in (plan.ipv4, plan.ipv6) for prefix in prefixes)
    return filters, '\n'.join(rows) + '\n'
