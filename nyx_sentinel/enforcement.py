"""Shared enforcement planning. No OS mutation in this module.

All exceptions are implemented by *subtracting* addresses from Sentinel's
own drop policy. Never install a permit rule that can override other security.
The experimental backend contract is a bounded, manually approved lab lease.
"""
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv4Address, IPv6Address, ip_network, summarize_address_range
import json
import re
from .policy import PROTECTED_V4, PROTECTED_V6
from .ranges import RangeRecord, ListError

MAX_INPUT = 500_000
MAX_PREFIXES = 250_000
MAX_WINDOWS_FILTERS = 4096
MIN_LEASE, MAX_LEASE = 5, 300
_DIRECTIONS = ('in', 'out')


def _union(ranges):
    result = []
    for lo, hi in sorted(ranges):
        if result and lo <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(hi, result[-1][1]))
        else:
            result.append((lo, hi))
    return result


def _subtract(blocks, allows):
    """Linear interval subtraction after sorting; preserves exact endpoints."""
    j = 0
    for lo, hi in blocks:
        while j < len(allows) and allows[j][1] < lo:
            j += 1
        k, cursor = j, lo
        while k < len(allows) and allows[k][0] <= hi:
            a, b = allows[k]
            if a > cursor:
                yield cursor, min(hi, a - 1)
            cursor = max(cursor, b + 1)
            if cursor > hi:
                break
            k += 1
        if cursor <= hi:
            yield cursor, hi
        j = k


def _network(text):
    if not isinstance(text, str) or not text or len(text) > 80 or '%' in text:
        raise ListError('invalid or scoped IP network')
    try:
        return ip_network(text, strict=True)
    except ValueError as e:
        raise ListError(f'invalid canonical network: {text!r}') from e


def _interval(net):
    return int(net.network_address), int(net.broadcast_address)


def _family_address(family, n):
    return (IPv4Address if family == 4 else IPv6Address)(n)


@dataclass(frozen=True, slots=True)
class BlockPlan:
    ipv4: tuple[str, ...]
    ipv6: tuple[str, ...]
    directions: tuple[str, ...]
    lease_seconds: int
    protected: tuple[str, ...]
    essential: tuple[str, ...]

    @property
    def prefix_count(self):
        return len(self.ipv4) + len(self.ipv6)

    def canonical_bytes(self):
        return json.dumps({'ipv4': self.ipv4, 'ipv6': self.ipv6,
                           'directions': self.directions, 'lease_seconds': self.lease_seconds,
                           'protected': self.protected, 'essential': self.essential},
                          sort_keys=True, separators=(',', ':')).encode('ascii')

    @property
    def digest(self):
        return sha256(self.canonical_bytes()).hexdigest()


def build_plan(records, *, essential, exceptions=(), directions=('in', 'out'), lease_seconds=60):
    """Compile a proposed policy from validated list records or manual hosts.

    `essential` is required, not inferred. The lab operator supplies all local
    networks/interfaces, gateways, DNS, VPN and update/control endpoints.
    Unverified/automatic production use is explicitly out of scope.
    """
    if type(lease_seconds) is not int or not MIN_LEASE <= lease_seconds <= MAX_LEASE:
        raise ListError('lab lease must be 5–300 seconds')
    if isinstance(directions, str):
        raise ListError('directions must be a collection')
    ds = tuple(directions)
    if not ds or len(ds) != len(set(ds)) or any(x not in _DIRECTIONS for x in ds):
        raise ListError('invalid direction selection')
    ds = tuple(d for d in _DIRECTIONS if d in ds)
    if isinstance(essential, str) or isinstance(exceptions, str):
        raise ListError('essential/exception networks must be collections')
    essential = tuple(essential)
    if not essential:
        raise ListError('explicit essential endpoint/network inventory required')
    explicit = tuple(_network(x) for x in (*essential, *tuple(exceptions)))
    if len(explicit) > MAX_INPUT:
        raise ListError('too many exceptions')
    protected = {4: list(map(_interval, PROTECTED_V4)), 6: list(map(_interval, PROTECTED_V6))}
    for net in explicit:
        protected[net.version].append(_interval(net))
    blocks = {4: [], 6: []}
    for i, record in enumerate(records, 1):
        if i > MAX_INPUT or not isinstance(record, RangeRecord):
            raise ListError('invalid or oversized record inventory')
        if record.action == 'allow':
            # Feed-level allow entries cannot silently bypass another feed.
            # User-approved exceptions must be explicitly supplied separately.
            continue
        size = record.end - record.start + 1
        if size > (1 << (24 if record.version == 4 else 100)):
            raise ListError('individual block is dangerously broad')
        blocks[record.version].append((record.start, record.end))
    out = {}
    for family in (4, 6):
        union = _union(blocks[family])
        if sum(b - a + 1 for a, b in union) >= (1 << (31 if family == 4 else 124)):
            raise ListError('aggregate block coverage exceeds lab safety ceiling')
        nets = []
        for lo, hi in _subtract(union, _union(protected[family])):
            for n in summarize_address_range(_family_address(family, lo), _family_address(family, hi)):
                if not n.is_global or n.is_multicast:
                    raise ListError('non-global range survived policy compilation')
                # Cap individual output size even after adjacency merging.
                floor = 8 if family == 4 else 28
                for part in n.subnets(new_prefix=floor) if n.prefixlen < floor else (n,):
                    nets.append(str(part))
                    if len(nets) > MAX_PREFIXES:
                        raise ListError('compiled prefix ceiling exceeded')
        out[family] = tuple(nets)
    if not out[4] and not out[6]:
        raise ListError('no eligible block remains after exceptions')
    if len(out[4]) + len(out[6]) > MAX_PREFIXES:
        raise ListError('compiled prefix ceiling exceeded')
    return BlockPlan(out[4], out[6], ds, lease_seconds,
                     tuple(sorted({str(n) for n in (*PROTECTED_V4, *PROTECTED_V6, *explicit)})),
                     tuple(sorted({str(_network(n)) for n in essential})))


def validate_plan(plan):
    """Revalidate canonical plans at adapter boundary, including forged objects."""
    if not isinstance(plan, BlockPlan) or not isinstance(plan.protected, tuple):
        raise ListError('invalid plan object')
    if not plan.ipv4 and not plan.ipv6:
        raise ListError('empty plan')
    if type(plan.lease_seconds) is not int or not MIN_LEASE <= plan.lease_seconds <= MAX_LEASE:
        raise ListError('invalid lease')
    if not plan.directions or tuple(d for d in _DIRECTIONS if d in plan.directions) != plan.directions:
        raise ListError('invalid directions')
    required = {str(n) for n in (*PROTECTED_V4, *PROTECTED_V6)}
    if not required.issubset(plan.protected) or not isinstance(plan.essential, tuple) or not plan.essential or not set(plan.essential).issubset(plan.protected):
        raise ListError('protected inventory incomplete')
    records = []
    for family, prefixes in ((4, plan.ipv4), (6, plan.ipv6)):
        if not isinstance(prefixes, tuple):
            raise ListError('invalid prefixes')
        for p in prefixes:
            n = _network(p)
            if n.version != family or str(n) != p:
                raise ListError('noncanonical or wrong-family prefix')
            lo, hi = _interval(n)
            records.append(RangeRecord(lo, hi, family))
    rebuilt = build_plan(records, essential=plan.essential, exceptions=plan.protected,
                         directions=plan.directions, lease_seconds=plan.lease_seconds)
    if rebuilt != plan:
        raise ListError('plan is not canonical or overlaps an exception')
    return plan


def render_nft(plan, table):
    """Atomic nftables batch for a NEW uniquely named, timed trial table.

    This only renders text; never flushes the ruleset or changes another table.
    `create table` rather than `add table` fails if the name already exists.
    """
    validate_plan(plan)
    if not isinstance(table, str) or not re.fullmatch(r'nyx_sentinel_[a-f0-9]{16}', table):
        raise ListError('invalid exclusive trial table identity')
    lines = [f'create table inet {table}']
    for family, prefixes in ((4, plan.ipv4), (6, plan.ipv6)):
        if not prefixes:
            continue
        set_name = f'blocked{family}'
        lines.append(f'add set inet {table} {set_name} {{ type ipv{family}_addr; flags interval,timeout; timeout {plan.lease_seconds}s; }}')
        for start in range(0, len(prefixes), 256):
            batch = ', '.join(prefixes[start:start + 256])
            lines.append(f'add element inet {table} {set_name} {{ {batch} }}')
    for direction in plan.directions:
        chain, hook, field = ('input', 'input', 'saddr') if direction == 'in' else ('output', 'output', 'daddr')
        lines.append(f'add chain inet {table} {chain} {{ type filter hook {hook} priority 10; policy accept; }}')
        for family, prefixes in ((4, plan.ipv4), (6, plan.ipv6)):
            if prefixes:
                proto = 'ip' if family == 4 else 'ip6'
                lines.append(f'add rule inet {table} {chain} {proto} {field} @blocked{family} counter drop')
    return '\n'.join(lines) + '\n'


def wfp_filter_count(plan):
    """Count the current one-prefix-per-direction Windows renderer's filters."""
    return plan.prefix_count * len(plan.directions)


def render_wfp(plan):
    """Strict text protocol for a manually elevated, session-bound WFP helper."""
    validate_plan(plan)
    count = wfp_filter_count(plan)
    if count > MAX_WINDOWS_FILTERS:
        raise ListError('WFP lab filter ceiling exceeded; large-country scaling not yet qualified')
    lines = [f'NYX_SENTINEL_LAB_V2 {plan.lease_seconds} {count}']
    lines.extend(f'{d} {p}' for d in plan.directions for p in (*plan.ipv4, *plan.ipv6))
    return '\n'.join(lines) + '\n'
