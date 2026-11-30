"""Read-only nft chain counter evidence for the isolated traffic lab.

Counts matched packets/bytes, not connections, source IPs or attacks. Exact
shape checks intentionally fail closed on unsupported nft JSON normalization.
This is not ownership attestation or an atomic snapshot across commands.
"""
from dataclasses import dataclass
import json
from native.linux.table_inventory import (
    InventoryError, TableIdentity, _unique, find_trial, parse_table_inventory,
)

MAX_BYTES = 65536


@dataclass(frozen=True, slots=True)
class DropCounter:
    table: TableIdentity
    chain: str
    chain_handle: int
    rule_handle: int
    family: int
    packets: int
    bytes: int


def _uint(value, minimum=0):
    if type(value) is not int or not minimum <= value < 2**64:
        raise InventoryError('invalid counter or handle')
    return value


def parse_chain(raw, identity, direction, families):
    if not isinstance(identity, TableIdentity) or find_trial((identity,), identity.name) != identity:
        raise InventoryError('invalid trial identity')
    _uint(identity.handle, 1)
    if direction not in ('in', 'out') or not isinstance(families, tuple) or families not in ((4,), (6,), (4, 6)):
        raise InventoryError('invalid expected chain')
    if not isinstance(raw, str) or len(raw) > MAX_BYTES or len(raw.encode('utf-8')) > MAX_BYTES:
        raise InventoryError('oversized chain inventory')
    try:
        root = json.loads(raw, object_pairs_hook=_unique)
    except (ValueError, RecursionError) as exc:
        raise InventoryError('invalid chain JSON') from exc
    chain = 'input' if direction == 'in' else 'output'
    field = 'saddr' if direction == 'in' else 'daddr'
    if not isinstance(root, dict) or set(root) != {'nftables'} or not isinstance(root['nftables'], list):
        raise InventoryError('invalid chain envelope')
    entries = root['nftables']
    if len(entries) != len(families) + 2:
        raise InventoryError('unexpected chain inventory count')
    def unwrap(entry, key):
        if not isinstance(entry, dict) or set(entry) != {key} or not isinstance(entry[key], dict):
            raise InventoryError('unexpected inventory object')
        return entry[key]
    meta = unwrap(entries[0], 'metainfo')
    if type(meta.get('json_schema_version')) is not int or meta['json_schema_version'] != 1:
        raise InventoryError('unsupported nft JSON schema')
    c = unwrap(entries[1], 'chain')
    expected = {'family': 'inet', 'table': identity.name, 'name': chain, 'type': 'filter',
                'hook': chain, 'prio': 10, 'policy': 'accept'}
    if set(c) != {*expected, 'handle'} or any(c.get(k) != v for k, v in expected.items()) or type(c['prio']) is not int:
        raise InventoryError('chain identity or semantics mismatch')
    ch = _uint(c['handle'], 1)
    result, handles = [], set()
    for family, entry in zip(families, entries[2:]):
        r = unwrap(entry, 'rule')
        if set(r) != {'family', 'table', 'chain', 'handle', 'expr'} or (r['family'], r['table'], r['chain']) != ('inet', identity.name, chain):
            raise InventoryError('rule identity mismatch')
        handle = _uint(r['handle'], 1)
        if handle in handles:
            raise InventoryError('duplicate object handle')
        handles.add(handle)
        expr = r['expr']
        if not isinstance(expr, list) or len(expr) != 3 or expr[2] != {'drop': None}:
            raise InventoryError('not the expected match/counter/drop rule')
        match = unwrap(expr[0], 'match')
        payload = {'payload': {'protocol': 'ip' if family == 4 else 'ip6', 'field': field}}
        if set(match) != {'op', 'left', 'right'} or match['op'] not in ('==', 'in') or match['left'] != payload or match['right'] != f'@blocked{family}':
            raise InventoryError('rule match mismatch')
        count = unwrap(expr[1], 'counter')
        if set(count) != {'packets', 'bytes'}:
            raise InventoryError('unexpected counter shape')
        result.append(DropCounter(identity, chain, ch, handle, family,
                                  _uint(count['packets']), _uint(count['bytes'])))
    return tuple(result)


def read_snapshot(read, identity, direction, families):
    """Injected read-only command runner; table identity bracketed by lists."""
    def checked(args):
        result = read(args)
        if result.returncode != 0 or result.stderr:
            raise InventoryError('nft read failed or reported diagnostics')
        return result.stdout
    def verify():
        tables = parse_table_inventory(checked(['-j', '-a', 'list', 'tables']))
        if find_trial(tables, identity.name) != identity:
            raise InventoryError('trial table identity changed or missing')
    verify()
    chain = {'in': 'input', 'out': 'output'}.get(direction)
    if chain is None:
        raise InventoryError('invalid direction')
    result = parse_chain(checked(['-j', '-a', 'list', 'chain', 'inet', identity.name, chain]),
                         identity, direction, families)
    verify()
    return result


def counter_delta(before, after):
    """Reject replaced/reset counters rather than inventing drop events."""
    if not before or len(before) != len(after):
        raise InventoryError('counter inventory changed')
    result = []
    for a, b in zip(before, after):
        if (a.table, a.chain, a.chain_handle, a.rule_handle, a.family) != (b.table, b.chain, b.chain_handle, b.rule_handle, b.family):
            raise InventoryError('counter identity changed')
        packets, octets = b.packets - a.packets, b.bytes - a.bytes
        if packets < 0 or octets < 0 or (packets == 0) != (octets == 0):
            raise InventoryError('counter reset or inconsistent delta')
        result.append((a.family, packets, octets))
    return tuple(result)
