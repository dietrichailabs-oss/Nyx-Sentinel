"""Strict nft table-list identity parsing for the isolated lab only.

A table handle plus a random name is a correlation aid, NOT proof against an
administrator modifying the contents or racing a deletion. No OS calls here.
"""
from dataclasses import dataclass
import json
import re

MAX_BYTES = 4 * 1024 * 1024
MAX_TABLES = 16384
FAMILIES = frozenset(('inet', 'ip', 'ip6', 'arp', 'bridge', 'netdev'))


class InventoryError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class TableIdentity:
    family: str
    name: str
    handle: int


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InventoryError('duplicate JSON property')
        result[key] = value
    return result


def parse_table_inventory(raw):
    if not isinstance(raw, str) or len(raw) > MAX_BYTES or len(raw.encode('utf-8')) > MAX_BYTES:
        raise InventoryError('invalid or oversized inventory')
    try:
        root = json.loads(raw, object_pairs_hook=_unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(InventoryError('invalid JSON constant')))
    except (ValueError, RecursionError) as exc:
        raise InventoryError('invalid nft inventory JSON') from exc
    if not isinstance(root, dict) or set(root) != {'nftables'} or not isinstance(root['nftables'], list):
        raise InventoryError('unexpected nft inventory envelope')
    entries = root['nftables']
    if not entries or len(entries) > MAX_TABLES + 1:
        raise InventoryError('missing schema or excessive table inventory')
    meta = entries[0]
    if not isinstance(meta, dict) or set(meta) != {'metainfo'} or not isinstance(meta['metainfo'], dict):
        raise InventoryError('missing nft schema metadata')
    schema = meta['metainfo'].get('json_schema_version')
    if type(schema) is not int or schema != 1:
        raise InventoryError('unsupported nft JSON schema')
    tables, names, handles = [], set(), set()
    for item in entries[1:]:
        if not isinstance(item, dict) or set(item) != {'table'} or not isinstance(item['table'], dict):
            raise InventoryError('unexpected non-table inventory entry')
        table = item['table']
        family, name, handle = (table.get(k) for k in ('family', 'name', 'handle'))
        if (not isinstance(family, str) or family not in FAMILIES or not isinstance(name, str)
                or not name or len(name) > 255 or any(ord(c) < 32 or ord(c) == 127 for c in name)
                or type(handle) is not int or not 0 < handle < 2**64):
            raise InventoryError('invalid table identity')
        nk, hk = (family, name), (family, handle)
        if nk in names or hk in handles:
            raise InventoryError('ambiguous table identity')
        names.add(nk); handles.add(hk)
        tables.append(TableIdentity(family, name, handle))
    return tuple(tables)


def find_trial(tables, name):
    if not isinstance(name, str) or not re.fullmatch(r'nyx_sentinel_[a-f0-9]{16}', name):
        raise InventoryError('invalid trial name')
    return next((t for t in tables if t.family == 'inet' and t.name == name), None)


def verify_absent(tables, identity):
    return not any(t.family == identity.family and (t.name == identity.name or t.handle == identity.handle)
                   for t in tables)
