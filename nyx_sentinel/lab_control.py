"""Strict digest-bound plan admission and lab lifecycle reporting.

No firewall mutation here. Native helpers are manually launched by a trusted
administrator on an isolated host. Never use this as a production IPC boundary.
"""
from __future__ import annotations
from dataclasses import asdict, dataclass
from enum import Enum
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
from .enforcement import BlockPlan, MAX_INPUT, MAX_PREFIXES, validate_plan, render_wfp
from .ranges import ListError

MAX_PLAN_BYTES = 32 * 1024 * 1024
FIELDS = frozenset({'ipv4', 'ipv6', 'directions', 'lease_seconds', 'protected', 'essential'})


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ListError('duplicate JSON field')
        result[key] = value
    return result


def decode_plan(raw: bytes) -> BlockPlan:
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_PLAN_BYTES:
        raise ListError('invalid or oversized plan file')
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_pairs)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ListError('malformed plan JSON') from exc
    if not isinstance(data, dict) or data.keys() != FIELDS:
        raise ListError('invalid plan fields')
    for key in FIELDS - {'lease_seconds'}:
        values = data[key]
        ceiling = 2 if key == 'directions' else (MAX_PREFIXES if key in ('ipv4', 'ipv6') else MAX_INPUT)
        if type(values) is not list or len(values) > ceiling or any(type(x) is not str or len(x) > 80 for x in values):
            raise ListError(f'invalid plan field: {key}')
    if len(data['ipv4']) + len(data['ipv6']) > MAX_PREFIXES:
        raise ListError('too many prefixes')
    plan = BlockPlan(tuple(data['ipv4']), tuple(data['ipv6']), tuple(data['directions']),
                     data['lease_seconds'], tuple(data['protected']), tuple(data['essential']))
    return validate_plan(plan)


def load_approved_plan(path: Path, approved_digest: str) -> BlockPlan:
    if not isinstance(approved_digest, str) or re.fullmatch('[a-f0-9]{64}', approved_digest) is None:
        raise ListError('expected lowercase SHA-256 of the reviewed policy')
    # Read once, bounded even if the file changes while open; execute only the
    # in-memory object whose semantic digest the administrator approved.
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_PLAN_BYTES + 1)
    plan = decode_plan(raw)
    if not secrets.compare_digest(plan.digest, approved_digest):
        raise ListError('reviewed plan digest does not match')
    return plan


def encode_plan(plan: BlockPlan) -> bytes:
    return (json.dumps(asdict(validate_plan(plan)), indent=2, sort_keys=True) + '\n').encode('ascii')


class LabState(str, Enum):
    NOT_RUN = 'NOT_RUN'
    ACTIVE_REPORTED = 'ACTIVE_REPORTED'
    CLEANUP_REPORTED = 'CLEANUP_REPORTED'
    STOP_UNCONFIRMED = 'STOP_UNCONFIRMED'


@dataclass(frozen=True)
class LabReport:
    backend: str
    plan_digest: str
    state: LabState
    detail: str
    traffic_verified: bool = False


# Exact ASCII protocol; no interpretation of error text as a success marker.
_GUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
_NIL_GUID = '00000000-0000-0000-0000-000000000000'


def classify_wfp(plan: BlockPlan, returncode: int, stdout: str, stderr: str = '') -> LabReport:
    """Correlate the v2 lab transcript, never treat helper claims as packet proof."""
    count = plan.prefix_count * len(plan.directions)
    stop = LabReport('wfp', plan.digest, LabState.STOP_UNCONFIRMED,
                     'helper failed or returned uncertain inventory; inspect firewall and connectivity')
    # Max 4096 entries, as admitted by the native helper. Bound parser work.
    if (type(returncode) is not int or returncode != 0 or type(stdout) is not str or
            type(stderr) is not str or stderr or not 1 <= count <= 4096 or
            len(stdout) > 1024 * 1024 or not stdout.isascii()):
        return stop
    lines = stdout.split('\n')
    if lines[-1] == '':
        lines.pop()
    # Require exact records: sublayer, N planned keys, N readbacks,
    # matching commit count/lease and absence of all known keys.
    if len(lines) != 2 * count + 3:
        return stop
    layer = re.fullmatch(r'WFP_V2_SUBLAYER (' + _GUID + r')', lines[0])
    if not layer or layer[1] == _NIL_GUID:
        return stop
    seen = {layer[1]}
    keys = []
    for line in lines[1:count + 1]:
        key = re.fullmatch(r'WFP_V2_FILTER_KEY (' + _GUID + r')', line)
        if not key or key[1] in seen or key[1] == _NIL_GUID:
            return stop
        seen.add(key[1])
        keys.append(key[1])
    ids = set()
    for key, line in zip(keys, lines[count + 1:2 * count + 1]):
        row = re.fullmatch(r'WFP_V2_FILTER_READBACK (' + _GUID + r') ([1-9][0-9]{0,19})', line)
        if not row or row[1] != key:
            return stop
        ident = int(row[2])
        if ident > 2**64 - 1 or ident in ids:
            return stop
        ids.add(ident)
    if (lines[-2] != f'WFP_V2_COMMITTED {count} lease={plan.lease_seconds}s' or
            lines[-1] != f'WFP_V2_ABSENT {layer[1]} {count}'):
        return stop
    return LabReport('wfp', plan.digest, LabState.CLEANUP_REPORTED,
                     'helper reported matching known-object readback and absence after dynamic close; '
                     'independent traffic and recovery proof required')


def approved_wfp_payload(plan: BlockPlan, approved_digest: str) -> str:
    validate_plan(plan)
    if type(approved_digest) is not str or not secrets.compare_digest(plan.digest, approved_digest):
        raise ListError('reviewed plan digest does not match')
    return render_wfp(plan)


def wfp_probe_filter_count(plan: BlockPlan, group_size: int) -> int:
    """Expected contiguous groups for a bounded isolated comparison only."""
    validate_plan(plan)
    if type(group_size) is not int or group_size not in (1, 32):
        raise ListError('unsupported experimental group size')
    # Preserve the old condition ceiling; no renderer limit bypass.
    render_wfp(plan)
    return len(plan.directions) * sum(
        (len(prefixes) + group_size - 1) // group_size
        for prefixes in (plan.ipv4, plan.ipv6))
