"""Read-only known-key inventory after a WFP trial interruption.
No activation, worker termination, delete, retry, or production recovery.
Use only on an authorized isolated Windows lab with trusted local binaries.
"""
from __future__ import annotations
import argparse
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import sys
from nyx_sentinel.windows_country_lab import country_app_payload
from nyx_sentinel.lab_control import load_approved_plan, wfp_probe_filter_count

MAX_TRANSCRIPT = 1024 * 1024
GUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
NIL = '00000000-0000-0000-0000-000000000000'


@dataclass(frozen=True)
class Keys:
    layer: str
    filters: tuple[str, ...]

    def __post_init__(self):
        if type(self.filters) is not tuple or not 1 <= len(self.filters) <= 4096:
            raise ValueError('invalid filter count')
        all_keys = (self.layer, *self.filters)
        if any(type(k) is not str or k == NIL or not re.fullmatch(GUID, k) for k in all_keys):
            raise ValueError('invalid GUID')
        if len(set(all_keys)) != len(all_keys):
            raise ValueError('duplicate GUID')

    def payload(self):
        return '\n'.join(('NYX_WFP_INVENTORY_V1', str(len(self.filters)), self.layer, *self.filters, ''))


def extract_keys(raw: bytes, count: int) -> Keys:
    """Only the complete flushed pre-mutation prefix; later crash output is not proof."""
    if type(count) is not int or not 1 <= count <= 4096:
        raise ValueError('invalid expected count')
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_TRANSCRIPT:
        raise ValueError('invalid transcript size')
    # Preserve the original bytes/digest; accept Windows CRLF and Unix LF.
    # Require a newline after every planned key, even in a truncated log.
    rows = raw.split(b'\n', count + 1)
    if len(rows) < count + 2:
        raise ValueError('incomplete planned key prefix')
    keys = []
    for i, row in enumerate(rows[:count + 1]):
        prefix = 'WFP_V2_SUBLAYER ' if i == 0 else 'WFP_V2_FILTER_KEY '
        match = re.fullmatch(prefix + '(' + GUID + ')', row.removesuffix(b'\r').decode('ascii'))
        if not match:
            raise ValueError('malformed planned key prefix')
        keys.append(match[1])
    # A second planned-key record would invalidate the expected inventory.
    # Ignore partial post-prefix readback/commit text, not additional key sets.
    if any(row.startswith((b'WFP_V2_FILTER_KEY', b'WFP_V2_SUBLAYER')) for row in rows[-1].split(b'\n')):
        raise ValueError('unexpected additional planned keys')
    return Keys(keys[0], tuple(keys[1:]))


def classify(keys: Keys, returncode: int, stdout: str, stderr: str) -> str:
    """Strict observer protocol. ABSENT means known GUIDs only, not rollback proof."""
    if (type(returncode) is not int or returncode not in (0, 3) or type(stderr) is not str or stderr or
            type(stdout) is not str or not stdout.isascii() or len(stdout) > MAX_TRANSCRIPT):
        return 'STOP_UNCONFIRMED'
    lines = stdout.split('\n')
    if len(lines) != len(keys.filters) + 3 or lines[-1] != '':
        return 'STOP_UNCONFIRMED'
    expected = [('SUBLAYER', keys.layer)] + [('FILTER', k) for k in keys.filters]
    any_present = False
    for row, (kind, guid) in zip(lines, expected):
        prefix = f'WFP_INV_V1_{kind} {guid} '
        if row not in (prefix + 'PRESENT', prefix + 'ABSENT'):
            return 'STOP_UNCONFIRMED'
        any_present |= row.endswith(' PRESENT')
    if lines[-2] != f'WFP_INV_V1_COMPLETE {len(keys.filters)}' or returncode != (3 if any_present else 0):
        return 'STOP_UNCONFIRMED'
    return 'KNOWN_KEYS_PRESENT' if any_present else 'KNOWN_KEYS_ABSENT'


def verified_bytes(path: Path, expected: str, maximum: int) -> bytes:
    if not re.fullmatch('[a-f0-9]{64}', expected):
        raise ValueError('expected lowercase SHA-256')
    with path.open('rb') as stream:
        raw = stream.read(maximum + 1)
    if not 0 < len(raw) <= maximum or sha256(raw).hexdigest() != expected:
        raise ValueError('artifact size or digest mismatch')
    return raw


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('plan', type=Path)
    p.add_argument('--approve-digest', required=True)
    p.add_argument('--transcript', type=Path, required=True)
    p.add_argument('--transcript-sha256', required=True)
    p.add_argument('--observer', type=Path, required=True)
    p.add_argument('--observer-sha256', required=True)
    p.add_argument('--isolated-lab', action='store_true', required=True)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('--country-app-probe', action='store_true', help='read-only scoped country known-key inventory')
    modes.add_argument('--grouping-probe', type=int, choices=(1, 32), help='read-only experimental known-key inventory')
    p.add_argument('--exact-prefixes', action='store_true', help='inspect a desktop exact-prefix trial')
    a = p.parse_args()
    if a.exact_prefixes and not a.country_app_probe:
        p.error('--exact-prefixes requires --country-app-probe')
    if os.name != 'nt':
        raise RuntimeError('requires an isolated Windows lab')
    plan = load_approved_plan(a.plan, a.approve_digest)
    raw = verified_bytes(a.transcript, a.transcript_sha256, MAX_TRANSCRIPT)
    count = (plan.prefix_count * len(plan.directions) if a.grouping_probe is None
             else wfp_probe_filter_count(plan, a.grouping_probe))
    if a.country_app_probe:
        count, _ = country_app_payload(plan, a.approve_digest, exact=a.exact_prefixes)
    keys = extract_keys(raw, count)
    observer = a.observer.resolve(strict=True)
    if observer.name.lower() != 'nyx-sentinel-wfp-inventory.exe':
        raise ValueError('expected dedicated read-only inventory executable')
    # Hash is not an ACL: operator must protect the executable and its directory.
    verified_bytes(observer, a.observer_sha256, 64 * 1024 * 1024)
    result = subprocess.run([str(observer), '--isolated-lab'], input=keys.payload(), text=True,
                            encoding='ascii', errors='strict', capture_output=True,
                            timeout=30, cwd=str(observer.parent))
    print(result.stdout, end='')
    if result.stderr:
        print(result.stderr, end='', file=sys.stderr)
    state = classify(keys, result.returncode, result.stdout, result.stderr)
    print(f'{state}: known-key snapshot only; verify worker death, unrelated state and connectivity independently')
    return 0 if state == 'KNOWN_KEYS_ABSENT' else 2


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'STOP_UNCONFIRMED: {exc}', file=sys.stderr)
        raise SystemExit(2)
