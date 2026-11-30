"""Read-only Linux essential endpoint coverage review, not activation admission.

The caller must separately inventory DNS, VPN, control/update endpoints and
policy routing, and must not interpret coverage as permission to install rules.
Only the calling network namespace is observed; no automatic allowlist edits.
"""
from bisect import bisect_right
from dataclasses import dataclass, asdict
from hashlib import sha256
from ipaddress import ip_address, ip_network, collapse_addresses
import json
import os
from pathlib import Path
import stat
import subprocess
import threading

from .linux_network_events import NetworkChangeLatch
from .enforcement import validate_plan

MAX_OUTPUT = 4 * 1024 * 1024
MAX_ROWS = 16384


class ReviewError(RuntimeError):
    pass


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReviewError('duplicate inventory key')
        result[key] = value
    return result


def _constant(_):
    raise ReviewError('invalid JSON constant')


def _rows(ip, *args):
    # Trusted local iproute2 executable, fixed read-only command vocabulary.
    result = subprocess.run([ip, '-j', *args], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=5, check=False,
                            env={'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'})
    if result.returncode or result.stderr or len(result.stdout) > MAX_OUTPUT:
        raise ReviewError('native inventory command failed or oversized')
    try:
        rows = json.loads(result.stdout, object_pairs_hook=_unique, parse_constant=_constant)
    except (ValueError, RecursionError, UnicodeError) as exc:
        raise ReviewError('invalid native inventory JSON') from exc
    if not isinstance(rows, list) or len(rows) > MAX_ROWS or any(type(r) is not dict for r in rows):
        raise ReviewError('unexpected inventory shape')
    return rows


def _ip_binary():
    for name in ('/usr/sbin/ip', '/usr/bin/ip', '/sbin/ip', '/bin/ip'):
        p = Path(name)
        if p.is_file():
            target = p.resolve(strict=True)
            info = target.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ReviewError('untrusted iproute2 executable')
            return str(target)
    raise ReviewError('iproute2 unavailable')


def _address(value, version=None):
    if not isinstance(value, str) or '%' in value:
        raise ReviewError('invalid or scoped address')
    try:
        a = ip_address(value)
    except ValueError as exc:
        raise ReviewError('invalid address') from exc
    if version is not None and a.version != version:
        raise ReviewError('address family mismatch')
    return a


def _network(value, version=None):
    if not isinstance(value, str) or '%' in value:
        raise ReviewError('invalid network')
    try:
        n = ip_network(value, strict=False)
    except ValueError as exc:
        raise ReviewError('invalid network') from exc
    if (version is not None and n.version != version) or n.prefixlen == 0:
        raise ReviewError('ambiguous family or all-address exception')
    return n


def _host(value, version=None):
    a = _address(value, version)
    return ip_network(f'{a}/{a.max_prefixlen}')


def _ns():
    s = os.stat('/proc/thread-self/ns/net')
    return (s.st_dev, s.st_ino)


def _gateway_rows(route, version, out):
    # Object nexthops and encapsulation require a separately qualified parser.
    if any(k in route for k in ('nhid', 'encap', 'encap_type', 'via', 'newdst')):
        raise ReviewError('unsupported nexthop or encapsulation: manual review required')
    if 'gateway' in route:
        out.add(_host(route['gateway'], version))
    if 'prefsrc' in route:
        out.add(_host(route['prefsrc'], version))
    if 'nexthops' in route:
        hops = route['nexthops']
        if not isinstance(hops, list) or not hops or len(hops) > MAX_ROWS:
            raise ReviewError('invalid multipath inventory')
        for hop in hops:
            if type(hop) is not dict or 'nexthops' in hop:
                raise ReviewError('invalid nested nexthop')
            _gateway_rows(hop, version, out)


def _collect(ip):
    candidates = set()
    for version in (4, 6):
        family = f'-{version}'
        for link in _rows(ip, family, 'addr', 'show'):
            addresses = link.get('addr_info')
            if not isinstance(addresses, list) or len(addresses) > MAX_ROWS:
                raise ReviewError('invalid interface address inventory')
            for row in addresses:
                if type(row) is not dict or row.get('family') != ('inet' if version == 4 else 'inet6'):
                    raise ReviewError('unexpected interface address family')
                local = _address(row.get('local'), version)
                prefix = row.get('prefixlen')
                if type(prefix) is not int or not 1 <= prefix <= local.max_prefixlen:
                    raise ReviewError('invalid interface prefix')
                candidates.add(_network(f'{local}/{prefix}', version))
                if 'peer' in row:
                    candidates.add(_network(row['peer'], version))
                if 'broadcast' in row:
                    candidates.add(_host(row['broadcast'], version))
        for route in _rows(ip, family, 'route', 'show', 'table', 'all'):
            _gateway_rows(route, version, candidates)
            # Include explicit on-link connected routes, not arbitrary remote
            # destinations, default routes, or all VPN-routed networks.
            if (route.get('type', 'unicast') == 'unicast' and 'dev' in route
                    and not any(k in route for k in ('gateway', 'nexthops'))
                    and (route.get('scope') == 'link' or route.get('protocol') == 'kernel')):
                dst = route.get('dst')
                if dst == 'default':
                    raise ReviewError('on-link default requires manual review')
                candidates.add(_network(dst, version))
        if len(candidates) > MAX_ROWS:
            raise ReviewError('too many endpoint candidates')
    if not candidates:
        raise ReviewError('empty endpoint inventory')
    return tuple(str(n) for n in sorted(candidates, key=lambda n: (n.version, int(n.network_address), n.prefixlen)))


def _missing(candidates, essential):
    grouped = {4: [], 6: []}
    for text in essential:
        net = ip_network(text)
        grouped[net.version].append(net)
    covered = {}
    for version, nets in grouped.items():
        merged = list(collapse_addresses(nets))
        # Merge adjacent intervals even where CIDR boundaries differ.
        intervals = []
        for net in merged:
            lo, hi = int(net.network_address), int(net.broadcast_address)
            if intervals and lo <= intervals[-1][1] + 1:
                intervals[-1] = (intervals[-1][0], max(hi, intervals[-1][1]))
            else:
                intervals.append((lo, hi))
        covered[version] = ([lo for lo, _ in intervals], intervals)
    missing = []
    for item in candidates:
        net = ip_network(item)
        starts, intervals = covered[net.version]
        i = bisect_right(starts, int(net.network_address)) - 1
        if i < 0 or int(net.broadcast_address) > intervals[i][1]:
            missing.append(item)
    return tuple(missing)


@dataclass(frozen=True)
class CoverageReport:
    plan_digest: str
    observed_digest: str
    missing: tuple[str, ...]
    status: str
    activation_performed: bool = False
    activation_authorized: bool = False


class EndpointReview:
    """One snapshot; any network notification or namespace mismatch invalidates it.

    Used by the explicit unprivileged client, separate from the installed
    review-only daemon. Only the calling client namespace is observed.
    """
    def __init__(self):
        self._thread = threading.current_thread()
        self._namespace = _ns()
        self._latch = NetworkChangeLatch()
        try:
            self._candidates = _collect(_ip_binary())
            self._check()
        except BaseException:
            self.close()
            raise

    def _check(self):
        try:
            same = threading.current_thread() is self._thread and _ns() == self._namespace
        except OSError as exc:
            self.close()
            raise ReviewError('namespace identity unavailable') from exc
        if not same:
            self.close()
            raise ReviewError('calling thread or namespace changed')
        if self._latch.poll(0) is not None:
            raise ReviewError('network inventory invalidated; collect a fresh review')

    @property
    def candidates(self):
        self._check()
        return self._candidates

    def review(self, plan):
        self._check()
        plan = validate_plan(plan)
        missing = _missing(self._candidates, plan.essential)
        digest = sha256(json.dumps(self._candidates, separators=(',', ':')).encode('ascii')).hexdigest()
        self._check()
        return CoverageReport(plan.digest, digest, missing,
                              'MISSING_OBSERVED_ENDPOINTS' if missing else 'OBSERVED_COVERAGE_ONLY')

    def close(self):
        self._latch.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def main():
    import argparse
    import sys
    from .lab_control import load_approved_plan
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('plan', type=Path)
    p.add_argument('--expected-digest', required=True, help='reviewed semantic plan SHA-256')
    args = p.parse_args()
    try:
        plan = load_approved_plan(args.plan, args.expected_digest)
        with EndpointReview() as snapshot:
            report = snapshot.review(plan)
            print(json.dumps(asdict(report), sort_keys=True))
        return 0 if not report.missing else 2
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print('ENDPOINT_REVIEW_STOP: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
