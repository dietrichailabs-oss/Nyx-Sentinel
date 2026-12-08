"""Exact packing and detached-object readback for Windows address-list capacity."""
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse
import json

from nyx_sentinel.country import CountryStore, download_country
from nyx_sentinel.enforcement import _union, validate_plan

MAX_ENTRIES = 256
MAX_CHARS = 8192
MAX_RULES = 4096


def _token_interval(token, family):
    if not token or len(token) > 80 or '%' in token:
        raise ValueError('invalid address token')
    if '-' in token:
        low, high = map(ip_address, token.split('-'))
        if low.version != high.version or low > high:
            raise ValueError('invalid address interval')
    elif '/' in token:
        net = ip_network(token, strict=True)
        low, high = net.network_address, net.broadcast_address
    else:
        low = high = ip_address(token)
    if low.version != family:
        raise ValueError('unexpected address family')
    return int(low), int(high)


def unpack(text, family):
    if not isinstance(text, str) or not 1 <= len(text) <= 64 * 1024:
        raise ValueError('invalid address-list length')
    tokens = text.split(',')
    if len(tokens) > MAX_ENTRIES * 2:
        raise ValueError('unexpected object readback count')
    return _union(_token_interval(token.strip(), family) for token in tokens)


def make_buckets(plan):
    """Test representation only. No wildcard, partial policy or widened endpoint."""
    validate_plan(plan)
    buckets = []
    for family, prefixes, addr in ((4, plan.ipv4, IPv4Address), (6, plan.ipv6, IPv6Address)):
        expected = _union(_token_interval(prefix, family) for prefix in prefixes)
        texts, items, chars = [], [], 0
        for start, end in expected:
            item = str(addr(start)) if start == end else f'{addr(start)}-{addr(end)}'
            if items and (len(items) == MAX_ENTRIES or chars + 1 + len(item) > MAX_CHARS):
                texts.append(','.join(items))
                items, chars = [], 0
            chars += bool(items) + len(item)
            items.append(item)
        if items:
            texts.append(','.join(items))
        if _union(row for text in texts for row in unpack(text, family)) != expected:
            raise ValueError('packing changed effective coverage')
        buckets.extend({'family': family, 'direction': d, 'remote': text}
                       for d in plan.directions for text in texts)
        if len(buckets) > MAX_RULES:
            raise ValueError('probe object budget exceeded')
    return buckets


def verify(buckets, observed):
    if not 0 < len(buckets) <= MAX_RULES or len(buckets) != len(observed):
        raise ValueError('object count mismatch')
    for wanted, actual in zip(buckets, observed, strict=True):
        if (type(actual) is not dict or set(actual) != {'family', 'direction', 'remote'}
                or actual['direction'] != wanted['direction'] or actual['family'] != wanted['family']
                or unpack(actual['remote'], actual['family']) != unpack(wanted['remote'], wanted['family'])):
            raise ValueError('detached Windows rule changed policy coverage')


def prepare(path):
    with TemporaryDirectory(prefix='sentinel-address-set-probe-') as scratch:
        store = CountryStore(scratch)
        feed = store.put('RU', download_country('RU', timeout=30))
        store.set_staged(['RU'])
        plan = store.compile_staged(essential=('192.0.2.1/32', '2001:db8::1/128'),
                                    directions=('in','out'), lease_seconds=60).plan
        buckets = make_buckets(plan)
        summary = {'country': 'RU', 'provider_sha256': feed.digest, 'plan_sha256': plan.digest,
                   'effective_prefixes': plan.prefix_count,
                   'direct_wfp_filter_count': plan.prefix_count * len(plan.directions),
                   'address_interval_entries': sum(x['remote'].count(',') + 1 for x in buckets),
                   'detached_rule_objects': len(buckets)}
        with path.open('x', encoding='utf-8') as stream:
            json.dump({'summary': summary, 'buckets': buckets}, stream)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', type=Path)
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if args.verify is None:
        prepare(args.fixture)
    else:
        observed = json.loads(args.verify.read_text(encoding='utf-8-sig'))
        fixture = json.loads(args.fixture.read_text(encoding='utf-8'))
        verify(fixture['buckets'], observed)
        print(json.dumps({**fixture['summary'], 'status': 'DETACHED_ADDRESS_ROUNDTRIP_PASS',
                          'installed': False, 'classification': 'NOT RUN'}, sort_keys=True))


if __name__ == '__main__':
    main()
