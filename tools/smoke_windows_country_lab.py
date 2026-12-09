"""Read-only gate for the exact provider plan and experimental scoped payload."""
from hashlib import sha256
from pathlib import Path
import argparse
import json
from tempfile import TemporaryDirectory

from nyx_sentinel.country import CountryStore, download_country
from nyx_sentinel.enforcement import MAX_WINDOWS_FILTERS, render_wfp, wfp_filter_count
from nyx_sentinel.ranges import ListError
from nyx_sentinel.windows_country_lab import country_app_payload


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--write-scoped-payload', type=Path)
    args = cli.parse_args()
    with TemporaryDirectory(prefix='sentinel-wfp-country-scale-') as storage:
        code = 'RU'
        store = CountryStore(storage)
        feed = store.put(code, download_country(code, timeout=30))
        store.set_staged([code])
        plan = store.compile_staged(essential=('192.0.2.1/32', '2001:db8::1/128'),
                                    directions=('in', 'out'), lease_seconds=60).plan
        old = wfp_filter_count(plan)
        if old <= MAX_WINDOWS_FILTERS:
            raise RuntimeError('provider fixture no longer exercises country scale')
        try:
            render_wfp(plan)
        except ListError as exc:
            if 'ceiling' not in str(exc):
                raise
        else:
            raise RuntimeError('existing renderer unexpectedly admitted country scale')
        filters, stream = country_app_payload(plan, plan.digest)
        if len(stream.splitlines()) != old + 1 or filters >= old:
            raise RuntimeError('country representation changed coverage or failed to reduce filter count')
        if args.write_scoped_payload is not None:
            with args.write_scoped_payload.open('xb') as output:
                output.write(stream.encode('ascii'))
        print(json.dumps({'country': code, 'provider_sha256': feed.digest, 'plan_sha256': plan.digest,
                          'payload_sha256': sha256(stream.encode('ascii')).hexdigest(),
                          'directional_addresses': old, 'grouped_app_scoped_filters': filters,
                          'native_classification': 'NOT RUN', 'firewall_changes': 'NONE'}, sort_keys=True))


if __name__ == '__main__':
    main()
