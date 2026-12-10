import unittest
from dataclasses import replace

from nyx_sentinel.enforcement import build_plan, render_wfp
from nyx_sentinel.ranges import ListError, parse_list
from nyx_sentinel.windows_country_lab import country_app_payload


def plan():
    data = b'8.8.8.0/24\n8.8.10.0/24\n2606:4700:1000::/48\n2606:4700:1002::/48\n'
    return build_plan(parse_list(data), essential=('8.8.8.8/32', '2606:4700:1000::8/128'))


class CountryAppTests(unittest.TestCase):
    def test_exact_order_and_family_buckets(self):
        approved = plan()
        filters, stream = country_app_payload(approved, approved.digest)
        header, *lines = stream.splitlines()
        self.assertEqual(header, f'NYX_SENTINEL_COUNTRY_APP_V1 60 {approved.prefix_count * 2}')
        self.assertEqual(lines, [f'{d} {p}' for d in approved.directions for p in (*approved.ipv4, *approved.ipv6)])
        self.assertEqual(filters, sum((len(p) + 31)//32 for p in (approved.ipv4, approved.ipv6)) * 2)
        self.assertNotIn('8.8.8.8/32', approved.ipv4)
        self.assertTrue(render_wfp(approved).startswith('NYX_SENTINEL_LAB_V2 '))

    def test_rejects_digest_or_lease_change(self):
        approved = plan()
        with self.assertRaisesRegex(ListError, 'digest'):
            country_app_payload(approved, '0'*64)
        with self.assertRaisesRegex(ListError, 'digest'):
            country_app_payload(approved, 'é'*64)
        long = replace(approved, lease_seconds=61)
        with self.assertRaisesRegex(ListError, 'lease'):
            country_app_payload(long, long.digest)

    def test_real_capacity_does_not_change_the_unscoped_cap(self):
        raw = b'\n'.join(f'45.100.{i//128}.{(i%128)*2}/32'.encode() for i in range(5000))
        approved = build_plan(parse_list(raw), essential=('192.0.2.1/32',))
        with self.assertRaisesRegex(ListError, 'ceiling'):
            render_wfp(approved)
        count, stream = country_app_payload(approved, approved.digest)
        self.assertEqual(count, 314)
        self.assertEqual(len(stream.splitlines()), 10001)
        with self.assertRaisesRegex(ListError, 'filter budget'):
            country_app_payload(approved, approved.digest, exact=True)

    def test_country_threshold_is_fail_closed_without_partial_policy(self):
        raw = b'\n'.join(f'45.{100+i//32768}.{(i//128)%256}.{(i%128)*2}/32'.encode()
                         for i in range(32769))
        approved = build_plan(parse_list(raw), essential=('192.0.2.1/32',))
        with self.assertRaisesRegex(ListError, 'condition'):
            country_app_payload(approved, approved.digest)
