from ipaddress import ip_network
import unittest

from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.ranges import RangeRecord
from tools.windows_address_set_probe import make_buckets, unpack, verify


def record(text):
    net = ip_network(text, strict=True)
    return RangeRecord(int(net.network_address), int(net.broadcast_address), net.version)


class DetachedAddressSetsTests(unittest.TestCase):
    def plan(self, records):
        return build_plan(records, essential=('8.8.8.1/32', '2606:4700::1/128'))

    def test_exact_direction_family_exclusions_and_gaps(self):
        plan = self.plan(map(record, ('8.8.8.0/29', '8.8.8.16/30', '2606:4700::/125')))
        buckets = make_buckets(plan)
        self.assertEqual([(b['direction'], b['family']) for b in buckets],
                         [('in', 4), ('out', 4), ('in', 6), ('out', 6)])
        self.assertEqual(buckets[0]['remote'], '8.8.8.0,8.8.8.2-8.8.8.7,8.8.8.16-8.8.8.19')
        self.assertEqual(buckets[2]['remote'], '2606:4700::,2606:4700::2-2606:4700::7')
        verify(buckets, buckets)

    def test_batched_counts_and_limit_every_object(self):
        plan = self.plan(RangeRecord(0x08090000+2*i, 0x08090000+2*i, 4) for i in range(2500))
        buckets = make_buckets(plan)
        self.assertEqual(len(buckets), 20)
        self.assertEqual(sum(b['remote'].count(',') + 1 for b in buckets), 5000)
        self.assertTrue(all(b['remote'].count(',') < 256 and len(b['remote']) <= 8192 for b in buckets))

    def test_readback_refuses_missing_widened_wrong_family_and_wildcard(self):
        buckets = make_buckets(self.plan([record('8.8.8.0/29')]))
        with self.assertRaises(ValueError):
            verify(buckets, buckets[:1])
        for bad in ('8.8.8.0/29', '*', '2606:4700::1', '8.8.8.7-8.8.8.2', '8.8.8.0'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify(buckets, [{**buckets[0], 'remote': bad}, buckets[1]])
        self.assertEqual(unpack('8.8.8.4/255.255.255.252,8.8.8.0,8.8.8.2/31', 4),
                         unpack(buckets[0]['remote'], 4))
