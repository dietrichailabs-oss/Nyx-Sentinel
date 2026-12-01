import unittest
from datetime import date
from ipaddress import ip_network
from nyx_sentinel.registry_coverage import Allocation, parse_snapshot, _prove


class RegistryCoverageTests(unittest.TestCase):
    def test_exact_non_cidr_adjacent_ipv4(self):
        net = ip_network("8.0.0.0/7")
        lo = int(net.network_address)
        hi = int(net.broadcast_address)
        rows = (Allocation(4, lo, lo + 6, "US", "allocated"),
                Allocation(4, lo + 7, hi, "US", "assigned"))
        self.assertEqual(_prove(net, "US", rows), "CORROBORATED_REGISTRATION")
        self.assertEqual(_prove(net, "CN", rows), "CONFLICT_OR_UNALLOCATED")
        self.assertEqual(_prove(net, "US", rows[1:]), "UNCOVERED")
        self.assertEqual(_prove(net, "US", rows + rows[:1]), "AMBIGUOUS_OVERLAP")

    def test_exact_ipv6_and_reserved(self):
        net = ip_network("2400::/27")
        lo, hi = int(net.network_address), int(net.broadcast_address)
        self.assertEqual(_prove(net, "CN", (Allocation(6, lo, hi, "CN", "assigned"),)),
                         "CORROBORATED_REGISTRATION")
        self.assertEqual(_prove(net, "CN", (Allocation(6, lo, hi, "CN", "reserved"),)),
                         "CONFLICT_OR_UNALLOCATED")

    def test_registry_integrity(self):
        raw = (b"2|apnic|20261201|2|19800101|20261201|+1000\n"
               b"apnic|*|ipv4|*|1|summary\napnic|*|ipv6|*|1|summary\n"
               b"apnic|CN|ipv4|8.0.0.0|7|20200101|allocated|opaque\n"
               b"apnic|CN|ipv6|2400::|27|20200101|assigned|opaque\n")
        snapshot = parse_snapshot(raw, "apnic", today=date(2026, 12, 1))
        self.assertEqual(len(snapshot.records), 2)
        self.assertEqual(snapshot.records[0].end - snapshot.records[0].start, 6)
        for bad in (raw.replace(b"|2|1980", b"|3|1980"),
                    raw.replace(b"|2400::|", b"|2400::1|"),
                    raw.replace(b"apnic|CN|ipv4", b"arin|CN|ipv4")):
            with self.assertRaises(ValueError):
                parse_snapshot(bad, "apnic", today=date(2026, 12, 1))
        with self.assertRaises(ValueError):
            parse_snapshot(raw, "apnic", today=date(2026, 12, 8))

    def test_apnic_unknown_country_is_retained_and_never_proves(self):
        raw = (b"2|apnic|20261201|3|19800101|20261201|+1000\n"
               b"apnic|*|ipv4|*|3|summary\n"
               b"apnic||ipv4|8.0.0.0|16777216|20200101|allocated|opaque\n"
               b"apnic|CN|ipv4|9.0.0.0|16777216|20200101|assigned|opaque\n"
               b"apnic|A1|ipv4|10.0.0.0|16777216|20200101|allocated|opaque\n")
        snapshot = parse_snapshot(raw, "apnic", today=date(2026, 12, 1))
        self.assertEqual(len(snapshot.records), 3)
        self.assertEqual([r.country for r in snapshot.records], ["", "CN", ""])
        self.assertEqual(_prove(ip_network("8.0.0.0/7"), "CN", snapshot.records),
                         "CONFLICT_OR_UNALLOCATED")
        self.assertEqual(_prove(ip_network("9.0.0.0/8"), "CN", snapshot.records),
                         "CORROBORATED_REGISTRATION")
        self.assertEqual(_prove(ip_network("10.0.0.0/8"), "", snapshot.records),
                         "CONFLICT_OR_UNALLOCATED")
        # A conflicting unknown interval must not be hidden by a valid one.
        self.assertNotEqual(_prove(ip_network("8.0.0.0/8"), "CN",
                            snapshot.records + (Allocation(4, 134217728, 150994943,
                                                           "CN", "allocated"),)),
                            "CORROBORATED_REGISTRATION")
        with self.assertRaises(ValueError):
            parse_snapshot(raw.replace(b"apnic", b"arin"), "arin",
                           today=date(2026, 12, 1))
