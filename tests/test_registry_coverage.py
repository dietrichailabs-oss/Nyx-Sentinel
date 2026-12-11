import unittest
import json
from datetime import date
from ipaddress import ip_network
from nyx_sentinel.registry_coverage import (Allocation, Snapshot, REGISTRIES,
                                            parse_snapshot, _prove, broad_prefix_evidence,
                                            _failure_address_counts)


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

    def test_partition_discloses_failed_parent_without_salvaging_nested_prefix(self):
        # 8/7 fails because 9/8 is unallocated, even if a nested raw
        # 8/8 were independently covered. The separate 12/7 passes.
        raw = json.dumps({"countryCode": "US", "prefixes": {
            "ipv4": ["8.0.0.0/7", "8.0.0.0/8", "12.0.0.0/7",
                     "15.0.0.0/24"],
            "ipv6": ["2400::/27", "2600::/32"]}}).encode()
        def allocation(cidr, status):
            net = ip_network(cidr)
            return Allocation(net.version, int(net.network_address),
                              int(net.broadcast_address), "US", status)
        rows = (allocation("8.0.0.0/8", "assigned"),
                allocation("9.0.0.0/8", "reserved"),
                allocation("12.0.0.0/7", "allocated"))
        snapshots = tuple(Snapshot(name, date(2026, 12, 1), "0" * 64,
                                   rows if name == "arin" else ())
                          for name in sorted(REGISTRIES))
        report = broad_prefix_evidence(raw, "US", snapshots)
        self.assertEqual(report["status"], "NOT_CORROBORATED")
        v4 = report["disjoint_provider_union_partition"]["4"]
        self.assertEqual(v4["corroborated_broad"]["prefixes"], ["12.0.0.0/7"])
        self.assertEqual(v4["unverified_broad"]["prefixes"], ["8.0.0.0/7"])
        self.assertEqual(v4["narrow_not_assessed"]["addresses"], "256")
        v6 = report["disjoint_provider_union_partition"]["6"]
        self.assertEqual(v6["unverified_broad"]["prefixes"], ["2400::/27"])
        self.assertEqual(v6["narrow_not_assessed"]["prefix_count"], 1)
        for family, partition in report["disjoint_provider_union_partition"].items():
            self.assertEqual(sum(int(v["addresses"]) for v in partition.values()),
                             int(report["raw_union_addresses"][family]))


    def test_same_bytes_registry_match_does_not_override_strict_refusal(self):
        from hashlib import sha256
        from tools.assess_registry_coverage import assess_country
        raw = json.dumps({"countryCode": "US", "prefixes": {
            "ipv4": ["8.0.0.0/7"], "ipv6": []}}).encode()
        net = ip_network("8.0.0.0/7")
        rows = (Allocation(4, int(net.network_address),
                           int(net.broadcast_address), "US", "allocated"),)
        snapshots = tuple(Snapshot(name, date(2026, 12, 1), "0" * 64,
                                   rows if name == "arin" else ())
                          for name in sorted(REGISTRIES))
        report = assess_country(raw, "US", snapshots)
        self.assertEqual(report["status"], "CORROBORATED_BROAD_ONLY")
        self.assertEqual(report["source_sha256"], sha256(raw).hexdigest())
        self.assertEqual(report["source_bytes"], len(raw))
        self.assertEqual(report["strict_country_admission"]["status"], "REFUSED")

    def test_strict_parse_does_not_override_missing_registry_evidence(self):
        from hashlib import sha256
        from tools.assess_registry_coverage import assess_country
        raw = json.dumps({"countryCode": "US", "prefixes": {
            "ipv4": ["8.8.8.0/24"], "ipv6": []}}).encode()
        report = assess_country(raw, "US", ())
        self.assertEqual(report["status"], "NOT_CORROBORATED")
        self.assertEqual(report["source_sha256"], sha256(raw).hexdigest())
        self.assertEqual(report["strict_country_admission"]["status"], "PASS_STRICT_PARSE_ONLY")


    def test_afrinic_count_failure_diagnostic_cannot_replace_primary(self):
        from unittest.mock import patch
        from tools.assess_registry_coverage import count_receipt, dated_afrinic_diagnostic, assess_country
        from hashlib import sha256
        good = (b"2|afrinic|20261203|1|19800101|20261203|+0000\n"
                b"afrinic|*|ipv4|*|1|summary\n"
                b"afrinic|ZA|ipv4|8.0.0.0|16777216|20200101|allocated|opaque\n")
        bad = good + b"afrinic||ipv4|9.0.0.0|16777216|20200101|reserved|opaque\n"
        with self.assertRaisesRegex(ValueError, "record count overflow"):
            parse_snapshot(bad, "afrinic", today=date(2026, 12, 4))
        receipt = count_receipt(bad)
        self.assertEqual(receipt["header_records"], 1)
        self.assertEqual(receipt["observed_records"], 2)
        self.assertEqual(receipt["observed_by_status"], {"allocated": 1, "reserved": 1})
        self.assertNotIn("opaque", json.dumps(receipt))
        with patch("tools.assess_registry_coverage.fetch", return_value=good) as fetch:
            entry, alternative = dated_afrinic_diagnostic(
                {"sha256": sha256(bad).hexdigest()}, date(2026, 12, 4))
        self.assertIn("/2026/delegated-afrinic-extended-20261203", fetch.call_args.args[0])
        self.assertEqual(entry["end_date"], "2026-12-03")
        self.assertFalse(entry["same_bytes_as_latest"])
        snapshots = tuple(Snapshot(name, date(2026, 12, 3), "0" * 64, ())
                          for name in sorted(REGISTRIES - {"afrinic"}))
        raw = json.dumps({"countryCode": "US", "prefixes": {
            "ipv4": ["8.8.8.0/24"], "ipv6": []}}).encode()
        primary = assess_country(raw, "US", snapshots)
        diagnostic = assess_country(raw, "US", snapshots + (alternative,))
        self.assertEqual(primary["status"], "NOT_CORROBORATED")
        self.assertEqual(diagnostic["status"], "NO_BROAD_PREFIXES")
        self.assertEqual(primary["source_sha256"], diagnostic["source_sha256"])

    def test_incomplete_registry_reports_exact_unverified_union_without_proof(self):
        from unittest.mock import patch
        from tools.assess_registry_coverage import assess_country
        raw = json.dumps({"countryCode": "US", "prefixes": {
            "ipv4": ["8.0.0.0/7", "8.0.0.0/8", "15.0.0.0/24"],
            "ipv6": ["2400::/27", "2600::/32"]}}).encode()
        with self.assertRaisesRegex(ValueError, "all five distinct"):
            broad_prefix_evidence(raw, "US", ())
        with patch("nyx_sentinel.registry_coverage._prove",
                   side_effect=AssertionError("partial proof forbidden")):
            report = assess_country(raw, "US", ())
        self.assertEqual(report["status"], "NOT_CORROBORATED")
        self.assertEqual(report["strict_country_admission"]["status"], "REFUSED")
        self.assertTrue(report["registry_evidence_error"])
        self.assertTrue(all(c["result"] == "REGISTRY_EVIDENCE_UNAVAILABLE"
                            for c in report["broad_checks"]))
        for family, partition in report["disjoint_provider_union_partition"].items():
            self.assertEqual(partition["corroborated_broad"]["addresses"], "0")
            self.assertEqual(partition["unverified_broad"]["prefix_count"], 1)
            self.assertEqual(sum(int(v["addresses"]) for v in partition.values()),
                             int(report["raw_union_addresses"][family]))
        self.assertEqual(report["disjoint_provider_union_partition"]["4"]
                         ["unverified_broad"]["prefixes"], ["8.0.0.0/7"])

    def test_failure_diagnostic_accounts_for_every_address_without_salvage(self):
        net = ip_network("8.0.0.0/7")
        lo = int(net.network_address)
        hi = int(net.broadcast_address)
        rows = (Allocation(4, lo - 1, lo + 3, "US", "assigned"),
                Allocation(4, lo + 2, lo + 3, "US", "allocated"),
                Allocation(4, lo + 5, lo + 6, "CA", "assigned"),
                Allocation(4, lo + 7, lo + 8, "", "allocated"),
                Allocation(4, lo + 9, lo + 10, "US", "reserved"),
                Allocation(6, lo, hi, "US", "allocated"),
                Allocation(4, hi, hi + 1, "US", "allocated"))
        counts = _failure_address_counts(net, "US", rows)
        self.assertEqual(counts, {"matching_registration": "3",
                                  "ambiguous_overlap": "2",
                                  "other_country": "2", "unknown_country": "2",
                                  "not_allocated_or_assigned": "2",
                                  "uncovered": str(net.num_addresses - 11)})
        self.assertEqual(counts, _failure_address_counts(net, "US", tuple(reversed(rows))))
        raw = json.dumps({"countryCode": "US", "prefixes": {
            "ipv4": [str(net), "8.0.0.0/8"], "ipv6": []}}).encode()
        snapshots = tuple(Snapshot(name, date(2026, 12, 1), "0" * 64,
                                   rows if name == "arin" else ())
                          for name in sorted(REGISTRIES))
        report = broad_prefix_evidence(raw, "US", snapshots)
        part = report["disjoint_provider_union_partition"]["4"]
        self.assertEqual(part["corroborated_broad"]["addresses"], "0")
        self.assertEqual(part["unverified_broad"]["addresses"], str(net.num_addresses))
        self.assertEqual(part["unverified_broad"]["failure_address_counts"], {str(net): counts})

    def test_failure_diagnostic_ipv6_upper_boundary_and_missing_evidence(self):
        net = ip_network("ffff:ffe0::/27")
        hi = int(net.broadcast_address)
        counts = _failure_address_counts(net, "US",
                                         (Allocation(6, hi, hi, "US", "assigned"),))
        self.assertEqual(counts["matching_registration"], "1")
        self.assertEqual(counts["uncovered"], str(net.num_addresses - 1))
        raw = json.dumps({"countryCode": "US", "prefixes": {
            "ipv4": [], "ipv6": ["2400::/27"]}}).encode()
        from unittest.mock import patch
        with patch("nyx_sentinel.registry_coverage._failure_address_counts",
                   side_effect=AssertionError("partial diagnostic forbidden")):
            report = broad_prefix_evidence(raw, "US", (), report_unavailable=True)
        self.assertIsNone(report["disjoint_provider_union_partition"]["6"]
                          ["unverified_broad"]["failure_address_counts"])
