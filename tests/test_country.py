"""Offline country admission and staging regression tests; no network or firewall."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest
from unittest.mock import patch
from nyx_sentinel.country import (CountryError, CountryStore, check_code,
                                  parse_country, source_url)
from nyx_sentinel.window_chrome import colorref
from nyx_sentinel.enforcement import validate_plan
from nyx_sentinel.lab_control import decode_plan, encode_plan
from nyx_sentinel.ranges import ListError
from ipaddress import ip_address, ip_network


def example(*, code="US", v4=None, v6=None):
    return json.dumps({
        "country": "Example country", "countryCode": code,
        "prefixes": {"ipv4": v4 if v4 is not None else ["8.8.8.0/24"],
                     "ipv6": v6 if v6 is not None else ["2606:4700:4700::/48"]},
    }).encode("utf-8")


class CountryTests(unittest.TestCase):
    def test_iso_country_identity_and_closed_url(self):
        self.assertEqual(source_url("us"),
                         "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/us/us.json")
        self.assertEqual(check_code("GB"), "GB")
        for bad in ("X", "../us", "ZZ", "us?x=1", "US/", ""):
            with self.subTest(code=bad), self.assertRaises(CountryError):
                check_code(bad)

    def test_ipv4_ipv6_and_matching(self):
        feed = parse_country(example(), "US")
        self.assertEqual((len(feed.ipv4), len(feed.ipv6)), (1, 1))
        self.assertEqual(feed.count, 2)
        self.assertEqual(len(feed.index().lookup("8.8.8.8")), 1)
        self.assertEqual(len(feed.index().lookup("2606:4700:4700::1")), 1)
        self.assertEqual(feed.index().lookup("9.9.9.9"), ())

    def test_ignore_protected_ranges_and_never_stage_local(self):
        feed = parse_country(example(v4=["10.0.0.0/8", "127.0.0.0/8", "8.8.8.0/24"],
                                     v6=["fc00::/32", "2606:4700:4700::/48"]), "US")
        self.assertEqual(feed.discarded, 3)
        self.assertEqual(feed.index().lookup("10.1.0.5"), ())
        self.assertEqual(feed.index().lookup("fc00::1"), ())
        self.assertEqual(len(feed.index().lookup("8.8.8.8")), 1)

    def test_wrong_country_fails(self):
        with self.assertRaises(CountryError):
            parse_country(example(code="CA"), "US")

    def test_malformed_broad_and_family_mismatch(self):
        samples = (
            example(v4=["0.0.0.0/0"]),
            example(v4=["1.0.0.0/7"]),
            example(v6=["::/0"]),
            example(v4=["8.8.8.1/24"]),
            example(v4=["2606:4700::/32"]),
            example(v6=["8.8.8.0/24"]),
            example(v4=["not-an-ip"]),
        )
        for raw in samples:
            with self.subTest(raw=raw[:80]), self.assertRaises(CountryError):
                parse_country(raw, "US")
        with self.assertRaises(CountryError):
            parse_country(b'{"countryCode":"US","countryCode":"CA","prefixes":{}}', "US")

    def test_atomic_last_good_survives_invalid_update(self):
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            previous = store.put("US", example())
            with self.assertRaises(CountryError):
                store.put("US", example(code="CA"))
            saved = store.get("US")
            self.assertEqual(saved.digest, previous.digest)
            self.assertEqual(saved.count, previous.count)

    def test_corrupt_cached_list_rejected(self):
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            store.put("US", example())
            path = Path(directory) / "us.json"
            saved = json.loads(path.read_text())
            saved["ipv4"] = ["0.0.0.0/0"]
            path.write_text(json.dumps(saved))
            with self.assertRaises(CountryError):
                store.get("US")

    def test_cached_metadata_schema_refused_even_with_matching_checksum(self):
        from nyx_sentinel.country import _canonical_digest
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            good = store.put("US", example())
            path = Path(directory) / "us.json"
            original = json.loads(path.read_text())
            for key, value in (("name", None), ("name", ""),
                               ("discarded", True), ("discarded", -1),
                               ("discarded", "1"), ("retrieved_utc", []),
                               ("sha256_original", 123), ("sha256_original", "bad")):
                with self.subTest(key=key, value=value):
                    broken = {**original, key: value}
                    broken["sha256_canonical"] = _canonical_digest(broken)
                    path.write_text(json.dumps(broken))
                    with self.assertRaisesRegex(CountryError, "metadata"):
                        store.get("US")
            path.write_text(json.dumps(original))
            self.assertEqual(store.get("US"), good)

    def test_invalid_unicode_country_name_preserves_last_good(self):
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            good = store.put("US", example())
            path = Path(directory) / "us.json"
            before = path.read_bytes()
            raw = json.loads(example())
            raw["country"] = chr(0xd800)
            with self.assertRaisesRegex(CountryError, "valid Unicode"):
                store.put("US", json.dumps(raw).encode("utf-8"))
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(store.get("US"), good)
            raw["country"] = "Example " + chr(0xe9)
            updated = store.put("US", json.dumps(raw).encode("utf-8"))
            self.assertEqual(store.get("US"), updated)

    def test_escaped_surrogate_cache_is_a_country_error(self):
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            good = store.put("US", example())
            path = Path(directory) / "us.json"
            before = path.read_bytes()
            saved = json.loads(before)
            for key in ("name", "retrieved_utc"):
                with self.subTest(key=key):
                    path.write_text(json.dumps({**saved, key: chr(0xd800)}))
                    with self.assertRaisesRegex(CountryError, "valid Unicode"):
                        store.get("US")
            path.write_bytes(before)
            self.assertEqual(store.get("US"), good)

    def test_staged_policy_is_inactive_and_requires_validated_data(self):
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            with self.assertRaises(CountryError):
                store.set_staged(["US"])
            store.put("US", example())
            self.assertEqual(store.set_staged(["US", "US"]), ("US",))
            self.assertEqual(store.staged(), ("US",))
            persisted = json.loads((Path(directory) / "staged.json").read_text())
            self.assertEqual(persisted["active"], False)
            self.assertEqual(persisted["mode"], "monitor_only")
            store.set_staged([])
            self.assertEqual(store.staged(), ())

    def test_staged_selection_rejects_non_monitor_only_metadata(self):
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            store.put("US", example())
            store.set_staged(["US"])
            path = Path(directory) / "staged.json"
            original = json.loads(path.read_text())
            for change in ({"active": True}, {"active": 0}, {"mode": "enforce"}, {"mode": None}):
                with self.subTest(change=change):
                    path.write_text(json.dumps({**original, **change}))
                    with self.assertRaises(CountryError):
                        store.staged()
                    with self.assertRaises(CountryError):
                        store.compile_staged(essential=("1.1.1.1/32",),
                                             directions=("out",), lease_seconds=30)

    def test_staged_lookup_snapshot_is_all_or_nothing(self):
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            store.put("CA", example(code="CA", v4=["9.9.9.0/24"]))
            store.put("US", example())
            store.set_staged(["CA", "US"])
            indexes = store.load_indexes(store.staged())
            self.assertEqual(set(indexes), {"CA", "US"})
            self.assertTrue(indexes["CA"].lookup("9.9.9.9"))
            (Path(directory) / "us.json").unlink()
            # CA sorts first; a later broken cache must not publish a partial snapshot.
            previous = {}
            with self.assertRaises(CountryError):
                previous = store.load_indexes(store.staged())
            self.assertEqual(previous, {})
            self.assertEqual(store.staged(), ("CA", "US"))

    def test_country_prefix_deduplication(self):
        feed = parse_country(example(v4=["8.8.8.0/25", "8.8.8.128/25", "8.8.8.0/24"]), "US")
        self.assertEqual(feed.ipv4, ("8.8.8.0/24",))

    def test_failed_download_never_overwrites_last_good(self):
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            original = store.put("US", example())
            with patch("nyx_sentinel.country.download_country", side_effect=OSError("offline")):
                with self.assertRaises(OSError):
                    store.refresh("US")
            self.assertEqual(store.get("US").digest, original.digest)

    def test_win32_native_titlebar_color_value(self):
        self.assertEqual(colorref("#112233"), 0x332211)
        with self.assertRaises(ValueError):
            colorref("not-a-color")


    def test_compile_staged_country_policy_roundtrip_and_exceptions(self):
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            us = store.put("US", example())
            ca = store.put("CA", example(code="CA", v4=["9.9.9.0/24"]))
            store.set_staged(["US", "CA"])
            path = Path(directory) / "staged.json"
            before = path.read_bytes()
            compiled = store.compile_staged(
                essential=("8.8.8.8/32",), exceptions=("9.9.9.9/32",),
                directions=("out",), lease_seconds=30)
            plan = compiled.plan
            self.assertEqual(compiled.sources, (("CA", ca.digest), ("US", us.digest)))
            self.assertEqual(plan.directions, ("out",))
            self.assertEqual(plan.lease_seconds, 30)
            self.assertEqual(validate_plan(plan), plan)
            self.assertEqual(decode_plan(encode_plan(plan)).digest, plan.digest)
            for address in ("8.8.8.8", "9.9.9.9"):
                self.assertFalse(any(ip_address(address) in ip_network(p) for p in plan.ipv4))
            for address in ("8.8.8.7", "9.9.9.10"):
                self.assertTrue(any(ip_address(address) in ip_network(p) for p in plan.ipv4))
            self.assertEqual(plan.ipv6, ("2606:4700:4700::/48",))
            self.assertEqual(path.read_bytes(), before)

    def test_compile_staged_rejects_empty_missing_and_invalid_parameters(self):
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            params = dict(essential=("1.1.1.1/32",), directions=("in",), lease_seconds=30)
            with self.assertRaises(CountryError):
                store.compile_staged(**params)
            store.put("US", example())
            store.set_staged(["US"])
            with self.assertRaises(ListError):
                store.compile_staged(**{**params, "essential": ()})
            with self.assertRaises(ListError):
                store.compile_staged(**{**params, "lease_seconds": 301})
            with self.assertRaises(ListError):
                store.compile_staged(**{**params, "directions": ("forward",)})
            (Path(directory) / "us.json").unlink()
            with self.assertRaises(CountryError):
                store.compile_staged(**params)

    def test_compile_staged_refresh_does_not_change_previous_policy(self):
        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            store.put("US", example())
            store.set_staged(["US"])
            params = dict(essential=("1.1.1.1/32",), directions=("in", "out"), lease_seconds=30)
            old = store.compile_staged(**params)
            store.put("US", example(v4=["9.9.9.0/24"]))
            new = store.compile_staged(**params)
            self.assertNotEqual(old.plan.digest, new.plan.digest)
            self.assertNotEqual(old.sources, new.sources)
            self.assertEqual(old.plan.ipv4, ("8.8.8.0/24",))


if __name__ == "__main__":
    unittest.main()
