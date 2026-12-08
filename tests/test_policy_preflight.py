import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nyx_sentinel.country import CountryStore
from nyx_sentinel.enforcement import render_wfp
from nyx_sentinel.lab_control import decode_plan, load_approved_plan
from nyx_sentinel.policy_preflight import load_local_list, make_policy_draft
from nyx_sentinel.ranges import ListError

ESSENTIALS = "8.8.8.0/25\n2606:4700:1000::/49"


class PreflightTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.cache = CountryStore(self.root / "country")
        raw = json.dumps({"countryCode": "CA", "prefixes": {
            "ipv4": ["8.8.8.0/24"], "ipv6": ["2606:4700:1000::/48"],
        }}).encode()
        self.feed = self.cache.put("CA", raw)
        self.cache.set_staged(["CA"])
        source = self.root / "test.dat"
        source.write_bytes(b"1.1.1.1,1.1.1.1,127,block\n1.1.1.1,1.1.1.1,128,allow\n")
        self.local = load_local_list(source)

    def draft(self, **kw):
        opts = dict(staged_codes=("CA",), local_list=self.local, essential_text=ESSENTIALS,
                    directions=("in", "out"), lease_seconds=60)
        return make_policy_draft(self.cache, **(opts | kw))

    def test_exact_merge_exclusions_and_backend_roundtrip(self):
        with patch.object(self.cache, "refresh", side_effect=AssertionError("must not download")):
            draft = self.draft()
        self.assertEqual(draft.country_sources, (("CA", self.feed.digest),))
        self.assertEqual(draft.plan.ipv4, ("1.1.1.1/32", "8.8.8.128/25"))
        self.assertEqual(draft.plan.ipv6, ("2606:4700:1000:8000::/49",))
        self.assertEqual(draft.windows_filter_count, 6)
        self.assertEqual(render_wfp(draft.plan).splitlines()[0], "NYX_SENTINEL_LAB_V2 60 6")
        self.assertIn("1 list-supplied allows ignored", draft.summary())
        out = self.root / "review.json"
        draft.save_new(out)
        self.assertEqual(hashlib.sha256(out.read_bytes()).hexdigest(), draft.plan.digest)
        self.assertEqual(decode_plan(out.read_bytes()), draft.plan)
        self.assertEqual(load_approved_plan(out, draft.plan.digest), draft.plan)
        with self.assertRaises(FileExistsError):
            draft.save_new(out)
        with self.assertRaises(ListError):
            draft.save_new(self.root / "approved-plan.json")

    def test_count_over_cap_exposed_without_truncating_policy(self):
        path = self.root / "large.txt"
        path.write_text("".join(f"{IPv4Address(0x08090000 + 2*i)}/32\n" for i in range(2050)))
        draft = self.draft(staged_codes=(), local_list=load_local_list(path))
        self.assertEqual(draft.windows_filter_count, 4100)
        self.assertEqual(len(draft.plan.ipv4), 2050)
        self.assertIn("exceeds the current cap", draft.summary())
        with self.assertRaisesRegex(ListError, "ceiling"):
            render_wfp(draft.plan)

    def test_operator_can_exclude_either_source(self):
        self.assertEqual(self.draft(staged_codes=()).plan.ipv4, ("1.1.1.1/32",))
        self.assertEqual(self.draft(local_list=None).plan.ipv4, ("8.8.8.128/25",))

    def test_refuses_stale_selection_missing_sources_and_invalid_exclusions(self):
        for opts in ({"staged_codes": ("US",)}, {"staged_codes": (), "local_list": None},
                     {"essential_text": ""}, {"essential_text": "8.8.8.8"},
                     {"essential_text": "8.8.8.1/24"}, {"directions": ()}, {"lease_seconds": 301}):
            with self.subTest(opts=opts), self.assertRaises(ListError):
                self.draft(**opts)

    def test_real_tk_build_and_reset_never_activate(self):
        import time
        import tkinter as tk
        from nyx_sentinel.gui import Dashboard, PolicyDraftWindow
        try:
            root = tk.Tk()
        except tk.TclError:
            if os.environ.get("NYX_REQUIRE_TK_TEST") == "1":
                raise
            self.skipTest("Tk display unavailable")
        try:
            with patch("nyx_sentinel.gui.CountryStore", return_value=self.cache), \
                 patch("nyx_sentinel.gui.collect_connections", return_value=()):
                ui = Dashboard(root)
                ui._navigate("policy")
                window = PolicyDraftWindow(ui, ("CA",), self.local)
                self.assertEqual(window.save["state"], "disabled")
                window.include_list.set(True)
                window.essential.insert("1.0", ESSENTIALS)
                window.build.invoke()
                end = time.monotonic() + 4
                while window.pending and time.monotonic() < end:
                    root.update()
                    time.sleep(.01)
                self.assertFalse(window.pending)
                self.assertEqual(window.save["state"], "normal", window.status.get())
                self.assertIn("DRAFT ONLY", window.output.get("1.0", "end"))
                target = self.root / "from-ui.json"
                with patch("nyx_sentinel.gui.filedialog.asksaveasfilename", return_value=str(target)):
                    window.save.invoke()
                self.assertEqual(decode_plan(target.read_bytes()), window.result.plan)
                window.edit.invoke()
                self.assertIsNone(window.result)
                self.assertEqual(window.save["state"], "disabled")
                self.assertEqual(self.cache.staged(), ("CA",))
                window.close()
                ui.exit()
        finally:
            try:
                root.destroy()
            except tk.TclError:
                pass
