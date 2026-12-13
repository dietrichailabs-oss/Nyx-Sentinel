"""Offline country search behavior, with a real Tk check when display is available."""
import os
from collections import deque
from queue import SimpleQueue
from threading import Event
from time import monotonic, sleep
from types import SimpleNamespace
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

from nyx_sentinel.countries_data import COUNTRIES
from nyx_sentinel.gui import Dashboard, _country_label, country_matches


class CountrySearchTests(unittest.TestCase):
    def test_names_codes_and_clear(self):
        self.assertEqual(country_matches("canad"), ("CA",))
        self.assertEqual(country_matches("  uS "), ("US",))
        self.assertEqual(country_matches(" Cote  d'Ivoire "), ("CI",))
        self.assertIn("US", country_matches("united"))
        self.assertIn("GB", country_matches("united"))
        self.assertEqual(country_matches("zzzz"), ())
        self.assertEqual(country_matches(""), tuple(COUNTRIES))

    def test_partial_snapshot_discloses_unexamined_rows(self):
        rows = [SimpleNamespace(family="IPv4", protocol="TCP", local_ip="127.0.0.1",
                                local_port=i, remote_ip="8.8.8.8" if i == 4000 else "8.8.4.4",
                                remote_port=443, state="ESTABLISHED", pid=1,
                                observed_utc="synthetic") for i in range(4001)]
        ui = SimpleNamespace(active=True, samples=deque(maxlen=90),
                             frequency=Mock(), previous_ids=set(), history=deque(maxlen=2500),
                             stat_connections=Mock(), stat_matches=Mock(), notice_var=Mock(),
                             history_store=None, _draw_graph=Mock(), _render_history=Mock(),
                             _schedule=Mock())
        ui.frequency.update.return_value = {}
        ui._indicator = lambda ip: "List: synthetic" if ip == "8.8.8.8" else "No list indicator"
        for ordering, expected in ((rows, "0 (partial)"), (list(reversed(rows)), "1 (partial)")):
            with patch("nyx_sentinel.gui.collect_connections", return_value=ordering):
                Dashboard._poll(ui)
            ui.stat_connections.set.assert_called_with("4001")
            ui.stat_matches.set.assert_called_with(expected)
            self.assertIn("1 sockets unexamined", ui.notice_var.set.call_args.args[0])
            self.assertIn("history incomplete", ui.notice_var.set.call_args.args[0])

    def test_preview_reader_is_bounded_and_stale_result_is_discarded(self):
        try:
            root = tk.Tk()
        except tk.TclError:
            if os.environ.get("NYX_REQUIRE_TK_TEST") == "1":
                raise
            self.skipTest("Tk display unavailable")
        root.withdraw()
        started, release = Event(), Event()
        from nyx_sentinel.country import CountryError
        with patch("nyx_sentinel.gui.CountryStore", autospec=True) as bag:
            store = bag.return_value
            store.staged.return_value = []
            store.load_indexes.return_value = {}
            def get(code):
                if code == "US":
                    started.set()
                    if not release.wait(5):
                        raise RuntimeError("test release timeout")
                return SimpleNamespace(name=code, code=code, ipv4=(), ipv6=(), discarded=0,
                                       retrieved_utc="synthetic", digest="0" * 64)
            store.get.side_effect = get
            ui = Dashboard(root)
            try:
                root.after_cancel(ui.poll_id)
                ui.poll_id = None
                root.after_cancel(ui.queue_id)
                ui.queue_id = None
                ui._navigate("countries")
                self.assertTrue(started.wait(2))
                self.assertTrue(ui.preview_busy)
                ui._select_country(_country_label("CA"))
                self.assertEqual(store.get.call_count, 1)
                self.assertIn("(CA)", ui.country_preview.cget("text"))
                # The UI event loop must remain available while the worker is blocked.
                marker = []
                root.after(0, lambda: marker.append(True))
                root.update()
                self.assertEqual(marker, [True])
                release.set()
                deadline = monotonic() + 5
                while monotonic() < deadline and ui.preview_busy:
                    ui._drain_country_preview()
                    sleep(0.01)
                self.assertFalse(ui.preview_busy)
                self.assertIn("CA (CA)", ui.country_preview.cget("text"))
                self.assertEqual([call.args[0] for call in store.get.call_args_list], ["US", "CA"])
                store.refresh.assert_not_called()
            finally:
                release.set()
                ui.exit()

    def test_real_large_cache_preview_keeps_event_loop_available(self):
        # Reproduce the independent QA's large-cache scenario, not just a
        # blocked mocked reader. All prefixes are synthetic, local data only.
        import json
        from ipaddress import IPv4Address
        from tempfile import TemporaryDirectory
        from nyx_sentinel.country import CountryStore

        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            prefixes = [f"{IPv4Address(0x09000000 + 2 * i)}/32" for i in range(100_000)]
            feed = store.put("US", json.dumps({
                "country": "Synthetic QA", "countryCode": "US",
                "prefixes": {"ipv4": prefixes, "ipv6": []}
            }).encode("utf-8"))
            self.assertEqual(len(feed.ipv4), 100_000)
            try:
                root = tk.Tk()
            except tk.TclError:
                if os.environ.get("NYX_REQUIRE_TK_TEST") == "1":
                    raise
                self.skipTest("Tk display unavailable")
            root.withdraw()
            with patch("nyx_sentinel.gui.CountryStore", return_value=store), \
                    patch.object(Dashboard, "_schedule"), \
                    patch("nyx_sentinel.country.download_country",
                          side_effect=AssertionError("network forbidden")) as download:
                ui = Dashboard(root)
                try:
                    def check_operation(action, busy, label, timeout=90):
                        # Keep a recurring Tk heartbeat until the worker result
                        # has been consumed, not just its first callback. Include
                        # the tail to catch a stall in the final queue consumer.
                        ticks = []
                        timer = None
                        start = monotonic()

                        def pulse():
                            nonlocal timer
                            ticks.append(monotonic())
                            timer = root.after(25, pulse)

                        timer = root.after(25, pulse)
                        try:
                            action()
                            deadline = start + timeout
                            while monotonic() < deadline:
                                root.update()
                                if ticks and not busy():
                                    break
                                sleep(0.01)
                            end = monotonic()
                            self.assertTrue(ticks, f"{label} callback never ran")
                            boundaries = [start, *ticks, end]
                            max_gap = max(right - left for left, right in
                                          zip(boundaries, boundaries[1:]))
                            print(f"NSQA-04 real 100k {label}: first={ticks[0]-start:.3f}s "
                                  f"max_gap={max_gap:.3f}s total={end-start:.3f}s "
                                  f"callbacks={len(ticks)}", flush=True)
                            self.assertFalse(busy(), f"{label} did not complete")
                            self.assertLess(max_gap, 1.0,
                                            f"{label} blocked Tk during operation")
                        finally:
                            if timer is not None:
                                root.after_cancel(timer)

                    check_operation(lambda: ui._navigate("countries"),
                                    lambda: ui.preview_busy, "preview", timeout=60)
                    self.assertIn("100,000", ui.country_preview.cget("text"))
                    with patch("nyx_sentinel.gui.messagebox.showerror") as error:
                        check_operation(ui._stage_country, lambda: ui.stage_busy, "stage")
                        error.assert_not_called()
                    self.assertEqual(store.staged(), ("US",))
                    self.assertIn("US", ui.country_indexes)
                    old = ui.country_indexes["US"]
                    # Exercise the actual offline worker and its queue consumer.
                    with patch.object(store, "refresh", return_value=feed) as refresh:
                        check_operation(ui._download_country, lambda: ui.download_busy, "refresh")
                        refresh.assert_called_once_with("US")
                    self.assertIsNot(ui.country_indexes["US"], old)
                    self.assertFalse(ui.download_busy)
                    self.assertIn("100,000", ui.download_message)
                    deadline = monotonic() + 60
                    while ui.preview_busy and monotonic() < deadline:
                        root.update()
                        sleep(0.01)
                    self.assertFalse(ui.preview_busy)
                    download.assert_not_called()
                finally:
                    ui.exit()

    def _stage_fixture(self, ui):
        ui.stage_busy = ui.download_busy = ui.exit_pending = False
        ui.stage_queue = SimpleQueue()
        ui.root = getattr(ui, "root", Mock())
        ui._sync_country_actions = Mock()
        ui._begin_stage_change = Dashboard._begin_stage_change.__get__(ui, Dashboard)
        return ui

    def _finish_stage(self, ui):
        result = ui.stage_queue.get(timeout=15)
        ui.stage_queue.put(result)
        Dashboard._drain_stage_change(ui)
        self.assertFalse(ui.stage_busy)

    def test_stage_prepares_index_before_persisting_intent(self):
        from nyx_sentinel.country import CountryError

        store = Mock()
        index = object()
        feed = Mock()
        feed.index.return_value = index
        ui = SimpleNamespace(_country_is_selected=lambda: True, current_country="US",
                             country_store=store, staged=set(), country_indexes={},
                             _refresh_staged_list=Mock(), _refresh_country_preview=Mock())
        # A cache becoming unreadable after the manifest commit must not cause
        # a false rejection or a partially updated in-memory staged selection.
        store.get.side_effect = [feed, CountryError("cache unavailable after commit")]
        store.set_staged.return_value = ("US",)
        self._stage_fixture(ui)
        with patch("nyx_sentinel.gui.messagebox.showerror") as error:
            Dashboard._stage_country(ui)
            self._finish_stage(ui)
            error.assert_not_called()
        store.get.assert_called_once_with("US")
        store.set_staged.assert_called_once_with(("US",), expected_codes=())
        self.assertEqual(store.method_calls, [
            unittest.mock.call.get("US"), unittest.mock.call.set_staged(("US",), expected_codes=())])
        self.assertEqual(ui.staged, {"US"})
        self.assertIs(ui.country_indexes["US"], index)
        ui._refresh_staged_list.assert_called_once()
        self.assertEqual(ui._refresh_country_preview.call_count, 2)

    def test_stage_index_failure_leaves_manifest_and_selection_unchanged(self):
        from nyx_sentinel.country import CountryError

        store = Mock()
        store.get.return_value.index.side_effect = CountryError("index unavailable")
        ui = SimpleNamespace(_country_is_selected=lambda: True, current_country="US",
                             country_store=store, staged={"CA"}, country_indexes={"CA": object()},
                             _refresh_staged_list=Mock(), _refresh_country_preview=Mock())
        prior = dict(ui.country_indexes)
        self._stage_fixture(ui)
        with patch("nyx_sentinel.gui.messagebox.showerror") as error:
            Dashboard._stage_country(ui)
            self._finish_stage(ui)
            error.assert_called_once()
        store.set_staged.assert_not_called()
        self.assertEqual(ui.staged, {"CA"})
        self.assertEqual(ui.country_indexes, prior)
        ui._refresh_staged_list.assert_not_called()

    def test_staged_manifest_replace_failure_preserves_disk_and_desktop(self):
        import json
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from nyx_sentinel.country import CountryStore

        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            for code, prefix in (("CA", "9.0.0.2/32"), ("US", "9.0.0.4/32")):
                store.put(code, json.dumps({
                    "country": "Synthetic QA", "countryCode": code,
                    "prefixes": {"ipv4": [prefix], "ipv6": []}
                }).encode("utf-8"))
            store.set_staged(("CA",))
            manifest = Path(directory) / "staged.json"
            original = manifest.read_bytes()
            box = Mock()
            box.curselection.return_value = (0,)
            ui = SimpleNamespace(_country_is_selected=lambda: True, current_country="US",
                                 country_store=store, staged={"CA"},
                                 country_indexes=store.load_indexes(("CA",)),
                                 country_staged_list=box, root=Mock(),
                                 _refresh_staged_list=Mock(), _refresh_country_preview=Mock())
            prior = dict(ui.country_indexes)
            self._stage_fixture(ui)
            for action in (Dashboard._stage_country, Dashboard._remove_staged):
                with self.subTest(action=action.__name__), \
                        patch("nyx_sentinel.country.os.replace",
                              side_effect=OSError("synthetic disk replacement failure")) as replace, \
                        patch("nyx_sentinel.gui.messagebox.showerror") as error:
                    action(ui)
                    self._finish_stage(ui)
                    replace.assert_called_once()
                    error.assert_called_once()
                    self.assertIn("Unable to save staged selection", error.call_args.args[1])
                self.assertEqual(manifest.read_bytes(), original)
                self.assertEqual(store.staged(), ("CA",))
                self.assertEqual(ui.staged, {"CA"})
                self.assertEqual(ui.country_indexes, prior)
                self.assertFalse(list(Path(directory).glob(".sentinel-*.tmp")))
                ui._refresh_staged_list.assert_not_called()

    def test_stage_request_remains_bound_to_clicked_country_and_shutdown_drains(self):
        try:
            root = tk.Tk()
        except tk.TclError:
            if os.environ.get("NYX_REQUIRE_TK_TEST") == "1":
                raise
            self.skipTest("Tk display unavailable")
        root.withdraw()
        started, release = Event(), Event()
        with patch("nyx_sentinel.gui.CountryStore", autospec=True) as bag, \
                patch.object(Dashboard, "_schedule"):
            store = bag.return_value
            store.staged.return_value = []
            store.load_indexes.return_value = {}
            feed = SimpleNamespace(name="Synthetic", code="US", ipv4=(), ipv6=(),
                                   discarded=0, retrieved_utc="synthetic", digest="0" * 64,
                                   index=Mock(return_value=object()))
            store.get.return_value = feed
            def save(codes, *, expected_codes):
                self.assertEqual(expected_codes, ())
                started.set()
                if not release.wait(10):
                    raise RuntimeError("test release timeout")
                return tuple(codes)
            store.set_staged.side_effect = save
            ui = Dashboard(root)
            try:
                ui._navigate("countries")
                ui._stage_country()
                self.assertTrue(started.wait(5))
                self.assertTrue(ui.stage_busy)
                ui._select_country(_country_label("CA"))
                self.assertEqual(ui.stage_country_button["state"], "disabled")
                ui._stage_country()
                ui._download_country()
                ui.exit()
                self.assertTrue(ui.exit_pending)
                self.assertFalse(ui.closed)
                marker = []
                root.after(0, lambda: marker.append(True))
                root.update()
                self.assertEqual(marker, [True])
                release.set()
                deadline = monotonic() + 10
                while not ui.closed and monotonic() < deadline:
                    root.update()
                    sleep(0.01)
                self.assertTrue(ui.closed)
                store.set_staged.assert_called_once_with(("US",), expected_codes=())
                store.refresh.assert_not_called()
                self.assertEqual(ui.staged, {"US"})
                self.assertEqual(ui.current_country, "CA")
            finally:
                release.set()
                if not ui.closed:
                    ui.exit()

    def test_refresh_completion_does_not_restore_removed_index(self):
        ui = SimpleNamespace(closed=False, country_queue=SimpleQueue(),
                             download_busy=True, review_queue=SimpleQueue(), review_status=Mock(),
                             _sync_country_actions=Mock(), _refresh_country_preview=Mock(),
                             _drain_country_preview=Mock(), _drain_stage_change=Mock(),
                             native_trial=None, root=Mock(), staged=set(), country_indexes={})
        ui._queue_check = Dashboard._queue_check.__get__(ui, Dashboard)
        feed = Mock(count=1, name="Synthetic")
        ui.country_queue.put(("US", feed, object(), None))
        ui._queue_check()
        self.assertEqual(ui.country_indexes, {})
        feed.index.assert_not_called()

    def test_initial_caption_callback_cancelled_on_exit(self):
        try:
            root = tk.Tk()
        except tk.TclError:
            if os.environ.get("NYX_REQUIRE_TK_TEST") == "1":
                raise
            self.skipTest("Tk display unavailable")
        root.withdraw()
        with patch("nyx_sentinel.gui.CountryStore", autospec=True) as bag:
            bag.return_value.staged.return_value = []
            bag.return_value.load_indexes.return_value = {}
            ui = Dashboard(root)
            token = ui.caption_id
            self.assertIn(token, root.tk.call("after", "info"))
            ui.exit()
            self.assertIsNone(ui.caption_id)
            self.assertNotIn(token, root.tk.call("after", "info"))

    def test_download_worker_reports_actual_local_cache_states(self):
        import json
        from tempfile import TemporaryDirectory
        from nyx_sentinel.country import CountryStore, CountryError

        with TemporaryDirectory() as directory:
            store = CountryStore(directory)
            path = store._path("US")
            ui = SimpleNamespace(download_busy=False, current_country="US",
                                 _country_is_selected=lambda: True, country_store=store,
                                 country_queue=SimpleQueue(), _refresh_country_preview=Mock(),
                                 download_button=Mock(), stage_busy=False, exit_pending=False,
                                 staged=set(), _sync_country_actions=Mock())
            for state, expected in (
                ("missing", "No local file exists."),
                ("valid", "Validated local file retained."),
                ("invalid", "Local file exists but validation failed."),
            ):
                with self.subTest(state=state):
                    if state == "valid":
                        store.put("US", json.dumps({
                            "country": "Synthetic QA", "countryCode": "US",
                            "prefixes": {"ipv4": ["9.0.0.2/32"], "ipv6": []}
                        }).encode("utf-8"))
                    elif state == "invalid":
                        path.write_bytes(b"synthetic corrupt cache")
                    before = path.read_bytes() if path.exists() else None
                    ui.download_busy = False
                    with patch("nyx_sentinel.country.download_country",
                               side_effect=CountryError("synthetic offline failure")) as download:
                        Dashboard._download_country(ui)
                        code, feed, index, failure = ui.country_queue.get(timeout=10)
                        self.assertIsNone(index)
                        download.assert_called_once_with("US")
                    self.assertEqual(code, "US")
                    self.assertIsNone(feed)
                    self.assertIn(expected, failure)
                    self.assertEqual(path.read_bytes() if path.exists() else None, before)

    def test_immediate_exit_reopen_has_clean_process_stderr(self):
        import subprocess
        import sys
        from pathlib import Path
        from nyx_sentinel import gui

        # A separate process captures Tcl's native stderr as well as Python's.
        # Explicitly import the same staged source as this test, not the checkout.
        code = """
import sys, time, tkinter as tk
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
from nyx_sentinel.gui import Dashboard
try:
    root = tk.Tk()
except tk.TclError:
    sys.exit(77)
root.withdraw()
with patch("nyx_sentinel.gui.CountryStore", autospec=True) as bag:
    bag.return_value.staged.return_value = []
    bag.return_value.load_indexes.return_value = {}
    with patch.object(Dashboard, "_schedule"):
        ui = Dashboard(root)
        ui.exit()
        other = tk.Tk()
        other.withdraw()
        deadline = time.monotonic() + 0.4
        try:
            while time.monotonic() < deadline:
                other.update()
                time.sleep(0.01)
        finally:
            other.destroy()
"""
        result = subprocess.run(
            [sys.executable, "-I", "-c", code, str(Path(gui.__file__).resolve().parents[1])],
            capture_output=True, text=True, timeout=30)
        if result.returncode == 77 and os.environ.get("NYX_REQUIRE_TK_TEST") != "1":
            self.skipTest("Tk display unavailable")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.strip(), "", "Unexpected Tcl/Python stderr")

    def test_queue_does_not_invent_retained_cache(self):
        ui = SimpleNamespace(closed=False, country_queue=SimpleQueue(),
                             download_busy=True, review_queue=SimpleQueue(), review_status=Mock(),
                             _sync_country_actions=Mock(), _refresh_country_preview=Mock(),
                             _drain_country_preview=Mock(), _drain_stage_change=Mock(),
                             native_trial=None, root=Mock())
        ui._queue_check = Dashboard._queue_check.__get__(ui, Dashboard)
        ui.country_queue.put(("US", None, None, "No local file exists. Offline failure"))
        ui._queue_check()
        ui.root.after.assert_called_once_with(250, ui._queue_check)
        self.assertIn("No local file exists", ui.download_message)
        self.assertNotIn("retained", ui.download_message)
        self.assertFalse(ui.download_busy)

    def test_tk_query_never_changes_policy_or_committed_country_until_selected(self):
        try:
            root = tk.Tk()
        except tk.TclError:
            if os.environ.get("NYX_REQUIRE_TK_TEST") == "1":
                raise
            self.skipTest("Tk display unavailable")
        self.addCleanup(lambda: root.destroy())
        root.withdraw()
        with patch("nyx_sentinel.gui.CountryStore", autospec=True) as bag:
            from nyx_sentinel.country import CountryError
            store = bag.return_value
            store.staged.return_value = []
            store.load_indexes.return_value = {}
            store.get.side_effect = CountryError("no local cache")
            ui = Dashboard(root)
            ui._navigate("countries")
            self.assertEqual(ui.country_choice.get(), _country_label("US"))
            ui.country_choice.delete(0, "end")
            ui.country_choice.insert(0, "canad")
            self.assertEqual(tuple(ui.country_choice["values"]), (_country_label("CA"),))
            self.assertEqual(ui.current_country, "US")
            self.assertEqual(ui.download_button["state"], "disabled")
            self.assertEqual(ui.stage_country_button["state"], "disabled")
            ui._download_country()
            ui._stage_country()
            store.refresh.assert_not_called()
            store.set_staged.assert_not_called()
            ui._commit_country_query()
            self.assertEqual(ui.current_country, "CA")
            self.assertEqual(ui.country_choice.get(), _country_label("CA"))
            self.assertEqual(ui.stage_country_button["state"], "normal")
            ui.country_query.set("united")
            ui._commit_country_query()
            self.assertEqual(ui.current_country, "CA")
            # A completed background request must not re-enable actions for
            # an uncommitted query. Inject a synthetic failure, never a request.
            root.after_cancel(ui.queue_id)
            ui.download_busy = True
            ui.country_queue.put(("US", None, None, "synthetic offline failure"))
            ui._queue_check()
            self.assertFalse(ui.download_busy)
            self.assertEqual(ui.current_country, "CA")
            self.assertEqual(ui.download_button["state"], "disabled")
            self.assertEqual(ui.stage_country_button["state"], "disabled")
            store.refresh.assert_not_called()
            store.set_staged.assert_not_called()
            ui.country_query.set("bad query xyz")
            self.assertFalse(ui.country_choice["values"])
            self.assertEqual(ui.stage_country_button["state"], "disabled")
            ui._restore_country_choice()
            self.assertEqual(ui.country_choice.get(), _country_label("CA"))
            self.assertEqual(len(ui.country_choice["values"]), len(COUNTRIES))
            ui.exit()
            root.destroy = lambda: None


if __name__ == "__main__":
    unittest.main()
