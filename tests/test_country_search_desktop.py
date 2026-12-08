"""Offline country search behavior, with a real Tk check when display is available."""
import os
import tkinter as tk
import unittest
from unittest.mock import patch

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
            ui.country_queue.put(("US", None, "synthetic offline failure"))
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
