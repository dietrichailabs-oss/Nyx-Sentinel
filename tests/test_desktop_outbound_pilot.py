import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from nyx_sentinel import outbound_pilot as pilot


class DesktopPilotTests(unittest.TestCase):
    def test_valid_addresses_or_reject_before_elevation(self):
        self.assertEqual(pilot.endpoints("10.1.2.3 ", "10.1.2.4"), ("10.1.2.3","10.1.2.4"))
        for args in [("10.1.2.3","10.1.2.3"), ("8.8.8.8","10.1.2.4"),
                     ("10.1.2.3","10.1.2.255"), ("127.0.0.1","10.1.2.4"),
                     ("10.1.2.3","10.1.2.4 --other"), ("::1","10.1.2.4")]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                pilot.endpoints(*args)

    def test_preview_without_bundled_helper_cannot_launch(self):
        with patch.object(pilot, "_run_elevated") as invoke:
            with self.assertRaises(ValueError):
                pilot.run("10.1.2.3", "10.1.2.4")
            invoke.assert_not_called()

    def test_launch_only_inside_verified_file_guard(self):
        from contextlib import contextmanager
        calls = []
        @contextmanager
        def guard(path, expected):
            calls.append(("locked", path.name, expected))
            yield
            calls.append(("released",))
        def launch(path, arguments):
            calls.append(("launched", path.name, arguments))
            return 0
        with patch.object(pilot, "enabled", return_value=True), \
             patch.object(pilot, "HELPER_SHA256", "f" * 64), \
             patch.object(pilot, "_locked_image", side_effect=guard), \
             patch.object(pilot, "_run_elevated", side_effect=launch):
            self.assertEqual(pilot.run("10.1.2.3", "10.1.2.4"), 0)
        self.assertEqual(calls, [("locked", pilot.HELPER, "f" * 64),
                                 ("launched", pilot.HELPER, "--main 10.1.2.3 10.1.2.4"),
                                 ("released",)])

    @unittest.skipUnless(sys.platform == "win32", "requires Windows file handles")
    def test_real_image_lock_rejects_tamper_and_prevents_replacement(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / pilot.HELPER
            path.write_bytes(b"sample image not executed")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            with pilot._locked_image(path, digest):
                with self.assertRaises(OSError):
                    path.write_bytes(b"wrong")
                with self.assertRaises(OSError):
                    path.rename(path.with_suffix(".old"))
            with self.assertRaisesRegex(ValueError, "checksum"):
                with pilot._locked_image(path, "0" * 64):
                    self.fail("tampered image admitted")


if __name__ == "__main__":
    unittest.main()
