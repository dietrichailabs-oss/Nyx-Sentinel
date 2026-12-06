from contextlib import contextmanager
from ipaddress import IPv4Network
import os
from pathlib import Path
import subprocess
import sys
from threading import Event
import unittest
from unittest.mock import patch

from nyx_sentinel import outbound_pilot as pilot


class DesktopRangeTests(unittest.TestCase):
    def test_one_private_slash30_with_local_outside(self):
        self.assertEqual(
            pilot.range_scope("10.0.0.9", "10.0.0.6"),
            ("10.0.0.9", "10.0.0.6", IPv4Network("10.0.0.4/30")),
        )
        for peer in ("10.0.0.10", "10.0.0.4", "10.0.0.7", "8.8.8.8", "10.0.0.6/29"):
            with self.subTest(peer=peer), self.assertRaises(ValueError):
                pilot.range_scope("10.0.0.9", peer)

    def test_launch_signals_active_then_off_inside_image_lock(self):
        states, logs = [], []
        off = Event()
        nonce = "a" * 32
        active = False

        @contextmanager
        def image(*args):
            logs.append("lock")
            yield
            logs.append("unlock")

        @contextmanager
        def signals():
            yield nonce, lambda: logs.append("stop"), lambda: active

        def invoke(path, args, poll):
            nonlocal active
            self.assertEqual(path.name, pilot.HELPER)
            self.assertEqual(args, f"--range 10.0.0.9 10.0.0.6 {nonce}")
            active = True
            poll()
            poll()
            off.set()
            active = False
            poll()
            return 0

        with patch.object(pilot, "enabled", return_value=True), \
             patch.object(pilot, "_locked_image", side_effect=image), \
             patch.object(pilot, "_range_signals", side_effect=signals), \
             patch.object(pilot, "_run_elevated", side_effect=invoke):
            self.assertEqual(pilot.run_range("10.0.0.9", "10.0.0.6", off, states.append), 0)
        self.assertEqual(states, [True, False])
        self.assertEqual(logs, ["lock", "stop", "unlock"])

    def test_no_elevation_when_build_has_no_pinned_helper(self):
        with patch.object(pilot, "enabled", return_value=False), \
             patch.object(pilot, "_run_elevated") as invoke:
            with self.assertRaises(ValueError):
                pilot.run_range("10.0.0.9", "10.0.0.6", Event(), lambda _: None)
            invoke.assert_not_called()

    @unittest.skipUnless(sys.platform == "win32" and os.getenv("NYX_RANGE_HELPER"), "requires native helper")
    def test_native_precanceled_trial_never_needs_a_listener_or_wfp(self):
        exe = Path(os.environ["NYX_RANGE_HELPER"]).resolve(strict=True)
        with pilot._range_signals() as (nonce, off, active):
            off()
            result = subprocess.run(
                [str(exe), "--range", "10.0.0.9", "10.0.0.6", nonce],
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(result.returncode, 5, result.stderr)
            self.assertNotIn("ACTIVE", result.stdout)
            self.assertFalse(active())
