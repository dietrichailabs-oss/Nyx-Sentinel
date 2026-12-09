import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from nyx_sentinel.native_desktop import DesktopTrial
from nyx_sentinel.review_wire import AdmissionError


class NativeDesktopTests(unittest.TestCase):
    def setUp(self):
        self.trial = DesktopTrial(SimpleNamespace(endpoint=None, count=2, lease_seconds=30))
        session_factory = patch('nyx_sentinel.native_desktop.NativeLabSession')
        self.addCleanup(session_factory.stop)
        self.factory = session_factory.start()
        self.session = self.factory.return_value.__enter__.return_value
        self.session.poll_terminal.side_effect = lambda: (time.sleep(0.001), False)[1]

    def wait(self, expected):
        deadline = time.monotonic() + 2
        while self.trial.drain() != expected and time.monotonic() < deadline:
            time.sleep(0.001)
        self.assertEqual(self.trial.state, expected)

    def test_explicit_stop_waits_for_receipt(self):
        self.assertTrue(self.trial.apply())
        self.wait('ACTIVE')
        self.trial.stop()
        self.assertEqual(self.trial.state, 'STOPPING')
        self.wait('OFF_CONFIRMED')
        self.session.cancel.assert_called_once_with()
        self.assertFalse(self.trial.apply())

    def test_service_terminal_receipt_completes_without_new_request(self):
        self.session.poll_terminal.side_effect = None
        self.session.poll_terminal.return_value = True
        self.trial.apply()
        self.wait('OFF_CONFIRMED')
        self.session.cancel.assert_not_called()
        self.assertTrue(self.factory.call_args.kwargs['terminal'])

    def test_lost_receipt_is_not_off(self):
        self.session.poll_terminal.side_effect = AdmissionError('unexpected response')
        self.trial.apply()
        self.wait('UNCONFIRMED')

    def test_no_activation_is_distinct_from_unknown_cleanup(self):
        self.factory.return_value.__enter__.side_effect = AdmissionError('unreachable')
        self.trial.apply()
        self.wait('NOT_APPLIED')
        self.session.activate.assert_not_called()

    def test_ambiguous_activation_is_not_safe_to_retry(self):
        self.session.activate.side_effect = AdmissionError('response lost')
        self.trial.apply()
        self.wait('UNCONFIRMED')
        self.assertFalse(self.trial.apply())
