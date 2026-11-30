import unittest
from nyx_sentinel.monitor import ConnectionObservation
from nyx_sentinel.observations import FrequencyTracker


def obs(port, state='ESTABLISHED', remote='8.8.8.8'):
    return ConnectionObservation('2026-11-29T12:00:00+00:00','IPv4','TCP','192.168.1.3',port,remote,443,state,12)


class FrequencyTests(unittest.TestCase):
    def setUp(self):
        self.tracker = FrequencyTracker(threshold=3, window_seconds=10)

    def test_baseline_not_burst(self):
        self.assertEqual(self.tracker.update([obs(1), obs(2), obs(3)], now=0), {})
        self.assertEqual(self.tracker.update([obs(1), obs(2), obs(3)], now=1), {})

    def test_new_sockets_expire(self):
        self.tracker.update([], now=0)
        indicators = self.tracker.update([obs(1),obs(2),obs(3)], now=1)
        self.assertEqual(indicators['8.8.8.8'].count, 3)
        self.assertIn('frequency only', indicators['8.8.8.8'].label)
        self.assertEqual(self.tracker.update([obs(1),obs(2),obs(3)], now=11), {})

    def test_state_change_not_new_socket(self):
        self.tracker.update([obs(1,'SYN_SENT'),obs(2,'SYN_SENT'),obs(3,'SYN_SENT')], now=0)
        self.assertEqual(self.tracker.update([obs(1),obs(2),obs(3)], now=1), {})

    def test_local_hosts_ignored(self):
        self.tracker.update([],now=0)
        self.assertEqual(self.tracker.update([obs(i,remote='192.168.1.2') for i in range(10)],now=1),{})

    def test_truncated_snapshot_resets(self):
        self.tracker.update([], now=0)
        self.tracker.update([obs(1)], now=1, complete=False)
        self.assertEqual(self.tracker.update([obs(1),obs(2),obs(3)], now=2), {})

    def test_explicit_reset(self):
        self.tracker.update([], now=0)
        self.tracker.reset()
        self.assertEqual(self.tracker.update([obs(1),obs(2),obs(3)], now=1), {})

    def test_duplicate_sockets(self):
        self.tracker.update([],now=0)
        self.assertEqual(self.tracker.update([obs(1)] * 10, now=1), {})
