import unittest
from unittest.mock import patch
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.ranges import parse_list, ListError
from nyx_sentinel.lifecycle_sim import (Ack, Inventory, Lease, LifecycleSimulation,
                                         MemoryBackend, State)


class Clock:
    def __init__(self): self.now = 100
    def __call__(self): return self.now


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.plan = build_plan(parse_list(b'8.8.4.0/24\n2606:4700::/48'),
                               essential=['8.8.8.8'], lease_seconds=5)
        self.backend = MemoryBackend(self.clock)
        self.control = LifecycleSimulation(self.plan, self.plan.digest, self.backend,
                                           clock=self.clock)

    def assert_state(self, result, state):
        self.assertIs(result.state, state)
        self.assertEqual(result.mode, 'SIMULATION_ONLY')
        self.assertFalse(result.firewall_active)
        self.assertFalse(result.traffic_verified)
        self.assertEqual(result.digest, self.plan.digest)

    def test_digest_rejected(self):
        with self.assertRaises(ListError):
            LifecycleSimulation(self.plan, '0'*64, self.backend)
        self.assertEqual(self.backend.calls, [])

    def test_no_arbitrary_backend(self):
        with self.assertRaises(TypeError):
            LifecycleSimulation(self.plan, self.plan.digest, object())

    def test_start_cancel(self):
        self.assert_state(self.control.start(), State.ACTIVE_SIMULATED)
        self.assertEqual(self.backend.owned.digest, self.plan.digest)
        self.assert_state(self.control.stop(), State.CLEANUP_SIMULATED)
        self.assertIsNone(self.backend.owned)
        self.assertEqual([x[0] for x in self.backend.calls],
                         ['inventory','start','inventory','inventory','stop','inventory'])

    def test_cancel_before_start(self):
        self.assert_state(self.control.stop(), State.NEVER_STARTED)
        with self.assertRaises(RuntimeError): self.control.start()
        self.assertEqual(self.backend.calls, [])

    def test_no_repeat_start_or_stop(self):
        self.control.start()
        with self.assertRaises(RuntimeError): self.control.start()
        self.control.stop()
        count = len(self.backend.calls)
        self.control.stop(); self.control.shutdown(); self.control.tick()
        self.assertEqual(len(self.backend.calls), count)
        with self.assertRaises(RuntimeError): self.control.start()

    def test_disconnect(self):
        self.control.start()
        self.assert_state(self.control.disconnect(), State.CLEANUP_SIMULATED)
        self.assertIsNone(self.backend.owned)

    def test_shutdown(self):
        self.control.start()
        self.assert_state(self.control.shutdown(), State.CLEANUP_SIMULATED)
        self.assertIsNone(self.backend.owned)

    def test_expiry_backstop(self):
        self.control.start()
        self.clock.now = 104
        self.assert_state(self.control.tick(), State.ACTIVE_SIMULATED)
        self.clock.now = 105
        self.assert_state(self.control.tick(), State.CLEANUP_SIMULATED)
        self.assertIsNone(self.backend.owned)
        self.assertNotIn('stop', [x[0] for x in self.backend.calls])

    def test_late_commit_no_renewal(self):
        original = self.backend.start
        def late(plan, lease):
            result = original(plan, lease)
            self.clock.now = 106
            return result
        with patch.object(self.backend, 'start', side_effect=late):
            self.assert_state(self.control.start(), State.CLEANUP_SIMULATED)
        self.assertEqual(self.control.lease.deadline, 105)
        self.assertIsNone(self.backend.owned)

    def test_preexisting_foreign_state(self):
        foreign = Lease('other', self.plan.digest, 999)
        self.backend.owned = foreign
        self.assert_state(self.control.start(), State.STOP_UNCONFIRMED)
        self.control.stop()
        self.assertEqual(self.backend.owned, foreign)
        self.assertEqual([x[0] for x in self.backend.calls], ['inventory'])

    def test_rejected_and_absent(self):
        with patch.object(self.backend, 'start', return_value=Ack.REJECTED):
            self.assert_state(self.control.start(), State.NEVER_STARTED)

    def test_false_rejection(self):
        original = self.backend.start
        def reject(plan, lease):
            original(plan, lease)
            return Ack.REJECTED
        with patch.object(self.backend, 'start', side_effect=reject):
            self.assert_state(self.control.start(), State.STOP_UNCONFIRMED)
        self.assertIsNotNone(self.backend.owned)

    def test_unknown_commit_sticky(self):
        with patch.object(self.backend, 'start', return_value=Ack.UNKNOWN):
            self.assert_state(self.control.start(), State.STOP_UNCONFIRMED)
        self.assert_state(self.control.disconnect(), State.STOP_UNCONFIRMED)
        self.assertNotIn('stop', [x[0] for x in self.backend.calls])

    def test_commit_exception_after_mutation(self):
        original = self.backend.start
        def lost(plan, lease):
            original(plan, lease)
            raise TimeoutError()
        with patch.object(self.backend, 'start', side_effect=lost):
            self.assert_state(self.control.start(), State.STOP_UNCONFIRMED)
        self.control.stop()
        self.assertIsNotNone(self.backend.owned)
        self.clock.now = 105
        self.assertIs(self.backend.inventory(self.control.lease), Inventory.ABSENT)
        self.assert_state(self.control.tick(), State.STOP_UNCONFIRMED)

    def test_invalid_ack_not_accepted(self):
        with patch.object(self.backend, 'start', return_value='COMMITTED'):
            self.assert_state(self.control.start(), State.STOP_UNCONFIRMED)

    def test_commit_without_owned_inventory(self):
        with patch.object(self.backend, 'start', return_value=Ack.COMMITTED):
            self.assert_state(self.control.start(), State.STOP_UNCONFIRMED)

    def test_foreign_replacement_before_stop(self):
        self.control.start()
        self.backend.owned = Lease('other', self.plan.digest, 999)
        self.assert_state(self.control.stop(), State.STOP_UNCONFIRMED)
        self.assertNotIn('stop', [x[0] for x in self.backend.calls])

    def test_failed_cleanup(self):
        self.control.start()
        with patch.object(self.backend, 'stop', return_value=Ack.UNKNOWN) as stop:
            self.assert_state(self.control.stop(), State.STOP_UNCONFIRMED)
            self.control.stop()
            stop.assert_called_once()
        self.assertIsNotNone(self.backend.owned)

    def test_cleanup_ack_without_absence(self):
        self.control.start()
        with patch.object(self.backend, 'stop', return_value=Ack.REMOVED):
            self.assert_state(self.control.stop(), State.STOP_UNCONFIRMED)

    def test_cleanup_exception(self):
        self.control.start()
        with patch.object(self.backend, 'stop', side_effect=TimeoutError):
            self.assert_state(self.control.stop(), State.STOP_UNCONFIRMED)

    def test_inventory_exception_during_start(self):
        with patch.object(self.backend, 'inventory', side_effect=OSError):
            self.assert_state(self.control.start(), State.STOP_UNCONFIRMED)
        self.assertEqual(self.backend.calls, [])

    def test_inventory_exception_during_tick(self):
        self.control.start()
        with patch.object(self.backend, 'inventory', side_effect=OSError):
            self.assert_state(self.control.tick(), State.STOP_UNCONFIRMED)

    def test_unexpected_active_disappearance(self):
        self.control.start()
        self.backend.owned = None
        self.assert_state(self.control.tick(), State.STOP_UNCONFIRMED)

    def test_inactive_status_never_claims_native(self):
        self.assert_state(self.control.snapshot(), State.READY)
        self.assert_state(self.control.start(), State.ACTIVE_SIMULATED)
        self.assert_state(self.control.shutdown(), State.CLEANUP_SIMULATED)
