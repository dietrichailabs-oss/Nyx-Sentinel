import unittest
from dataclasses import replace
from unittest.mock import patch

from nyx_sentinel.async_lifecycle_sim import (DeferredLifecycle, DeferredMemoryBackend,
                                             Operation, Phase, Reply)
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.lifecycle_sim import Ack, Inventory, Lease
from nyx_sentinel.ranges import ListError, parse_list


class Clock:
    now = 100.0
    def __call__(self):
        return self.now


class DeferredTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.plan = build_plan(parse_list(b'8.8.4.0/24\n2606:4700::/48'),
                               essential=['8.8.8.8'], lease_seconds=5)
        self.fake = DeferredMemoryBackend(self.clock)
        self.control = DeferredLifecycle(self.plan, self.plan.digest, self.fake,
                                         clock=self.clock, operation_timeout=2)

    def check(self, status, phase):
        self.assertIs(status.phase, phase)
        self.assertEqual(status.digest, self.plan.digest)
        self.assertEqual(status.mode, 'DEFERRED_SIMULATION_ONLY')
        self.assertFalse(status.firewall_active)
        self.assertFalse(status.traffic_verified)
        return status

    def settle(self, phase):
        self.fake.complete()
        return self.check(self.control.tick(), phase)

    def commit_pending(self):
        self.check(self.control.start(), Phase.PREFLIGHT)
        self.settle(Phase.COMMIT_PENDING)

    def active(self):
        self.commit_pending()
        self.settle(Phase.VERIFY_COMMIT)
        self.settle(Phase.ACTIVE_SIMULATED)

    def ops(self):
        return [ticket.operation for ticket in self.fake.calls]

    def test_invalid_digest(self):
        with self.assertRaises(ListError):
            DeferredLifecycle(self.plan, '0'*64, self.fake)

    def test_native_adapter_not_admitted(self):
        with self.assertRaises(TypeError):
            DeferredLifecycle(self.plan, self.plan.digest, object())

    def test_invalid_timeouts(self):
        for invalid in (0, -1, 6, float('nan'), float('inf'), True, '2'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                DeferredLifecycle(self.plan, self.plan.digest, self.fake, operation_timeout=invalid)

    def test_complete_normal_lifecycle(self):
        self.active()
        self.check(self.control.cancel(), Phase.CHECK_CLEANUP)
        self.settle(Phase.REMOVE_PENDING)
        self.settle(Phase.VERIFY_REMOVAL)
        self.settle(Phase.CLEANUP_SIMULATED)
        self.assertIsNone(self.fake.owned)
        self.assertEqual(self.ops(), [Operation.INVENTORY, Operation.COMMIT, Operation.INVENTORY,
                                      Operation.INVENTORY, Operation.REMOVE, Operation.INVENTORY])

    def test_poll_does_not_complete_operation(self):
        self.commit_pending()
        for _ in range(20):
            self.check(self.control.tick(), Phase.COMMIT_PENDING)
        self.assertIsNone(self.fake.owned)
        self.assertEqual(len(self.ops()), 2)

    def test_cancel_before_start(self):
        self.check(self.control.cancel(), Phase.NEVER_STARTED)
        with self.assertRaises(RuntimeError):
            self.control.start()
        self.assertEqual(self.ops(), [])

    def test_cancel_pending_preflight(self):
        self.control.start()
        self.check(self.control.cancel(), Phase.PREFLIGHT)
        self.settle(Phase.NEVER_STARTED)
        self.assertEqual(self.ops(), [Operation.INVENTORY])

    def test_cancel_pending_commit(self):
        self.commit_pending()
        status = self.check(self.control.cancel(), Phase.COMMIT_PENDING)
        self.assertTrue(status.cancel_requested)
        self.assertEqual(len(self.ops()), 2)
        self.settle(Phase.VERIFY_COMMIT)
        self.settle(Phase.REMOVE_PENDING)
        self.settle(Phase.VERIFY_REMOVAL)
        self.settle(Phase.CLEANUP_SIMULATED)
        self.assertIsNone(self.fake.owned)

    def test_disconnect_after_mutation_before_ack(self):
        self.commit_pending()
        self.fake.complete()
        self.assertIsNotNone(self.fake.owned)
        self.check(self.control.disconnect(), Phase.COMMIT_PENDING)
        self.check(self.control.tick(), Phase.VERIFY_COMMIT)
        self.settle(Phase.REMOVE_PENDING)
        self.settle(Phase.VERIFY_REMOVAL)
        self.settle(Phase.CLEANUP_SIMULATED)

    def test_shutdown_during_commit_verification(self):
        self.commit_pending()
        self.settle(Phase.VERIFY_COMMIT)
        self.control.shutdown()
        self.settle(Phase.REMOVE_PENDING)
        self.settle(Phase.VERIFY_REMOVAL)
        self.settle(Phase.CLEANUP_SIMULATED)

    def test_cancel_during_active_check(self):
        self.active()
        self.check(self.control.tick(), Phase.CHECK_ACTIVE)
        self.control.cancel()
        self.settle(Phase.REMOVE_PENDING)
        self.settle(Phase.VERIFY_REMOVAL)
        self.settle(Phase.CLEANUP_SIMULATED)

    def test_repeated_cancel_does_not_overlap(self):
        self.commit_pending()
        self.control.cancel(); self.control.shutdown(); self.control.disconnect()
        self.assertEqual(self.control.cancel_reason, 'cancelled')
        self.assertEqual(len(self.ops()), 2)
        self.settle(Phase.VERIFY_COMMIT)
        self.settle(Phase.REMOVE_PENDING)
        self.control.cancel()
        self.settle(Phase.VERIFY_REMOVAL)
        self.settle(Phase.CLEANUP_SIMULATED)
        count = len(self.ops())
        self.control.tick(); self.control.cancel()
        self.assertEqual(len(self.ops()), count)

    def test_commit_timeout_before_late_mutation(self):
        self.commit_pending()
        self.control.cancel()
        self.clock.now = 102
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)
        self.fake.complete()  # still within lease: timeout did not abort mutation
        self.assertIsNotNone(self.fake.owned)
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)
        self.assertEqual(len(self.ops()), 2)
        self.assertIsNotNone(self.fake.reply)

    def test_commit_reply_ready_but_deadline_elapsed(self):
        self.commit_pending()
        self.fake.complete()
        self.clock.now = 102
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)
        self.assertIsNotNone(self.fake.owned)

    def test_late_commit_after_lease_rejected(self):
        self.clock.now = 101.9
        self.control.start()  # deadline 106.9
        self.clock.now = 103.8
        self.settle(Phase.COMMIT_PENDING)
        # Force late completion; controller must not claim absence after timeout.
        self.clock.now = 107
        self.assertIs(self.fake.complete().result, Ack.REJECTED)
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)
        self.assertIsNone(self.fake.owned)

    def test_expiry_while_verifying_commit(self):
        self.control.start()
        self.clock.now = 101.9
        self.settle(Phase.COMMIT_PENDING)
        self.clock.now = 103.8
        self.settle(Phase.VERIFY_COMMIT)
        self.clock.now = 105
        self.settle(Phase.CLEANUP_SIMULATED)
        self.assertEqual(self.control.lease.deadline, 105)
        self.assertNotIn(Operation.REMOVE, self.ops())

    def test_active_expiry(self):
        self.active()
        self.clock.now = 105
        self.check(self.control.tick(), Phase.CHECK_CLEANUP)
        self.settle(Phase.CLEANUP_SIMULATED)
        self.assertIsNone(self.fake.owned)

    def test_rejected_and_absent(self):
        self.commit_pending()
        ticket = self.fake.pending
        self.fake.pending = None
        self.fake.reply = Reply(ticket, Ack.REJECTED)
        self.check(self.control.tick(), Phase.VERIFY_REJECTION)
        self.settle(Phase.NEVER_STARTED)

    def test_false_rejection(self):
        self.commit_pending()
        reply = self.fake.complete()
        self.fake.reply = replace(reply, result=Ack.REJECTED)
        self.check(self.control.tick(), Phase.VERIFY_REJECTION)
        self.settle(Phase.STOP_UNCONFIRMED)
        self.assertNotIn(Operation.REMOVE, self.ops())

    def test_foreign_preflight(self):
        foreign = Lease('foreign', self.plan.digest, 999)
        self.fake.owned = foreign
        self.control.start()
        self.settle(Phase.STOP_UNCONFIRMED)
        self.assertEqual(self.fake.owned, foreign)

    def test_foreign_replaces_owned_before_remove(self):
        self.active()
        self.control.cancel()
        self.settle(Phase.REMOVE_PENDING)
        foreign = Lease('foreign', self.plan.digest, 999)
        self.fake.owned = foreign
        self.settle(Phase.STOP_UNCONFIRMED)
        self.assertEqual(self.fake.owned, foreign)

    def test_foreign_after_remove_ack(self):
        self.active()
        self.control.cancel()
        self.settle(Phase.REMOVE_PENDING)
        self.settle(Phase.VERIFY_REMOVAL)
        foreign = Lease('foreign', self.plan.digest, 999)
        self.fake.owned = foreign
        self.settle(Phase.STOP_UNCONFIRMED)
        self.assertEqual(self.fake.owned, foreign)

    def test_remove_timeout(self):
        self.active()
        self.control.cancel()
        self.settle(Phase.REMOVE_PENDING)
        self.clock.now = 102
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)
        self.fake.complete()
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)
        self.assertEqual(self.ops().count(Operation.REMOVE), 1)

    def test_wrong_reply_ticket(self):
        self.commit_pending()
        reply = self.fake.complete()
        self.fake.reply = replace(reply, ticket=replace(reply.ticket, id='other'))
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)
        self.assertNotIn(Operation.REMOVE, self.ops())

    def test_wrong_reply_lease(self):
        self.commit_pending()
        reply = self.fake.complete()
        self.fake.reply = replace(reply, ticket=replace(reply.ticket, lease=replace(reply.ticket.lease, digest='0'*64)))
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)

    def test_wrong_reply_operation(self):
        self.commit_pending()
        reply = self.fake.complete()
        self.fake.reply = replace(reply, ticket=replace(reply.ticket, operation=Operation.REMOVE))
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)

    def test_string_operation_rejected(self):
        self.commit_pending()
        reply = self.fake.complete()
        self.fake.reply = replace(reply, ticket=replace(reply.ticket, operation='COMMIT'))
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)

    def test_stale_inventory_reply_rejected(self):
        self.control.start()
        old = self.fake.complete()
        self.control.tick()
        self.fake.complete()
        self.fake.reply = old
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)

    def test_string_ack_rejected(self):
        self.commit_pending()
        reply = self.fake.complete()
        self.fake.reply = replace(reply, result='COMMITTED')
        self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)

    def test_submission_exception(self):
        with patch.object(self.fake, 'begin', side_effect=OSError):
            self.check(self.control.start(), Phase.STOP_UNCONFIRMED)

    def test_poll_exception(self):
        self.commit_pending()
        with patch.object(self.fake, 'poll', side_effect=OSError):
            self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)

    def test_poll_crosses_deadline(self):
        self.commit_pending()
        self.fake.complete()
        original = self.fake.poll
        def slow_poll():
            self.clock.now = 102
            return original()
        with patch.object(self.fake, 'poll', side_effect=slow_poll):
            self.check(self.control.tick(), Phase.STOP_UNCONFIRMED)

    def test_active_loss_without_cancellation(self):
        self.active()
        self.fake.owned = None
        self.check(self.control.tick(), Phase.CHECK_ACTIVE)
        self.settle(Phase.STOP_UNCONFIRMED)

    def test_no_second_start(self):
        self.commit_pending()
        with self.assertRaises(RuntimeError):
            self.control.start()
        self.assertEqual(len(self.ops()), 2)
