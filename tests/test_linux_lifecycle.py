"""Mocked command lifecycle tests: no process invokes nft or changes a firewall."""
from contextlib import redirect_stdout
from importlib.util import spec_from_file_location, module_from_spec
import io
import json
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
import unittest
from unittest.mock import patch
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.ranges import parse_list

spec = spec_from_file_location('sentinel_linux_trial', Path(__file__).resolve().parents[1] / 'native/linux/lab_trial.py')
trial = module_from_spec(spec)
spec.loader.exec_module(trial)
TOKEN = 'a' * 16
TABLE = 'nyx_sentinel_' + TOKEN


def result(code=0, out='', err=''):
    return CompletedProcess([], code, out, err)


def inventory(*tables):
    return result(out=json.dumps({'nftables': [{'metainfo': {'json_schema_version': 1}},
                   *[{'table': {'family': family, 'name': name, 'handle': handle}}
                     for family, name, handle in tables]]}))


class LinuxLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.plan = build_plan(parse_list(b'11.0.0.5'), essential=['11.0.0.1'], lease_seconds=5)
        self.owned = inventory(('inet', TABLE, 7))
        self.empty = inventory()
        token = patch.object(trial.secrets, 'token_hex', return_value=TOKEN)
        token.start(); self.addCleanup(token.stop)

    def execute(self, replies):
        with patch.object(trial, 'verify_isolation'), patch.object(trial, 'nft_call', side_effect=replies) as call, \
             patch.object(trial.time, 'monotonic', side_effect=[0, 6]), redirect_stdout(io.StringIO()) as out:
            status = trial.run_trial(self.plan, '/mock/nft')
        return status, call, out.getvalue()

    def test_confirmed_cleanup(self):
        status, call, log = self.execute([result(), self.empty, result(), self.owned, self.owned, result(), self.empty])
        self.assertEqual(status, 0)
        self.assertEqual(call.call_count, 7)
        self.assertIn('TRIAL_TABLE_REMOVED', log)
        self.assertEqual(call.call_args_list[5].args[1], ['delete', 'table', 'inet', 'handle', '7'])
        self.assertEqual(call.call_args_list[6].args[1], ['-j', '-a', 'list', 'tables'])

    def test_preflight_failure_never_commits(self):
        with patch.object(trial, 'nft_call', return_value=result(1, err='syntax')) as call:
            with self.assertRaisesRegex(RuntimeError, 'preflight rejected'):
                trial.run_trial(self.plan, '/mock/nft')
        self.assertEqual(call.call_count, 1)

    def test_uncertain_commit_never_deletes_unowned_table(self):
        for failure in (TimeoutExpired('nft', 30), result(1, err='failed')):
            with self.subTest(failure=failure), patch.object(trial, 'verify_isolation'), \
                 patch.object(trial, 'nft_call', side_effect=[result(), self.empty, failure]) as call:
                with self.assertRaisesRegex(RuntimeError, 'COMMIT_UNCONFIRMED'):
                    trial.run_trial(self.plan, '/mock/nft')
                self.assertEqual(call.call_count, 3)

    def test_cleanup_failure_is_not_success(self):
        for tail in ([result(1, err='delete failed')], [result(), result(1)],
                     [result(), result(out='invalid JSON')], [TimeoutExpired('nft', 10)]):
            with self.subTest(tail=tail), self.assertRaisesRegex(RuntimeError, 'CLEANUP_UNCONFIRMED'):
                self.execute([result(), self.empty, result(), self.owned, self.owned, *tail])

    def test_route_change_stops_before_commit(self):
        with patch.object(trial, 'nft_call', return_value=result()) as call, \
             patch.object(trial, 'verify_isolation', side_effect=RuntimeError('new route')):
            with self.assertRaisesRegex(RuntimeError, 'new route'):
                trial.run_trial(self.plan, '/mock/nft')
        self.assertEqual(call.call_count, 1)

    def test_cancel_during_preflight_never_commits(self):
        import signal
        def preflight(*args, **kwargs):
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
            return result()
        with patch.object(trial, 'nft_call', side_effect=preflight) as call, redirect_stdout(io.StringIO()) as log:
            self.assertEqual(trial.run_trial(self.plan, '/mock/nft'), 2)
        self.assertEqual(call.call_count, 1)
        self.assertIn('CANCELLED_BEFORE_COMMIT', log.getvalue())

    def test_cancel_during_commit_still_cleans_up(self):
        import signal
        replies = iter([result(), self.empty, result(), self.owned, self.owned, result(), self.empty])
        def call(*args, **kwargs):
            if args[1] == ['-f', '-']:
                signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
            return next(replies)
        with patch.object(trial, 'verify_isolation'), patch.object(trial, 'nft_call', side_effect=call) as mocked, redirect_stdout(io.StringIO()) as log:
            self.assertEqual(trial.run_trial(self.plan, '/mock/nft'), 0)
        self.assertEqual(mocked.call_count, 7)
        self.assertIn('TRIAL_TABLE_REMOVED', log.getvalue())

    def test_preexisting_table_or_inventory_error_stops_before_commit(self):
        for reply in (self.owned, result(1), result(out='{}'), TimeoutExpired('nft', 10)):
            with self.subTest(reply=reply), patch.object(trial, 'verify_isolation'), \
                 patch.object(trial, 'nft_call', side_effect=[result(), reply]) as call:
                with self.assertRaisesRegex(RuntimeError, 'PRECOMMIT_INVENTORY_STOP'):
                    trial.run_trial(self.plan, '/mock/nft')
                self.assertEqual(call.call_count, 2)

    def test_successful_command_without_inventory_never_deletes(self):
        for reply in (self.empty, result(1), result(out='{}'), TimeoutExpired('nft', 10)):
            with self.subTest(reply=reply), patch.object(trial, 'verify_isolation'), \
                 patch.object(trial, 'nft_call', side_effect=[result(), self.empty, result(), reply]) as call:
                with self.assertRaisesRegex(RuntimeError, 'COMMIT_UNCONFIRMED'):
                    trial.run_trial(self.plan, '/mock/nft')
                self.assertEqual(call.call_count, 4)

    def test_changed_handle_or_missing_table_never_deletes(self):
        for reply in (inventory(('inet', TABLE, 8)), self.empty, result(1), result(out='{}')):
            with self.subTest(reply=reply), patch.object(trial, 'verify_isolation'), \
                 patch.object(trial, 'nft_call', side_effect=[result(), self.empty, result(), self.owned, reply]) as call, \
                 patch.object(trial.time, 'monotonic', side_effect=[0, 6]):
                with self.assertRaisesRegex(RuntimeError, 'CLEANUP_UNCONFIRMED'):
                    trial.run_trial(self.plan, '/mock/nft')
                self.assertEqual(call.call_count, 5)

    def test_name_or_handle_remaining_after_delete_is_uncertain(self):
        for reply in (inventory(('inet', TABLE, 8)), inventory(('inet', 'renamed', 7))):
            with self.subTest(reply=reply), self.assertRaisesRegex(RuntimeError, 'CLEANUP_UNCONFIRMED'):
                self.execute([result(), self.empty, result(), self.owned, self.owned, result(), reply])

    def test_cleanup_isolation_rechecked(self):
        with patch.object(trial, 'verify_isolation', side_effect=[None, RuntimeError('new route')]), \
             patch.object(trial, 'nft_call', side_effect=[result(), self.empty, result(), self.owned]) as call, \
             patch.object(trial.time, 'monotonic', side_effect=[0, 6]):
            with self.assertRaisesRegex(RuntimeError, 'CLEANUP_UNCONFIRMED'):
                trial.run_trial(self.plan, '/mock/nft')
            self.assertEqual(call.call_count, 4)


if __name__ == '__main__': unittest.main()
