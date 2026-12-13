"""Real, offline local-process selection conflict and recovery tests."""
import json
from pathlib import Path
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nyx_sentinel.country import CountryError, CountryStore


CHILD = """
import sys
from pathlib import Path
from unittest.mock import patch
from nyx_sentinel.country import CountryError, CountryStore, _selection_lock
root, action = Path(sys.argv[1]), sys.argv[2]
with patch('nyx_sentinel.country.download_country', side_effect=AssertionError('network forbidden')):
    store = CountryStore(root)
    if action == 'lock':
        with _selection_lock(root / 'staged.lock'):
            (root / 'ready').touch()
            sys.stdin.readline()
    elif action in ('cli-add', 'cli-remove'):
        from nyx_sentinel.__main__ import run
        original_staged = CountryStore.staged
        first = True
        def staged_with_barrier(self):
            global first
            snapshot = original_staged(self)
            if first:
                first = False
                (root / 'ready').touch()
                assert sys.stdin.readline().strip() == 'commit'
            return snapshot
        command, code = ('country-stage', 'US') if action == 'cli-add' else ('country-unstage', 'CA')
        with patch.object(CountryStore, 'staged', staged_with_barrier):
            result = run([command, code, '--storage', str(root)], enable_native_desktop=False)
        assert result == 2, 'CLI accepted stale selection'
        print('STALE_REFUSED', flush=True)
    else:
        snapshot = store.staged()
        (root / 'ready').touch()
        assert sys.stdin.readline().strip() == 'commit'
        desired = set(snapshot)
        if action == 'add':
            desired.add('US')
        else:
            desired.remove('CA')
        try:
            store.set_staged(tuple(desired), expected_codes=snapshot)
        except CountryError as exc:
            if 'changed in another session' not in str(exc):
                raise
            print('STALE_REFUSED', flush=True)
        else:
            raise AssertionError('stale selection was overwritten')
"""


class CountryStageConcurrencyTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = CountryStore(self.root)
        self.manifest = self.root / 'staged.json'
        guard = patch('nyx_sentinel.country.download_country',
                      side_effect=AssertionError('network forbidden'))
        guard.start()
        self.addCleanup(guard.stop)
        for code, prefix in [('CA', '9.0.0.1/32'), ('US', '9.0.0.3/32')]:
            self.store.put(code, json.dumps({'country':'Synthetic review', 'countryCode':code,
                            'prefixes':{'ipv4':[prefix], 'ipv6':[]}}).encode())

    def child(self, action):
        child = subprocess.Popen([sys.executable, '-B', '-u', '-c', CHILD, str(self.root), action],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
        def cleanup():
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=10)
        self.addCleanup(cleanup)
        deadline = time.monotonic() + 10
        while not (self.root / 'ready').exists() and time.monotonic() < deadline:
            if child.poll() is not None:
                self.fail('child exited before barrier')
            time.sleep(.02)
        self.assertTrue((self.root / 'ready').exists(), 'child readiness timeout')
        return child

    def assert_stale_refusal(self, child):
        original = self.manifest.read_bytes()
        output, error = child.communicate('commit\n', timeout=10)
        self.assertEqual(child.returncode, 0, error)
        self.assertEqual(output.strip(), 'STALE_REFUSED')
        self.assertEqual(self.manifest.read_bytes(), original)
        self.assertFalse(json.loads(original)['active'])
        self.assertEqual(json.loads(original)['mode'], 'monitor_only')

    def test_stale_add_preserves_new_selection_and_fresh_retry(self):
        child = self.child('add')
        self.store.set_staged(('CA',), expected_codes=())
        self.assert_stale_refusal(child)
        reopened = CountryStore(self.root)
        self.assertEqual(reopened.staged(), ('CA',))
        self.assertEqual(reopened.set_staged(('CA','US'), expected_codes=reopened.staged()), ('CA','US'))

    def test_stale_removal_preserves_new_selection(self):
        self.store.set_staged(('CA',))
        child = self.child('remove')
        self.store.set_staged(('CA','US'), expected_codes=('CA',))
        self.assert_stale_refusal(child)
        self.assertEqual(self.store.staged(), ('CA','US'))

    def assert_cli_conflict_and_retry(self, child, command, code, expected):
        original = self.manifest.read_bytes()
        output, error = child.communicate('commit\n', timeout=10)
        self.assertEqual(child.returncode, 0, error)
        self.assertEqual(output.strip(), 'STALE_REFUSED')
        self.assertIn('changed in another session', error)
        self.assertEqual(self.manifest.read_bytes(), original)
        self.assertFalse(json.loads(original)['active'])
        self.assertEqual(json.loads(original)['mode'], 'monitor_only')
        from contextlib import redirect_stdout
        from io import StringIO
        from nyx_sentinel.__main__ import run
        with redirect_stdout(StringIO()):
            self.assertEqual(run([command, code, '--storage', str(self.root)],
                                 enable_native_desktop=False), 0)
        self.assertEqual(self.store.staged(), expected)
        saved = json.loads(self.manifest.read_bytes())
        self.assertFalse(saved['active'])
        self.assertEqual(saved['mode'], 'monitor_only')

    def test_cli_stale_add_preserves_winner_and_retries(self):
        child = self.child('cli-add')
        self.store.set_staged(('CA',), expected_codes=())
        self.assert_cli_conflict_and_retry(child, 'country-stage', 'US', ('CA', 'US'))

    def test_cli_stale_removal_preserves_winner_and_retries(self):
        self.store.set_staged(('CA',), expected_codes=())
        child = self.child('cli-remove')
        self.store.set_staged(('CA', 'US'), expected_codes=('CA',))
        self.assert_cli_conflict_and_retry(child, 'country-unstage', 'CA', ('US',))

    def test_contention_refuses_then_process_death_releases_lock(self):
        self.store.set_staged(('CA',))
        original = self.manifest.read_bytes()
        child = self.child('lock')
        with self.assertRaisesRegex(CountryError, 'busy in another session'):
            self.store.set_staged(('CA','US'), expected_codes=('CA',))
        self.assertEqual(self.manifest.read_bytes(), original)
        child.kill()
        child.communicate(timeout=10)
        # Windows can take a short period to release a dead process's lock.
        deadline = time.monotonic() + 5
        while True:
            try:
                result = self.store.set_staged(('CA','US'), expected_codes=('CA',))
                break
            except CountryError as exc:
                if 'busy in another session' not in str(exc) or time.monotonic() >= deadline:
                    raise
                time.sleep(.05)
        self.assertEqual(result, ('CA','US'))
        self.assertEqual(self.store.staged(), ('CA','US'))


if __name__ == '__main__':
    unittest.main()
