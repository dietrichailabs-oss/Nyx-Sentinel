from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from nyx_sentinel.history import HistoryStore, export_rows


def row(age=0, marker='No list indicator'):
    timestamp = (datetime.now(timezone.utc) - timedelta(days=age)).isoformat(timespec='seconds')
    return (timestamp, 'IPv4/TCP', '192.168.1.2:1234', '8.8.8.8:443', 'ESTABLISHED', '2', marker)


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'history.sqlite3'

    def test_retention_and_cap(self):
        store = HistoryStore(self.path, retention_days=2, max_rows=3)
        self.addCleanup(store.close)
        store.append([row(age=3), row(marker='one'), row(marker='two'), row(marker='three'), row(marker='four')])
        self.assertEqual([x[-1] for x in store.recent()], ['two','three','four'])

    def test_retention_persists(self):
        store = HistoryStore(self.path, retention_days=2)
        store.close()
        store = HistoryStore(self.path)
        self.addCleanup(store.close)
        self.assertEqual(store.retention_days, 2)

    def test_literal_search(self):
        store = HistoryStore(self.path)
        self.addCleanup(store.close)
        store.append([row(marker='a%_b'), row(marker='acdb')])
        self.assertEqual(len(store.recent(search='%_')), 1)

    def test_clear(self):
        store = HistoryStore(self.path)
        self.addCleanup(store.close)
        store.append([row()])
        store.clear()
        self.assertEqual(store.recent(), [])

    def test_atomic_validation(self):
        store = HistoryStore(self.path)
        self.addCleanup(store.close)
        with self.assertRaises(ValueError):
            store.append([row(), ('bad',)])
        self.assertEqual(store.recent(), [])

    def test_timezone_required(self):
        store = HistoryStore(self.path)
        self.addCleanup(store.close)
        with self.assertRaises(ValueError):
            store.append([('2026-11-29T10:00:00', *row()[1:])])

    def test_export_no_overwrite(self):
        output = self.path.with_suffix('.jsonl')
        self.assertEqual(export_rows(output, [row()]), 1)
        self.assertEqual(json.loads(output.read_text())['remote_endpoint'], '8.8.8.8:443')
        with self.assertRaises(FileExistsError):
            export_rows(output, [row(marker='replacement')])
        self.assertNotIn('replacement', output.read_text())

    def test_invalid_export_does_not_create(self):
        output = self.path.with_suffix('.jsonl')
        with self.assertRaises(ValueError):
            export_rows(output, [('bad',)])
        self.assertFalse(output.exists())
