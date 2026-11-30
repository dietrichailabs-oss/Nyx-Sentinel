"""Opt-in local SQLite history, bounded retention, explicit JSONL export.

No packets, credentials, process commands or payloads. Socket endpoints are
sensitive. Persistence is disabled unless the user enables it for this session.
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
from .feeds import default_store

FIELDS = ('observed_utc', 'transport', 'local_endpoint', 'remote_endpoint', 'state', 'pid', 'indicator')
MAX_ROWS = 50_000


def default_history_path():
    return default_store().parent / 'history.sqlite3'


class HistoryStore:
    def __init__(self, path=None, *, retention_days=None, max_rows=MAX_ROWS):
        if retention_days is not None and (type(retention_days) is not int or not 1 <= retention_days <= 90):
            raise ValueError('retention must be 1–90 days')
        if type(max_rows) is not int or not 1 <= max_rows <= MAX_ROWS:
            raise ValueError('invalid history size limit')
        self.path = Path(path) if path is not None else default_history_path()
        self.retention_days = retention_days
        self.max_rows = max_rows
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Create the database with user-only permissions on POSIX before SQLite opens it.
        if self.path.is_symlink():
            raise ValueError('history database must not be a symbolic link')
        if not self.path.exists():
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        if os.name != 'nt':
            os.chmod(self.path, 0o600)
        self.db = sqlite3.connect(str(self.path), timeout=2)
        try:
            self.db.execute('PRAGMA secure_delete=ON')
            self.db.execute('PRAGMA journal_mode=DELETE')
            self.db.execute('CREATE TABLE IF NOT EXISTS observations (id INTEGER PRIMARY KEY, observed_utc TEXT NOT NULL, transport TEXT NOT NULL, local_endpoint TEXT NOT NULL, remote_endpoint TEXT NOT NULL, state TEXT NOT NULL, pid TEXT NOT NULL, indicator TEXT NOT NULL)')
            self.db.execute('CREATE INDEX IF NOT EXISTS observations_time ON observations(observed_utc)')
            self.db.execute('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value INTEGER NOT NULL)')
            saved = self.db.execute("SELECT value FROM settings WHERE key='retention_days'").fetchone()
            self.retention_days = retention_days if retention_days is not None else (saved[0] if saved else 7)
            if type(self.retention_days) is not int or not 1 <= self.retention_days <= 90:
                raise ValueError('invalid saved retention setting')
            self.db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES ('retention_days',?)", (self.retention_days,))
            self.prune()
        except Exception:
            self.db.close()
            raise

    @staticmethod
    def _row(row):
        if not isinstance(row, (list, tuple)) or len(row) != len(FIELDS) or any(type(s) is not str or len(s) > 4096 for s in row):
            raise ValueError('invalid observation row')
        stamp = datetime.fromisoformat(row[0])
        if stamp.tzinfo is None or stamp.utcoffset() is None:
            raise ValueError('timezone-aware observation time required')
        return (stamp.astimezone(timezone.utc).isoformat(timespec='seconds'), *row[1:])

    def append(self, rows):
        records = []
        for row in rows:
            if len(records) >= MAX_ROWS:
                raise ValueError('observation batch too large')
            records.append(self._row(row))
        with self.db:
            self.db.executemany('INSERT INTO observations(observed_utc, transport, local_endpoint, remote_endpoint, state, pid, indicator) VALUES(?,?,?,?,?,?,?)', records)
            self._prune(datetime.now(timezone.utc))

    def _prune(self, now):
        cutoff = (now.astimezone(timezone.utc) - timedelta(days=self.retention_days)).isoformat(timespec='seconds')
        self.db.execute('DELETE FROM observations WHERE observed_utc < ?', (cutoff,))
        self.db.execute('DELETE FROM observations WHERE id IN (SELECT id FROM observations ORDER BY id DESC LIMIT -1 OFFSET ?)', (self.max_rows,))

    def prune(self, *, now=None):
        with self.db:
            self._prune(now or datetime.now(timezone.utc))

    def recent(self, limit=2500, search=''):
        if type(limit) is not int or not 1 <= limit <= MAX_ROWS:
            raise ValueError('invalid history query limit')
        self.prune()
        sql = 'SELECT ' + ','.join(FIELDS) + ' FROM observations'
        args = []
        if search:
            search = search.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
            sql += ' WHERE (' + ' OR '.join(f"{field} LIKE ? ESCAPE '\\'" for field in FIELDS) + ')'
            args.extend([f'%{search}%'] * len(FIELDS))
        return list(reversed(self.db.execute(sql + ' ORDER BY id DESC LIMIT ?', (*args, limit)).fetchall()))

    def clear(self):
        with self.db:
            self.db.execute('DELETE FROM observations')
        self.db.execute('VACUUM')

    def close(self):
        self.db.close()


def export_rows(path, rows):
    """Write user-requested JSONL to a new file; never silently overwrite."""
    path = Path(path)
    # Bound and validate before creating output; no spreadsheet formula execution.
    prepared = []
    for row in rows:
        if len(prepared) >= MAX_ROWS:
            raise ValueError('export too large')
        prepared.append(HistoryStore._row(row))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as stream:
            for row in prepared:
                stream.write(json.dumps(dict(zip(FIELDS, row)), ensure_ascii=True) + '\n')
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return len(prepared)
