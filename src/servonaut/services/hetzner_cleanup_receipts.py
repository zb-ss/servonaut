"""Private creation receipts and reviewed cleanup progress."""

from __future__ import annotations

import hmac
import json
import os
import sqlite3
import stat
import time
from contextlib import closing, contextmanager

_SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    project TEXT NOT NULL, credential TEXT NOT NULL, server_id INTEGER NOT NULL,
    marker TEXT NOT NULL, created TEXT NOT NULL,
    PRIMARY KEY (project, credential, server_id)
);
CREATE TABLE IF NOT EXISTS plans (
    id TEXT PRIMARY KEY, project TEXT NOT NULL, credential TEXT NOT NULL,
    signature TEXT NOT NULL, expires REAL NOT NULL, skipped TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS members (
    plan_id TEXT NOT NULL REFERENCES plans(id), server_id INTEGER NOT NULL,
    name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'ready', reason TEXT NOT NULL DEFAULT '',
    action_id INTEGER,
    PRIMARY KEY (plan_id, server_id)
);
"""


class CleanupReceiptError(Exception):
    """A cleanup receipt or review cannot be verified."""


class CleanupReceipts:
    def __init__(self, directory, project, credential):
        self._path = directory / 'receipts.sqlite3'
        self._project = project
        self._credential = credential

    @staticmethod
    def _private(info, expected_type):
        if not expected_type(info.st_mode) or (
            os.name == 'posix' and (info.st_uid != os.geteuid() or info.st_mode & 0o077)
        ):
            raise CleanupReceiptError('The cleanup journal requires owner-only access.')

    @contextmanager
    def _transaction(self, *, create=False, read_only=False):
        try:
            if create:
                self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                self._private(self._path.parent.lstat(), stat.S_ISDIR)
                flags = (os.O_RDONLY if read_only else os.O_RDWR) | getattr(os, 'O_NOFOLLOW', 0)
                fd = os.open(self._path, flags | (os.O_CREAT if create else 0), 0o600)
            except FileNotFoundError:
                if create:
                    raise
                yield None
                return
            try:
                self._private(os.fstat(fd), stat.S_ISREG)
            finally:
                os.close(fd)
            uri = self._path.absolute().as_uri()
            with closing(sqlite3.connect(uri + ('?mode=ro' if read_only else '?mode=rw'), uri=True)) as db, db:
                db.row_factory = sqlite3.Row
                if read_only:
                    db.execute('BEGIN')
                else:
                    db.execute('PRAGMA synchronous = FULL')
                    db.executescript(_SCHEMA)
                    db.execute('BEGIN IMMEDIATE')
                yield db
        except (OSError, OverflowError, sqlite3.Error):
            raise CleanupReceiptError('Could not access the local cleanup journal.') from None

    def remember_server(self, server_id, marker, created):
        with self._transaction(create=True) as db:
            db.execute('INSERT INTO servers VALUES (?, ?, ?, ?, ?)', (
                self._project, self._credential, server_id, marker, created,
            ))

    def servers(self):
        with self._transaction(read_only=True) as db:
            if db is None:
                return {}
            return {row['server_id']: (row['marker'], row['created']) for row in db.execute(
                'SELECT server_id, marker, created FROM servers WHERE project = ? AND credential = ?',
                (self._project, self._credential),
            )}

    def save_plan(self, plan_id, expires, signature, candidates, skipped):
        with self._transaction(create=True) as db:
            db.execute('INSERT INTO plans VALUES (?, ?, ?, ?, ?, ?)', (
                plan_id, self._project, self._credential, signature, expires, json.dumps(skipped),
            ))
            db.executemany(
                'INSERT INTO members (plan_id, server_id, name) VALUES (?, ?, ?)',
                [(plan_id, item['id'], item['name']) for item in candidates],
            )

    def _plan(self, db, plan_id):
        row = db.execute(
            'SELECT * FROM plans WHERE id = ? AND project = ? AND credential = ?',
            (plan_id, self._project, self._credential),
        ).fetchone() if db is not None else None
        if row is None:
            raise CleanupReceiptError('Cleanup review is unavailable in the selected project and credential.')
        return row

    def get_plan(self, plan_id):
        with self._transaction(read_only=True) as db:
            row = self._plan(db, plan_id)
            members = db.execute(
                'SELECT server_id AS id, name, status, reason, action_id FROM members '
                'WHERE plan_id = ? ORDER BY server_id',
                (plan_id,),
            )
            return {
                'plan_id': plan_id, 'expires_at': row['expires'], 'skipped': json.loads(row['skipped']),
                'results': [dict(member) for member in members],
            }

    def replace_confirmation(self, plan_id, expires, signature):
        with self._transaction() as db:
            self._plan(db, plan_id)
            db.execute('UPDATE plans SET signature = ?, expires = ? WHERE id = ?', (signature, expires, plan_id))

    def consume_confirmation(self, plan_id, signature):
        with self._transaction() as db:
            row = self._plan(db, plan_id)
            if not row['signature'] or row['expires'] <= time.time() or not hmac.compare_digest(
                row['signature'], signature,
            ):
                raise CleanupReceiptError('Cleanup confirmation is invalid, expired, or already used. Review again.')
            db.execute("UPDATE plans SET signature = '' WHERE id = ?", (plan_id,))
            return row['expires']

    def pending_server_ids(self):
        with self._transaction(read_only=True) as db:
            if db is None:
                return set()
            return {row['server_id'] for row in db.execute(
                """
                SELECT members.server_id FROM members JOIN plans ON members.plan_id = plans.id
                WHERE members.status = 'unknown' AND plans.project = ? AND plans.credential = ?
                """, (self._project, self._credential),
            )}

    def claim(self, plan_id, server_id, expires):
        with self._transaction() as db:
            self._plan(db, plan_id)
            if expires <= time.time():
                raise CleanupReceiptError('Cleanup confirmation expired. Review the remaining servers to resume.')
            blocked = db.execute("""
                SELECT 1 FROM members JOIN plans ON members.plan_id = plans.id
                WHERE members.server_id = ? AND members.status = 'unknown'
                    AND plans.project = ? AND plans.credential = ?
            """, (server_id, self._project, self._credential)).fetchone()
            if blocked:
                return False
            return bool(db.execute("""
                UPDATE members SET status = 'unknown', reason = 'deletion_unverified'
                WHERE plan_id = ? AND server_id = ? AND status = 'ready'
            """, (plan_id, server_id)).rowcount)

    def record(self, plan_id, server_id, previous, status, reason, *, action_id=None):
        with self._transaction() as db:
            self._plan(db, plan_id)
            return bool(db.execute(
                'UPDATE members SET status = ?, reason = ?, action_id = COALESCE(?, action_id) '
                'WHERE plan_id = ? AND server_id = ? AND status = ?',
                (status, reason, action_id, plan_id, server_id, previous),
            ).rowcount)
