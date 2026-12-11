"""Fence unresolved firewall deletions across local Servonaut processes."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from collections.abc import Callable
from contextlib import closing, contextmanager
from hashlib import sha256
from pathlib import Path
from typing import ContextManager, Iterator

from servonaut.services.hetzner_recovery_lock import receipt_submission_lock


_UNRESOLVED = "An earlier firewall deletion is unresolved. Check its status with the original project connection."


def firewall_delete_lock(marker: str) -> ContextManager[bool]:
    # A legacy journal may hold a marker from before UUID validation.
    key = sha256(marker.encode()).hexdigest()[:32]
    return receipt_submission_lock(Path.home() / ".servonaut" / "hetzner-firewall-recovery", key)


@contextmanager
def _database() -> Iterator[sqlite3.Connection]:
    path = Path.home() / ".servonaut" / "hetzner-firewall-deletes.sqlite3"
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink():
            raise ValueError("The firewall delete journal must be a private regular file.")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (
                hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o077)
            ):
                raise ValueError("The firewall delete journal must be a private regular file.")
        finally:
            os.close(fd)
        with closing(sqlite3.connect(path)) as database:
            _initialize(database)
            with database:
                yield database
    except (OSError, sqlite3.Error):
        raise ValueError("The local firewall deletion journal is unavailable.") from None


def _initialize(database: sqlite3.Connection) -> None:
    database.execute(
        """CREATE TABLE IF NOT EXISTS deletions (
            endpoint TEXT NOT NULL, firewall_id INTEGER NOT NULL, marker TEXT NOT NULL,
            receipt TEXT, project_slot TEXT, PRIMARY KEY (endpoint, firewall_id)
        )""",
    )
    database.execute(
        """CREATE TABLE IF NOT EXISTS resolved_deletions (
            endpoint TEXT NOT NULL, firewall_id INTEGER NOT NULL, marker TEXT NOT NULL,
            receipt TEXT NOT NULL, disposition TEXT, project_slot TEXT, PRIMARY KEY (endpoint, firewall_id, marker)
        )""",
    )
    active = "deletions"
    resolved = "resolved_deletions"
    if {"receipt", "project_slot"} <= _columns(database, active) and "project_slot" in _columns(database, resolved):
        return
    with database:
        database.execute("BEGIN IMMEDIATE")
        columns = _columns(database, active)
        if "receipt" not in columns:
            database.execute("ALTER TABLE deletions ADD COLUMN receipt TEXT")
        if "project_slot" not in columns:
            database.execute("ALTER TABLE deletions ADD COLUMN project_slot TEXT")
        if "project_slot" not in _columns(database, resolved):
            database.execute("ALTER TABLE resolved_deletions ADD COLUMN project_slot TEXT")


def _columns(database: sqlite3.Connection, table: str) -> set[str]:
    return {column[1] for column in database.execute(f"PRAGMA table_info({table})")}


def check_firewall_delete(endpoint: str, firewall_id: int) -> None:
    with _database() as database:
        if database.execute(
            "SELECT 1 FROM deletions WHERE endpoint=? AND firewall_id=?", (endpoint, firewall_id),
        ).fetchone() is not None:
            raise ValueError(_UNRESOLVED)


def claim_firewall_delete(endpoint: str, firewall_id: int, marker: str, receipt: dict, project_slot: str | None) -> None:
    with _database() as database:
        inserted = database.execute(
            "INSERT OR IGNORE INTO deletions (endpoint, firewall_id, marker, receipt, project_slot) VALUES (?, ?, ?, ?, ?)",
            (endpoint, firewall_id, marker, json.dumps(receipt), project_slot),
        ).rowcount
        if inserted != 1:
            raise ValueError(_UNRESOLVED)


def load_firewall_delete(endpoint: str, firewall_id: int, *, marker: str | None = None) -> dict | None:
    candidate = firewall_delete_candidate(endpoint, firewall_id, marker, include_resolved=True)
    return candidate[0] if candidate is not None else None


def firewall_delete_candidate(
    endpoint: str, firewall_id: int, marker: str | None, *, include_resolved: bool = False,
) -> tuple[dict, str | None] | None:
    with _database() as database:
        statement = "SELECT marker, receipt, project_slot FROM deletions WHERE endpoint=? AND firewall_id=?"
        args = (endpoint, firewall_id)
        if marker is not None:
            statement += " AND marker=?"
            args += (marker,)
            if include_resolved:
                statement += """ UNION ALL SELECT marker, receipt, project_slot FROM resolved_deletions
                                 WHERE endpoint=? AND firewall_id=? AND marker=?"""
                args += (endpoint, firewall_id, marker)
        row = database.execute(statement, args).fetchone()
    if row is None or row[1] is None:
        return None
    try:
        receipt = json.loads(row[1])
    except (TypeError, ValueError):
        return None
    if not isinstance(receipt, dict) or receipt.get("delete_claim") != row[0]:
        return None
    return receipt, row[2]


def firewall_disposition(endpoint: str, firewall_id: int, marker: str) -> dict | None:
    with _database() as database:
        row = database.execute(
            """SELECT disposition FROM resolved_deletions WHERE endpoint=? AND firewall_id=? AND marker=?
               AND disposition IS NOT NULL""",
            (endpoint, firewall_id, marker),
        ).fetchone()
    return json.loads(row[0]) if row else None


def acknowledge_firewall_receipt(
    endpoint: str, firewall_id: int, marker: str, receipt: dict,
    disposition: dict, audit: Callable[[dict], None], *, delete: bool,
) -> None:
    with _database() as database:
        database.execute("BEGIN IMMEDIATE")
        key = (endpoint, firewall_id, marker)
        if delete:
            row = database.execute(
                "SELECT project_slot FROM deletions WHERE endpoint=? AND firewall_id=? AND marker=? AND receipt=?",
                (*key, json.dumps(receipt)),
            ).fetchone()
            if row is None:
                raise ValueError("The firewall receipt changed. Request a fresh acknowledgement review.")
            database.execute("DELETE FROM deletions WHERE endpoint=? AND firewall_id=? AND marker=?", key)
        if database.execute(
            """INSERT OR IGNORE INTO resolved_deletions(endpoint, firewall_id, marker, receipt, disposition, project_slot)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (*key, json.dumps(receipt), json.dumps(disposition), row[0] if delete else None),
        ).rowcount != 1:
            raise ValueError("The firewall receipt already has a recorded outcome.")
        audit(disposition)


def checkpoint_firewall_delete(
    endpoint: str, firewall_id: int, marker: str, receipt: dict, *, terminal: bool,
) -> None:
    """Persist evidence and retire only the matching terminal claim."""
    with _database() as database:
        key = (endpoint, firewall_id, marker)
        updated = database.execute(
            "UPDATE deletions SET receipt=? WHERE endpoint=? AND firewall_id=? AND marker=?",
            (json.dumps(receipt), *key),
        ).rowcount
        if terminal and updated:
            database.execute(
                """INSERT INTO resolved_deletions(endpoint, firewall_id, marker, receipt, project_slot)
                SELECT endpoint, firewall_id, marker, receipt, project_slot FROM deletions
                WHERE endpoint=? AND firewall_id=? AND marker=?""",
                key,
            )
            database.execute("DELETE FROM deletions WHERE endpoint=? AND firewall_id=? AND marker=?", key)
