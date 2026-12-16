"""Persist one reset claim before sending a traffic-interrupting request."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from secrets import token_bytes
from typing import Callable, Iterator

from servonaut.services.hetzner_recovery_dispositions import (
    append_disposition, ensure_dispositions, read_disposition,
)
from servonaut.services.hetzner_recovery_lock import receipt_submission_lock
from servonaut.services.hetzner_robot_api import RobotError, encode


_UNRESOLVED = (
    "A Robot reset for this server number is unresolved. Verify independently, then open the original "
    "receipt from the Robot workspace or the local reset acknowledgement command."
)
_MISSING = "No reset receipt is available for this Robot server and connection."


@dataclass(frozen=True)
class RobotResetRecord:
    scope: str
    receipt: dict
    review: dict | None
    disposition: dict | None

    @property
    def acknowledgeable(self) -> bool:
        return (
            self.receipt["status"] == "unknown"
            and self.receipt.get("submitted") is not False
            and self.disposition is None
        )

    def view(self) -> dict:
        if self.disposition is None:
            return self.receipt
        return {**self.receipt, "disposition": self.disposition}


class RobotResetJournal:
    """Keep the fence global to the dedicated server number and status private."""

    def __init__(self) -> None:
        self._path = Path.home() / ".servonaut" / "hetzner_robot_resets.sqlite3"

    def _secure_file(self) -> None:
        path = self._path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink():
            raise RobotError("The Robot reset journal must be a private regular file.")
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (
                hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o077)
            ):
                raise RobotError("The Robot reset journal must be a private regular file.")
        finally:
            os.close(fd)

    @contextmanager
    def _open(self) -> Iterator[sqlite3.Connection]:
        try:
            self._secure_file()
            with closing(sqlite3.connect(self._path)) as database, database:
                database.execute(
                    """CREATE TABLE IF NOT EXISTS resets (
                        marker TEXT PRIMARY KEY, server_number INTEGER NOT NULL, scope TEXT NOT NULL,
                        status TEXT NOT NULL, receipt TEXT NOT NULL
                    )""",
                )
                database.execute("CREATE INDEX IF NOT EXISTS reset_target ON resets(server_number, status)")
                database.execute(
                    """CREATE TABLE IF NOT EXISTS reset_reviews (
                        marker TEXT PRIMARY KEY, review TEXT NOT NULL
                    )""",
                )
                ensure_dispositions(database)
                yield database
        except (OSError, sqlite3.Error, TypeError, ValueError) as exc:
            if isinstance(exc, RobotError):
                raise
            raise RobotError("The local Robot reset journal is unavailable.") from None

    def _require_unoccupied(self, database: sqlite3.Connection, number: int, scopes: tuple[str, ...]) -> None:
        row = database.execute(
            f"""SELECT 1 FROM resets AS r
                LEFT JOIN operator_dispositions AS d ON d.marker = r.marker AND d.scope = r.scope
                WHERE r.server_number=? AND r.status='unknown'
                AND (d.marker IS NULL OR r.scope NOT IN ({_parameters(scopes)})) LIMIT 1""",
            (number, *scopes),
        ).fetchone()
        if row is not None:
            raise RobotError(_UNRESOLVED)

    def require_unoccupied(self, number: int, scopes: tuple[str, ...]) -> None:
        with self._open() as database:
            self._require_unoccupied(database, number, scopes)

    @staticmethod
    def _last_acknowledgement(database: sqlite3.Connection, number: int, scopes: tuple[str, ...]) -> float | None:
        rows = database.execute(
            f"""SELECT d.payload FROM operator_dispositions AS d
               JOIN resets AS r ON r.marker = d.marker AND r.scope = d.scope
               WHERE r.server_number=? AND r.scope IN ({_parameters(scopes)})""",
            (number, *scopes),
        ).fetchall()
        return max((json.loads(row[0])["recorded_at"] for row in rows), default=None)

    def has_acknowledgement(self, number: int, scopes: tuple[str, ...]) -> bool:
        with self._open() as database:
            return self._last_acknowledgement(database, number, scopes) is not None

    @contextmanager
    def submission_lock(self, marker: str) -> Iterator[bool]:
        try:
            with receipt_submission_lock(self._path.parent / "hetzner_robot_resets", marker) as held:
                yield held
        except ValueError as exc:
            if isinstance(exc, RobotError):
                raise
            raise RobotError(str(exc)) from None

    def key(self) -> bytes:
        with self._open() as database:
            database.execute("CREATE TABLE IF NOT EXISTS identity (id INTEGER PRIMARY KEY, key BLOB NOT NULL)")
            row = database.execute("SELECT key FROM identity WHERE id=1").fetchone()
            if row is None:
                database.execute("INSERT OR IGNORE INTO identity(id,key) VALUES (1,?)", (token_bytes(32),))
                row = database.execute("SELECT key FROM identity WHERE id=1").fetchone()
            if row is None or not isinstance(row[0], bytes) or len(row[0]) != 32:
                raise RobotError("The local Robot review key is unavailable.")
            return row[0]

    def label_bound_scopes(self, scope_for_label: Callable[[str], str]) -> tuple[str, ...]:
        """Verify aliases for receipts written with the older label-bound login digest."""
        matched = []
        with self._open() as database:
            for scope, saved in database.execute("SELECT scope, receipt FROM resets GROUP BY scope"):
                receipt = json.loads(saved)
                label = receipt.get("account") if isinstance(receipt, dict) else None
                if isinstance(label, str) and scope == scope_for_label(label):
                    matched.append(scope)
        return tuple(matched)

    def claim(self, scopes: tuple[str, ...], initial: dict, reviewed: dict) -> dict | None:
        """Return an existing receipt for a consumed review, or reserve once."""
        scope = scopes[0]
        number, marker = initial["server_number"], initial["marker"]
        with self._open() as database:
            database.execute("BEGIN IMMEDIATE")
            previous = database.execute(
                "SELECT receipt, scope FROM resets WHERE marker=?", (marker,),
            ).fetchone()
            if previous is not None:
                if previous[1] == scope:
                    record = self._record(database, scopes, number, marker)
                    return record.view()
                raise RobotError("This review no longer belongs to the current Robot connection.")
            self._require_unoccupied(database, number, scopes)
            acknowledgement = self._last_acknowledgement(database, number, scopes)
            if acknowledgement is not None and acknowledgement >= reviewed["issued_at"]:
                raise RobotError("An earlier unknown reset was acknowledged after this review. Review the target again.")
            accepted = database.execute(
                "SELECT receipt FROM resets WHERE server_number=? AND status='accepted' ORDER BY rowid DESC LIMIT 1",
                (number,),
            ).fetchone()
            if accepted is not None and json.loads(accepted[0])["accepted_at"] >= reviewed["issued_at"]:
                raise RobotError("Robot accepted a reset after this review. Review the current target again.")
            database.execute(
                "INSERT INTO resets(marker, server_number, scope, status, receipt) VALUES (?, ?, ?, ?, ?)",
                (marker, number, scope, initial["status"], encode(initial)),
            )
            database.execute("INSERT INTO reset_reviews(marker, review) VALUES (?, ?)", (marker, encode(reviewed)))
        return None

    def finish(self, scope: str, receipt: dict) -> None:
        with self._open() as database:
            changed = database.execute(
                "UPDATE resets SET status=?, receipt=? WHERE marker=? AND scope=? AND status='unknown'",
                (receipt["status"], encode(receipt), receipt["marker"], scope),
            ).rowcount
            if changed != 1:
                raise RobotError("The submitted Robot reset receipt could not be persisted.")

    @staticmethod
    def _record_from_row(database: sqlite3.Connection, row: tuple) -> RobotResetRecord:
        marker, scope, receipt, review = row
        return RobotResetRecord(
            scope, json.loads(receipt), json.loads(review) if review is not None else None,
            read_disposition(database, marker, scope),
        )

    def _record(
        self, database: sqlite3.Connection, scopes: tuple[str, ...], number: int, marker: str | None,
    ) -> RobotResetRecord:
        query = f"""SELECT r.marker, r.scope, r.receipt, v.review FROM resets AS r
                   LEFT JOIN reset_reviews AS v ON v.marker = r.marker
                   WHERE r.scope IN ({_parameters(scopes)}) AND r.server_number=?"""
        if marker is not None:
            row = database.execute(query + " AND r.marker=?", (*scopes, number, marker)).fetchone()
        else:
            row = database.execute(query + " ORDER BY r.rowid DESC LIMIT 1", (*scopes, number)).fetchone()
        if row is None:
            raise RobotError(_MISSING)
        return self._record_from_row(database, row)

    def status(self, scopes: tuple[str, ...], number: int, marker: str | None) -> RobotResetRecord:
        with self._open() as database:
            return self._record(database, scopes, number, marker)

    def pending(self, scopes: tuple[str, ...]) -> list[RobotResetRecord]:
        with self._open() as database:
            rows = database.execute(
                f"""SELECT r.marker, r.scope, r.receipt, v.review FROM resets AS r
                   LEFT JOIN reset_reviews AS v ON v.marker = r.marker
                   LEFT JOIN operator_dispositions AS d ON d.marker = r.marker AND d.scope = r.scope
                   WHERE r.scope IN ({_parameters(scopes)}) AND r.status='unknown' AND d.marker IS NULL
                   ORDER BY r.rowid DESC""",
                scopes,
            ).fetchall()
            return [self._record_from_row(database, row) for row in rows]

    def acknowledge(
        self, scopes: tuple[str, ...], original: RobotResetRecord, *,
        audit_path: str, disposition_for_current_review: Callable[[], dict],
    ) -> dict:
        number, marker = original.receipt["server_number"], original.receipt["marker"]
        with self._open() as database:
            database.execute("BEGIN IMMEDIATE")
            current = self._record(database, scopes, number, marker)
            if not current.acknowledgeable or current != original:
                raise RobotError("The Robot acknowledgement changed. Open a fresh review of the original receipt.")
            try:
                disposition = disposition_for_current_review()
                append_disposition(database, marker, current.scope, disposition, audit_path=audit_path)
            except ValueError as exc:
                raise RobotError(str(exc)) from None
        return disposition


def _parameters(scopes: tuple[str, ...]) -> str:
    return ", ".join("?" for _ in scopes)
