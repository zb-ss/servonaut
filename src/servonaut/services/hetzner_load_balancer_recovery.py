"""Durable, connection-scoped reviews and receipts for Load Balancer writes."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
from collections.abc import Callable
from contextlib import closing, contextmanager
from pathlib import Path
from time import time
from typing import Any, Iterator
from uuid import uuid4

from servonaut.config.schema import mutation_confirm_ttl_seconds
from servonaut.services.hetzner_recovery_dispositions import append_disposition, ensure_dispositions, read_disposition
from servonaut.services.hetzner_recovery_lock import receipt_submission_lock

_MARKER = re.compile(r"[0-9a-f]{32}")
_UNVERIFIED = "No Load Balancer receipt matches the supplied target and project connection."
_UNRESOLVED = "An earlier Load Balancer change is unresolved. Check status with its original project connection."
_REPEAT_CREATE_WARNING = (
    "The earlier Load Balancer creation may already have happened and be billed. "
    "Check the project for an existing Load Balancer before approving another paid creation."
)
_REPEAT_CHANGE_WARNING = (
    "The earlier Load Balancer change may have happened. Verify the resource before approving another change."
)
_SCHEMA = """
CREATE TABLE IF NOT EXISTS receipts (
    marker TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    project_key TEXT,
    operation TEXT NOT NULL,
    target TEXT NOT NULL,
    lock_key TEXT NOT NULL,
    prepared_at REAL NOT NULL,
    expires_at REAL,
    review TEXT NOT NULL,
    result TEXT,
    reserved INTEGER NOT NULL DEFAULT 0,
    load_balancer_id INTEGER
)
"""


def validate_marker(marker: str | None) -> None:
    if marker is not None and (not isinstance(marker, str) or not _MARKER.fullmatch(marker)):
        raise ValueError("Supply a valid Load Balancer recovery marker.")


def receipt_key(operation: str, target: str) -> str:
    return f"name:{target.casefold()}" if operation == "create" else f"id:{target}"


def _encode(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)


class LoadBalancerJournal:
    def __init__(self, directory: Path, scope: str, *, project_key: str | None = None) -> None:
        self._path = directory / "receipts.sqlite3"
        self._scope = scope
        self._project_key = project_key

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        try:
            self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            permissions = self._path.parent.lstat()
            if not stat.S_ISDIR(permissions.st_mode):
                raise ValueError("The Load Balancer recovery directory is unavailable.")
            self._require_private(permissions)
            fd = os.open(self._path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                permissions = os.fstat(fd)
                if not stat.S_ISREG(permissions.st_mode):
                    raise ValueError("The Load Balancer recovery journal is unavailable.")
                self._require_private(permissions)
            finally:
                os.close(fd)
            with closing(sqlite3.connect(self._path)) as db, db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA synchronous = FULL")
                db.execute("BEGIN IMMEDIATE")
                db.execute(_SCHEMA)
                ensure_dispositions(db)
                columns = {column["name"] for column in db.execute("PRAGMA table_info(receipts)")}
                if "expires_at" not in columns:
                    db.execute("ALTER TABLE receipts ADD COLUMN expires_at REAL")
                if "project_key" not in columns:
                    db.execute("ALTER TABLE receipts ADD COLUMN project_key TEXT")
                if self._project_key is not None:
                    # Older rows can acquire a project key through their original connection.
                    db.execute(
                        "UPDATE receipts SET project_key=? WHERE scope=? AND project_key IS NULL",
                        (self._project_key, self._scope),
                    )
                db.execute(
                    """DELETE FROM receipts WHERE result IS NULL AND reserved = 0
                       AND (expires_at IS NULL OR expires_at <= ?)""",
                    (time(),),
                )
                yield db
        except (OSError, sqlite3.Error):
            raise ValueError("Could not access the local Load Balancer recovery journal.") from None

    @staticmethod
    def _require_private(info: os.stat_result) -> None:
        if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise ValueError("The Load Balancer recovery journal requires owner-only access.")

    def prepare(self, review: dict[str, Any]) -> dict[str, Any]:
        marker = uuid4().hex
        review = {**review, "marker": marker}
        operation, target = review["operation"], review["target"]
        key = receipt_key(operation, target)
        resource_id = review["arguments"].get("load_balancer_id")
        with self._connect() as db:
            self._require_available(db, key, resource_id)
            review = self._repeat_warning(db, review)
            now = time()
            db.execute(
                """INSERT INTO receipts
                   (marker, scope, project_key, operation, target, lock_key, prepared_at, expires_at, review,
                    load_balancer_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (marker, self._scope, self._project_key, operation, target, key, now,
                 now + mutation_confirm_ttl_seconds(), _encode(review), resource_id),
            )
        return review

    def repeat_warning(self, review: dict) -> dict:
        with self._connect() as db:
            return self._repeat_warning(db, review)

    def _repeat_warning(self, db: sqlite3.Connection, review: dict) -> dict:
        operation, target = review["operation"], review["target"]
        found = db.execute("""SELECT 1 FROM receipts r JOIN operator_dispositions d
            ON d.marker=r.marker AND d.scope=r.scope
            WHERE r.operation=? AND r.lock_key=?
                AND (r.scope=? OR (r.operation='create' AND r.project_key=?)) LIMIT 1""",
            (operation, receipt_key(operation, target), self._scope, self._project_key),
        ).fetchone()
        if found is None:
            return review
        if operation == "create":
            _require_repeat_quote(review.get("price"))
            return {**review, "repeat_warning": _REPEAT_CREATE_WARNING}
        return {**review, "repeat_warning": _REPEAT_CHANGE_WARNING}

    def reviewed(self, marker: str, operation: str, target: str) -> tuple[dict, dict | None]:
        with self._connect() as db:
            row = self._row(db, marker, operation, target, confirming=True)
            if row["result"] is None:
                self._require_current(row)
            return json.loads(row["review"]), self._result(db, row)

    def claim(self, review: dict, initial: dict) -> tuple[dict, bool]:
        with self._connect() as db:
            row = self._row(db, review["marker"], review["operation"], review["target"], confirming=True)
            if row["review"] != _encode(review):
                raise ValueError("The Load Balancer confirmation does not match the saved review.")
            if row["result"] is not None:
                return self._result(db, row), False
            self._require_current(row)
            self._require_available(db, row["lock_key"], row["load_balancer_id"])
            if self._repeat_warning(db, review) != review:
                raise ValueError("The repeat approval changed. Request a fresh Load Balancer review.")
            db.execute("UPDATE receipts SET result = ?, reserved = 1 WHERE marker = ?", (_encode(initial), row["marker"]))
            # Another reviewer can have read the old state before this claim.
            # That review stays expired after this submission releases its reservation.
            db.execute(
                """UPDATE receipts SET expires_at = 0 WHERE result IS NULL
                   AND (lock_key = ? OR load_balancer_id = ?)""",
                (row["lock_key"], row["load_balancer_id"]),
            )
            return initial, True

    def find(self, operation: str, target: str, marker: str | None) -> tuple[dict, dict]:
        with self._connect() as db:
            if marker is not None:
                row = self._row(db, marker, operation, target)
            else:
                rows = db.execute(
                    """SELECT * FROM receipts WHERE scope = ? AND operation = ?
                       AND target = ? AND result IS NOT NULL ORDER BY reserved DESC, rowid DESC LIMIT 2""",
                    (self._scope, operation, target),
                ).fetchall()
                if not rows:
                    raise ValueError(_UNVERIFIED)
                row = rows[0]
                if len(rows) > 1 and row["reserved"] == rows[1]["reserved"]:
                    raise ValueError("Multiple Load Balancer receipts match. Supply the request marker.")
            result = self._result(db, row)
            if result is None:
                raise ValueError("This Load Balancer review has not been submitted.")
            return json.loads(row["review"]), result

    def pending(self) -> list[dict]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT result FROM receipts WHERE scope = ? AND reserved = 1 ORDER BY rowid DESC",
                (self._scope,),
            )
            return [json.loads(row["result"]) for row in rows]

    def store(self, previous: dict, result: dict, *, from_submission: bool = False) -> dict:
        with self._connect() as db:
            row = self._row(db, previous["marker"], previous["operation"], previous["target"])
            current = self._result(db, row)
            if current is None:
                raise ValueError("This Load Balancer review has not been submitted.")
            if "operator_disposition" in current:
                return current
            if row["result"] != _encode(previous):
                if not from_submission or current["status"] not in {"pending", "unknown"}:
                    return current
            self._require_submission_evidence(current, result, from_submission=from_submission)
            reserved = result["status"] in {"pending", "unknown"} or result.get("requires_reconciliation") is True
            db.execute(
                "UPDATE receipts SET result = ?, reserved = ?, load_balancer_id = ? WHERE marker = ?",
                (_encode(result), int(reserved), result["load_balancer_id"], row["marker"]),
            )
        return result

    @staticmethod
    def _require_submission_evidence(previous: dict, result: dict, *, from_submission: bool) -> None:
        for field in ("accepted", "action_id", "load_balancer_id"):
            value = result[field]
            if field != "accepted" and value is not None and (type(value) is not int or value <= 0):
                raise ValueError("Hetzner returned an invalid Load Balancer receipt ID.")
            if value != previous[field] and (previous[field] is not None or not from_submission):
                raise ValueError("The result conflicts with the original Load Balancer submission evidence.")
        if result["status"] == "success" and (
            result["accepted"] is not True or result["load_balancer_id"] is None
            or (result["operation"] != "delete" and result["action_status"] != "success")
        ):
            raise ValueError("Hetzner did not confirm completion of this Load Balancer submission.")

    def _row(
        self, db: sqlite3.Connection, marker: str, operation: str, target: str, *, confirming: bool = False,
    ) -> sqlite3.Row:
        row = db.execute(
            "SELECT * FROM receipts WHERE marker = ? AND scope = ? AND operation = ? AND target = ?",
            (marker, self._scope, operation, target),
        ).fetchone()
        if row is None:
            if confirming:
                raise ValueError(
                    "The Load Balancer confirmation expired or does not match this project. Request a fresh review."
                )
            raise ValueError(_UNVERIFIED)
        return row

    def _result(self, db: sqlite3.Connection, row: sqlite3.Row) -> dict | None:
        if row["result"] is None:
            return None
        result = json.loads(row["result"])
        disposition = read_disposition(db, row["marker"], self._scope)
        return {**result, "operator_disposition": disposition} if disposition is not None else result

    def submission_lock(self, marker: str):
        return receipt_submission_lock(self._path.parent, marker)

    def _pending_record(self, db: sqlite3.Connection, marker: str) -> tuple[dict, dict]:
        row = db.execute(
            "SELECT review, result FROM receipts WHERE marker = ? AND scope = ? AND reserved = 1",
            (marker, self._scope),
        ).fetchone()
        if row is None:
            raise ValueError(_UNVERIFIED)
        return json.loads(row["review"]), json.loads(row["result"])

    def pending_record(self, marker: str) -> tuple[dict, dict]:
        with self._connect() as db:
            return self._pending_record(db, marker)

    def acknowledge(self, marker: str, build: Callable[[dict, dict], dict], *, audit_path: str) -> dict:
        with self._connect() as db:
            review, receipt = self._pending_record(db, marker)
            disposition = build(review, receipt)
            append_disposition(db, marker, self._scope, disposition, audit_path=audit_path)
            db.execute("UPDATE receipts SET reserved = 0 WHERE marker = ? AND scope = ?", (marker, self._scope))
        return {**receipt, "operator_disposition": disposition}

    @staticmethod
    def _require_available(db: sqlite3.Connection, key: str, resource_id: int | None) -> None:
        if db.execute(
            "SELECT 1 FROM receipts WHERE reserved = 1 AND (lock_key = ? OR load_balancer_id = ?)",
            (key, resource_id),
        ).fetchone() is not None:
            raise ValueError(_UNRESOLVED)

    @staticmethod
    def _require_current(row: sqlite3.Row) -> None:
        if row["expires_at"] is None or not row["prepared_at"] <= time() < row["expires_at"]:
            raise ValueError("The Load Balancer confirmation expired. Request a fresh review.")


def _require_repeat_quote(price: object) -> None:
    fields = ("currency", "monthly_price_gross", "hourly_price_gross")
    if not isinstance(price, dict) or any(not isinstance(price.get(field), str) or not price[field] for field in fields):
        raise ValueError("A current hourly and monthly quote is required before repeating a Load Balancer creation.")
