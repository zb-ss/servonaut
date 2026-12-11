"""Private, durable Storage Box reviews and one-shot submissions."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from time import time
from uuid import uuid4

from servonaut.config.schema import mutation_confirm_ttl_seconds
from servonaut.services.hetzner_recovery_dispositions import (
    PRIOR_ACKNOWLEDGEMENT_WARNING, append_disposition, ensure_dispositions,
)
from servonaut.services.hetzner_recovery_lock import receipt_submission_lock
from servonaut.services.hetzner_storage_box_api import provider_id

_SCHEMA = """CREATE TABLE IF NOT EXISTS box_receipts (
    marker TEXT PRIMARY KEY, scope TEXT NOT NULL, target TEXT NOT NULL, operation TEXT NOT NULL,
    fence TEXT NOT NULL, review TEXT NOT NULL, status TEXT NOT NULL, accepted INTEGER,
    box_id INTEGER, action_id INTEGER, resource_id INTEGER, error TEXT, blocked INTEGER NOT NULL DEFAULT 0,
    prepared_at REAL, expires_at REAL, origin_endpoint TEXT
)"""
_UNRESOLVED = "(status IN ('unknown', 'pending') OR blocked = 1)"
_SETTLED = frozenset({"failed", "success", "not_sent", "observed_absent", "observed_state"})
_MARKER = re.compile(r"[0-9a-f]{32}")
_RECEIPTS = """SELECT box_receipts.*, (SELECT payload FROM operator_dispositions
               WHERE marker = box_receipts.marker) AS operator_disposition FROM box_receipts"""
_RELEASED = "EXISTS (SELECT 1 FROM operator_dispositions WHERE marker = box_receipts.marker)"


class StorageBoxReceiptNotFound(ValueError):
    def __init__(self) -> None:
        super().__init__("No Storage Box receipt matches this project and reviewed target.")


def validate_marker(marker: str | None) -> None:
    if marker is not None and (not isinstance(marker, str) or not _MARKER.fullmatch(marker)):
        raise ValueError("Invalid Storage Box receipt marker.")


class StorageBoxJournal:
    def __init__(self, directory: Path, scope: str, endpoint: str | None = None) -> None:
        self._path = directory / "receipts.sqlite3"
        self._scope = scope
        self._endpoint = endpoint

    @property
    def credential(self) -> str:
        return self._scope

    @contextmanager
    def _connect(self, *, create: bool = False) -> Iterator[sqlite3.Connection | None]:
        try:
            if create:
                self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not self._path.parent.exists():
                yield None
                return
            _private(self._path.parent.lstat(), directory=True)
            flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(self._path, flags | (os.O_CREAT if create else 0), 0o600)
            except FileNotFoundError:
                if create:
                    raise
                yield None
                return
            try:
                _private(os.fstat(fd), directory=False)
            finally:
                os.close(fd)
            with closing(sqlite3.connect(self._path)) as db, db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA synchronous = FULL")
                db.execute("BEGIN IMMEDIATE")
                db.execute(_SCHEMA)
                columns = {column["name"] for column in db.execute("PRAGMA table_info(box_receipts)")}
                for column in ("prepared_at", "expires_at"):
                    if column not in columns:
                        db.execute(f"ALTER TABLE box_receipts ADD COLUMN {column} REAL")
                if "origin_endpoint" not in columns:
                    db.execute("ALTER TABLE box_receipts ADD COLUMN origin_endpoint TEXT")
                ensure_dispositions(db)
                yield db
        except (OSError, sqlite3.Error):
            raise ValueError("Could not use the private Storage Box recovery journal.") from None

    def prepare(self, review: dict) -> dict:
        marker = uuid4().hex
        operation, target = review["operation"], review["target"]
        args = review["arguments"]
        fence = f"name:{target.casefold()}" if operation == "create" else f"box:{args['box_id']}"
        with self._connect(create=True) as db:
            assert db is not None
            self._assert_clear(db, fence, args.get("box_id"))
            if self._prior_disposition(db, fence, args.get("box_id")):
                review = {**review, "prior_disposition": True, "recovery_warning": PRIOR_ACKNOWLEDGEMENT_WARNING}
            now = time()
            db.execute(
                "DELETE FROM box_receipts WHERE status = 'prepared' AND (expires_at IS NULL OR expires_at <= ?)",
                (now,),
            )
            db.execute(
                """INSERT INTO box_receipts (marker, scope, target, operation, fence, review, status, box_id,
                                             prepared_at, expires_at, origin_endpoint)
                   VALUES (?, ?, ?, ?, ?, ?, 'prepared', ?, ?, ?, ?)""",
                (marker, self._scope, target, operation, fence, json.dumps(review), args.get("box_id"),
                 now, now + mutation_confirm_ttl_seconds(), self._endpoint),
            )
        return {**review, "marker": marker}

    def _assert_clear(self, db: sqlite3.Connection, fence: str, box_id: int | None) -> None:
        # A different credential may still belong to the original project.
        if db.execute(
            f"""SELECT 1 FROM box_receipts WHERE (fence = ? OR (box_id = ? AND status != 'failed'))
                AND {_UNRESOLVED} AND NOT {_RELEASED} LIMIT 1""",
            (fence, box_id),
        ).fetchone():
            raise ValueError(
                "An earlier Storage Box action for this target needs reconciliation. "
                "Check its receipt using the original project connection."
            )

    def _prior_disposition(
        self, db: sqlite3.Connection, fence: str, box_id: int | None, *, since: float | None = None,
    ) -> bool:
        return db.execute(
            """SELECT 1 FROM box_receipts JOIN operator_dispositions USING (marker)
               WHERE (fence = ? OR box_id = ? OR json_extract(payload, '$.observed_box_id') = ?)
               AND (? IS NULL OR recorded_at >= ?) LIMIT 1""",
            (fence, box_id, box_id, since, since),
        ).fetchone() is not None

    def find(self, operation: str, target: str, marker: str | None, *, prepared: bool = False) -> sqlite3.Row:
        validate_marker(marker)
        with self._connect() as db:
            if db is not None:
                row = db.execute(
                    f"""{_RECEIPTS} WHERE (scope = ? OR (? = 0 AND ? IS NOT NULL AND EXISTS (
                           SELECT 1 FROM operator_dispositions WHERE marker = box_receipts.marker AND scope = ?)))
                       AND operation = ? AND target = ?
                       AND (? IS NULL OR marker = ?) AND (? OR status != 'prepared')
                       ORDER BY rowid DESC LIMIT 1""",
                    (self._scope, prepared, marker, self._scope, operation, target, marker, marker, prepared),
                ).fetchone()
                if row is not None:
                    self._require_current(row)
                    return row
        raise StorageBoxReceiptNotFound()

    def find_disposed(self, operation: str, target: str, marker: str) -> sqlite3.Row | None:
        """Return an exact history candidate only for separate credential proof."""
        with self._connect() as db:
            if db is None:
                return None
            return db.execute(
                f"""{_RECEIPTS} WHERE marker = ? AND operation = ? AND target = ?
                    AND origin_endpoint = ? AND {_RELEASED}""",
                (marker, operation, target, self._endpoint),
            ).fetchone()

    def claim(self, row: sqlite3.Row) -> bool:
        with self._connect() as db:
            current = self._owned(db, row["marker"])
            if current["status"] != "prepared":
                return False
            self._require_current(current)
            fence, box_id = current["fence"], current["box_id"]
            self._assert_clear(db, fence, box_id)
            if self._prior_disposition(db, fence, box_id, since=current["prepared_at"]):
                raise ValueError("A previous unresolved Storage Box action was acknowledged. Request a fresh review.")
            if bool(json.loads(current["review"]).get("prior_disposition")) != self._prior_disposition(db, fence, box_id):
                raise ValueError("A previous unresolved Storage Box action was acknowledged. Request a fresh review.")
            db.execute("UPDATE box_receipts SET status = 'unknown' WHERE marker = ?", (row["marker"],))
            return True

    @staticmethod
    def _require_current(row: sqlite3.Row) -> None:
        prepared_at, expires_at = row["prepared_at"], row["expires_at"]
        if row["status"] == "prepared" and (
            prepared_at is None or expires_at is None or not prepared_at <= time() < expires_at
        ):
            raise ValueError("The Storage Box confirmation expired. Request a fresh review.")

    def submission_lock(self, row: sqlite3.Row):
        return receipt_submission_lock(self._path.parent, row["marker"])

    def acknowledgement_receipt(self, operation: str, target: str, marker: str) -> sqlite3.Row:
        validate_marker(marker)
        with self._connect() as db:
            return self._acknowledgement_row(db, operation, target, marker)

    def _acknowledgement_row(
        self, db: sqlite3.Connection | None, operation: str, target: str, marker: str,
    ) -> sqlite3.Row:
        row = None if db is None else db.execute(
            f"""{_RECEIPTS} WHERE marker = ? AND target = ? AND operation = ?
                AND (scope = ? OR origin_endpoint = ?) AND status IN ('unknown', 'pending')""",
            (marker, target, operation, self._scope, self._endpoint),
        ).fetchone()
        if row is None or row["operator_disposition"] is not None:
            raise ValueError("No eligible Storage Box receipt could be verified in this project.")
        return row

    def acknowledge(
        self, row: sqlite3.Row, recheck: Callable[[sqlite3.Row, bool], dict], *,
        audit_path: str, verify_current: Callable[[], object],
    ) -> dict:
        disposition = recheck(row, self.has_original_credential(row))
        with self._connect() as db:
            current = self._acknowledgement_row(db, row["operation"], row["target"], row["marker"])
            if dict(current) != dict(row):
                raise ValueError("The Storage Box receipt changed. Request a fresh review.")
            verify_current()
            append_disposition(db, current["marker"], self._scope, disposition, audit_path=audit_path)
            return disposition

    def has_original_credential(self, row: sqlite3.Row) -> bool:
        return self._scope == row["scope"]

    def remember(self, row: sqlite3.Row, result: dict) -> None:
        with self._connect() as db:
            current = self._owned(db, row["marker"])
            if current["status"] == "prepared":
                raise ValueError("The Storage Box request has not been submitted.")
            if current["status"] in _SETTLED and not current["blocked"]:
                return
            if db.execute("SELECT 1 FROM operator_dispositions WHERE marker = ?", (row["marker"],)).fetchone():
                return
            for field in ("box_id", "action_id", "resource_id"):
                identity = result.get(field)
                if identity is not None and current[field] not in (None, provider_id(identity)):
                    raise ValueError("The result conflicts with this Storage Box receipt.")
            db.execute(
                """UPDATE box_receipts SET status = ?, accepted = COALESCE(accepted, ?),
                   box_id = COALESCE(box_id, ?), action_id = COALESCE(action_id, ?),
                   resource_id = COALESCE(resource_id, ?), error = ?, blocked = ?
                   WHERE marker = ? AND scope = ?""",
                (result["status"], result.get("accepted"), result.get("box_id"), result.get("action_id"),
                 result.get("resource_id"), result.get("error"), bool(result.get("blocked")),
                 row["marker"], self._scope),
            )

    def _owned(self, db: sqlite3.Connection | None, marker: str) -> sqlite3.Row:
        row = None if db is None else db.execute(
            "SELECT * FROM box_receipts WHERE marker = ? AND scope = ?", (marker, self._scope),
        ).fetchone()
        if row is None:
            raise StorageBoxReceiptNotFound()
        return row

    def pending(self) -> list[dict]:
        with self._connect() as db:
            if db is None:
                return []
            rows = db.execute(
                f"""{_RECEIPTS} WHERE scope = ? AND {_UNRESOLVED} AND NOT {_RELEASED}
                    ORDER BY rowid DESC""", (self._scope,),
            ).fetchall()
            return [receipt_view(row) for row in rows]


def _private(info: os.stat_result, *, directory: bool) -> None:
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or (os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077)):
        raise ValueError("The Storage Box recovery journal must be private.")


def receipt_view(row: sqlite3.Row) -> dict:
    review = json.loads(row["review"])
    result = {
        **{key: row[key] for key in ("operation", "target", "status", "marker", "box_id", "action_id", "resource_id")},
        "arguments": review["arguments"], "accepted": None if row["accepted"] is None else bool(row["accepted"]),
        "box": None, "error": row["error"],
    }
    if row["blocked"]:
        result["requires_reconciliation"] = True
    if row["operator_disposition"] is not None:
        result["operator_disposition"] = json.loads(row["operator_disposition"])
    if row["status"] == "observed_absent":
        result.update(observed="absent", observed_result="expected_state")
    elif row["status"] == "observed_state":
        result["observed_result"] = "expected_state"
    return result
