"""Durable one-use consent and receipts for a verified provider connection."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import time
import uuid
from collections.abc import Callable
from contextlib import closing
from pathlib import Path

from servonaut.config.schema import mutation_confirm_ttl_seconds

_MARKER = re.compile(r"[a-f0-9]{32}")
_UNRESOLVED = {"unknown", "pending"}


def encode(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


class FloatingIPReceipts:
    def __init__(
        self, scope: str, slot: str, project_slot: str = "", endpoint: str = "", *,
        identity_unverified: bool = False,
    ) -> None:
        self.scope = scope
        self.slot = slot
        self.project_slot = project_slot
        self.endpoint = endpoint
        self.identity_unverified = identity_unverified

    @staticmethod
    def lock_directory() -> Path:
        from servonaut.config.manager import CONFIG_DIR

        return CONFIG_DIR / "hetzner-floating-ip-recovery"

    def _open(self) -> sqlite3.Connection:
        from servonaut.config.manager import CONFIG_DIR

        CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = CONFIG_DIR / "hetzner-floating-ip-receipts.sqlite3"
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            pass
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or (
            os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077)
        ):
            raise ValueError("The Floating IP receipt database must be a private regular file.")
        database = sqlite3.connect(path)
        database.row_factory = sqlite3.Row
        try:
            database.execute("PRAGMA synchronous = FULL")
            database.execute("BEGIN IMMEDIATE")
            database.execute(
                """CREATE TABLE IF NOT EXISTS requests (
                    marker TEXT PRIMARY KEY, scope TEXT NOT NULL, target_key TEXT NOT NULL,
                    slot TEXT NOT NULL, address_id INTEGER, blocks_address INTEGER NOT NULL DEFAULT 0,
                    operation TEXT NOT NULL, target TEXT NOT NULL, issued_at REAL NOT NULL, expires_at REAL,
                    review TEXT NOT NULL, receipt TEXT, claimed_at REAL,
                    unresolved INTEGER NOT NULL DEFAULT 0,
                    allocation_disposition_count INTEGER NOT NULL DEFAULT 0
                )""",
            )
            columns = {row["name"] for row in database.execute("PRAGMA table_info(requests)")}
            if "expires_at" not in columns:
                database.execute("ALTER TABLE requests ADD COLUMN expires_at REAL")
            if "project_slot" not in columns:
                database.execute("ALTER TABLE requests ADD COLUMN project_slot TEXT")
            if "operator_disposition" not in columns:
                database.execute("ALTER TABLE requests ADD COLUMN operator_disposition TEXT")
            if "endpoint" not in columns:
                database.execute("ALTER TABLE requests ADD COLUMN endpoint TEXT")
            if "allocation_disposition_count" not in columns:
                database.execute("ALTER TABLE requests ADD COLUMN allocation_disposition_count INTEGER NOT NULL DEFAULT 0")
            database.commit()
        except BaseException:
            database.close()
            raise
        return database

    def _require_unoccupied(self, database: sqlite3.Connection, operation: str, target_key: str) -> None:
        active = database.execute(
            """SELECT marker,scope FROM requests WHERE unresolved=1
               AND (target_key=? OR (address_id=? AND blocks_address=1))""",
            (target_key, _target_address_id(target_key)),
        )
        for row in active:
            if row["scope"] == self.scope:
                raise ValueError(
                    "An earlier Floating IP submission is unresolved. Check its status in the original project "
                    f"using marker {row['marker']}."
                )
            # Different local labels, UUIDs and tokens do not prove two
            # connections point to distinct provider projects.
            raise ValueError(
                "An earlier Floating IP submission may still be unresolved. Reconcile it using "
                "the original project connection before submitting again."
            )
        if operation != "allocate":
            return
        if self.identity_unverified:
            raise ValueError(
                "The Hetzner project identity could not be verified. Restore the verified identity "
                "before allocating a Floating IP."
            )
        if database.execute(
            """SELECT 1 FROM requests WHERE operation='allocate' AND receipt IS NOT NULL
               AND unresolved=1 AND operator_disposition IS NULL
               AND (scope=? OR (project_slot <> '' AND project_slot=? AND endpoint=?)) LIMIT 1""",
            (self.scope, self.project_slot, self.endpoint),
        ).fetchone() is not None:
            raise ValueError(
                "A Floating IP allocation may still be unresolved for this connection. "
                "Check the original project before allocating again."
            )

    def allocation_disposition_count(self) -> int:
        """Count retained allocation acknowledgements in this credential or project scope."""
        with closing(self._open()) as database:
            return self._allocation_disposition_count(database)

    def _allocation_disposition_count(self, database: sqlite3.Connection) -> int:
        return database.execute(
            """SELECT COUNT(*) FROM requests WHERE operation='allocate' AND operator_disposition IS NOT NULL
               AND (scope=? OR (project_slot <> '' AND project_slot=? AND endpoint=?))""",
            (self.scope, self.project_slot, self.endpoint),
        ).fetchone()[0]

    def _check_allocation_disposition_count(
        self, database: sqlite3.Connection, operation: str, expected: int,
    ) -> None:
        if operation == "allocate" and self._allocation_disposition_count(database) != expected:
            raise ValueError("This Floating IP confirmation expired. Request a fresh preview.")

    def issue(self, review: dict, target_key: str, *, allocation_disposition_count: int = 0) -> dict:
        marker = uuid.uuid4().hex
        saved = {**review, "marker": marker}
        now = time.time()
        with closing(self._open()) as database, database:
            database.execute("BEGIN IMMEDIATE")
            self._require_unoccupied(database, review["operation"], target_key)
            self._check_allocation_disposition_count(database, review["operation"], allocation_disposition_count)
            if allocation_disposition_count and database.execute(
                """SELECT 1 FROM requests WHERE operation='allocate' AND scope=?
                   AND operator_disposition IS NOT NULL LIMIT 1""",
                (self.scope,),
            ).fetchone():
                saved["earlier_allocation_uncertain"] = True
            database.execute(
                "DELETE FROM requests WHERE receipt IS NULL AND (expires_at IS NULL OR expires_at <= ?)",
                (now,),
            )
            database.execute(
                """INSERT INTO requests(marker,scope,target_key,slot,operation,target,issued_at,expires_at,review,
                                        project_slot,endpoint,allocation_disposition_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (marker, self.scope, target_key, self.slot, review["operation"], review["target"], now,
                 now + mutation_confirm_ttl_seconds(), encode(saved), self.project_slot, self.endpoint,
                 allocation_disposition_count),
            )
        return saved

    def read(self, operation: str, target: str, marker: str | None = None) -> sqlite3.Row:
        if marker is not None and (not isinstance(marker, str) or not _MARKER.fullmatch(marker)):
            raise ValueError("Use the recovery marker from the original preview or receipt.")
        with closing(self._open()) as database:
            statement = "SELECT * FROM requests WHERE scope=? AND operation=? AND target=?"
            params = (self.scope, operation, target)
            if marker is not None:
                row = database.execute(statement + " AND marker=?", (*params, marker)).fetchone()
            else:
                row = database.execute(
                    statement + " AND receipt IS NOT NULL ORDER BY issued_at DESC LIMIT 1", params,
                ).fetchone()
        if row is None:
            raise ValueError("No matching Floating IP submission in this project on this device.")
        return row

    def claim(self, row: sqlite3.Row, initial: dict) -> bool:
        with closing(self._open()) as database, database:
            database.execute("BEGIN IMMEDIATE")
            current = database.execute(
                "SELECT * FROM requests WHERE marker=? AND scope=?", (row["marker"], self.scope),
            ).fetchone()
            now = time.time()
            if current is None or (
                current["receipt"] is None
                and (current["expires_at"] is None or not current["issued_at"] <= now < current["expires_at"])
            ):
                raise ValueError("This Floating IP confirmation expired. Request a fresh preview.")
            if current["receipt"] is not None:
                return False
            self._require_unoccupied(database, current["operation"], current["target_key"])
            self._check_allocation_disposition_count(
                database, current["operation"], current["allocation_disposition_count"],
            )
            dispositions = database.execute(
                """SELECT operator_disposition FROM requests
                   WHERE (target_key=? OR address_id=?) AND operator_disposition IS NOT NULL""",
                (row["target_key"], _target_address_id(row["target_key"])),
            )
            if any(json.loads(item[0])["recorded_at"] >= current["issued_at"] for item in dispositions):
                raise ValueError("This Floating IP confirmation expired. Request a fresh preview.")
            newer = database.execute(
                """SELECT 1 FROM requests WHERE (target_key=? OR address_id=?) AND claimed_at >= ?
                   AND (scope=? OR slot=?) LIMIT 1""",
                (row["target_key"], _target_address_id(row["target_key"]), current["issued_at"], self.scope, self.slot),
            ).fetchone()
            if newer:
                raise ValueError("Another Floating IP action was submitted after this review. Request a fresh preview.")
            database.execute(
                """UPDATE requests SET receipt=?, claimed_at=?, address_id=?, blocks_address=1,
                   unresolved=1 WHERE marker=?""",
                (encode(initial), now, _target_address_id(row["target_key"]), row["marker"]),
            )
        return True

    def update(self, receipt: dict, *, previous: str | None = None) -> dict:
        with closing(self._open()) as database, database:
            blocks_address = receipt["status"] in _UNRESOLVED
            held = blocks_address or receipt.get("allocation_retained") is True
            args = (encode(receipt), int(held), int(blocks_address),
                    receipt.get("floating_ip_id"), receipt["marker"], self.scope)
            sql = """UPDATE requests SET receipt=?, unresolved=?, blocks_address=?,
                     address_id=COALESCE(?,address_id) WHERE marker=? AND scope=?"""
            if previous is not None:
                sql += " AND receipt=?"
                args += (previous,)
            changed = database.execute(sql, args).rowcount
        if changed:
            return receipt
        return json.loads(self.read(receipt["operation"], receipt["target"], receipt["marker"])["receipt"])

    def pending(self, verify_rotated: Callable[[dict, dict], bool] | None = None) -> list[dict]:
        with closing(self._open()) as database:
            rows = database.execute(
                """SELECT target_key, receipt, scope, review FROM requests
                    WHERE receipt IS NOT NULL AND operator_disposition IS NULL
                    AND (scope=? OR (unresolved=1 AND project_slot <> '' AND project_slot=? AND endpoint=?))
                    ORDER BY issued_at DESC""",
                (self.scope, self.project_slot, self.endpoint),
            ).fetchall()
        pending, superseded = [], set()
        for row in rows:
            result = json.loads(row["receipt"])
            if row["scope"] != self.scope and (
                verify_rotated is None or not verify_rotated(json.loads(row["review"]), result)
            ):
                continue
            key = row["target_key"]
            status, operation = result["status"], result["operation"]
            if status in _UNRESOLVED or result.get("allocation_retained") is True:
                pending.append(result)
                if operation in {"assign", "release"}:
                    superseded.add(key)
            elif status == "partial" and operation == "move" and key not in superseded:
                pending.append(result)
                superseded.add(key)
            elif status in {"success", "reconciled"} and operation in {"assign", "release"}:
                superseded.add(key)
        return pending

    def verified_project_candidate(
        self, operation: str, target: str, marker: str, *, unresolved: bool = True,
    ) -> sqlite3.Row:
        if not isinstance(marker, str) or not _MARKER.fullmatch(marker):
            raise ValueError("No matching unresolved Floating IP submission in this project on this device.")
        candidates = "AND unresolved=1 AND operator_disposition IS NULL" if unresolved else ""
        with closing(self._open()) as database:
            row = database.execute(
                f"""SELECT * FROM requests WHERE marker=? AND operation=? AND target=? AND receipt IS NOT NULL
                   AND (scope=? OR (project_slot <> '' AND project_slot=? AND endpoint=?)) {candidates}""",
                (marker, operation, target, self.scope, self.project_slot, self.endpoint),
            ).fetchone()
        if row is None:
            raise ValueError("No matching unresolved Floating IP submission in this project on this device.")
        return row

    def acknowledge(
        self, row: sqlite3.Row, disposition: dict, audit: Callable[[dict], None], *, observed_id: int | None,
    ) -> None:
        """Retire the precise local claim while preserving its provider evidence."""
        with closing(self._open()) as database, database:
            database.execute("BEGIN IMMEDIATE")
            updated = database.execute(
                """UPDATE requests SET operator_disposition=?, unresolved=0, blocks_address=0,
                   address_id=COALESCE(?,address_id) WHERE marker=? AND scope=? AND receipt=? AND unresolved=1 AND operator_disposition IS NULL""",
                (encode(disposition), observed_id, row["marker"], row["scope"], row["receipt"]),
            ).rowcount
            if updated != 1:
                raise ValueError("The Floating IP receipt changed. Request a fresh acknowledgement review.")
            audit(disposition)


def _target_address_id(target_key: str) -> int | None:
    kind, _, target = target_key.partition("/")
    return int(target) if kind == "address" and target.isdecimal() else None
