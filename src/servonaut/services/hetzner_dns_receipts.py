"""Credential-private DNS receipts and durable exclusion by provider zone."""
from __future__ import annotations

import json
import os
import sqlite3
import stat
from collections.abc import Callable
from contextlib import closing
from time import time

from servonaut.services.hetzner_dns_api import canonical_dns_json, dns_id
from servonaut.services.hetzner_dns_rules import dns_zone_name
from servonaut.services.hetzner_recovery_dispositions import append_disposition, ensure_dispositions, read_disposition

_BUSY = "A DNS action in this zone is unresolved. Check Pending operations using the original project connection."
_UNVERIFIED = "No eligible DNS receipt matches the supplied reference and project connection."
_ACTIVE_SCHEMA = """CREATE TABLE IF NOT EXISTS active (
    scope TEXT NOT NULL, submission_id TEXT NOT NULL, receipt TEXT NOT NULL,
    endpoint TEXT, zone_id INTEGER, zone_name TEXT NOT NULL,
    PRIMARY KEY (scope, submission_id)
)"""
_INSERT_ACTIVE = """INSERT INTO active (scope, submission_id, receipt, endpoint, zone_id, zone_name)
    VALUES (?, ?, ?, ?, ?, ?)"""


class DNSReceipts:
    def __init__(self, scope: str, endpoint: str) -> None:
        self.scope = scope
        self.endpoint = endpoint

    def _open(self) -> sqlite3.Connection:
        from servonaut.config.manager import CONFIG_DIR

        CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = CONFIG_DIR / "hetzner-dns-receipts.sqlite3"
        try:
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            pass
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or (
            os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077)
        ):
            raise ValueError("The DNS receipt database must be a private regular file.")
        db = sqlite3.connect(path)
        try:
            db.execute("PRAGMA synchronous = FULL")
            self._initialize(db)
        except BaseException:
            db.close()
            raise
        return db

    def _initialize(self, db: sqlite3.Connection) -> None:
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(_ACTIVE_SCHEMA)
            ensure_dispositions(db)
            db.execute("""CREATE TABLE IF NOT EXISTS used_reviews (
                scope TEXT NOT NULL, review_id TEXT NOT NULL, expires_at REAL,
                PRIMARY KEY (scope, review_id)
            )""")
            review_columns = {column[1] for column in db.execute("PRAGMA table_info(used_reviews)")}
            if "expires_at" not in review_columns:
                db.execute("ALTER TABLE used_reviews ADD COLUMN expires_at REAL")
            self._prune_reviews(db)
            columns = {column[1] for column in db.execute("PRAGMA table_info(active)")}
            if "submission_id" not in columns:
                self._migrate_legacy(db, has_endpoint="endpoint" in columns)
            # Only a connection which proves the old scope can locate its endpoint.
            db.execute("UPDATE active SET endpoint=? WHERE scope=? AND endpoint IS NULL", (self.endpoint, self.scope))

    @staticmethod
    def _prune_reviews(db: sqlite3.Connection) -> None:
        db.execute("""CREATE TABLE IF NOT EXISTS review_expiry (
            id INTEGER PRIMARY KEY CHECK (id = 1), high_water REAL NOT NULL
        )""")
        now = time()
        pruned_expiry = db.execute(
            "SELECT MAX(expires_at) FROM used_reviews WHERE expires_at <= ?", (now,),
        ).fetchone()[0]
        if pruned_expiry is not None:
            # A consumed review must stay unusable even if the wall clock rolls back.
            db.execute(
                """INSERT INTO review_expiry VALUES (1, ?) ON CONFLICT (id) DO UPDATE
                   SET high_water = MAX(high_water, excluded.high_water)""",
                (pruned_expiry,),
            )
        db.execute("DELETE FROM used_reviews WHERE expires_at IS NULL OR expires_at <= ?", (now,))

    @staticmethod
    def _migrate_legacy(db: sqlite3.Connection, *, has_endpoint: bool) -> None:
        db.execute("ALTER TABLE active RENAME TO active_name_keyed")
        db.execute(_ACTIVE_SCHEMA)
        endpoint_column = "endpoint" if has_endpoint else "NULL"
        for scope, raw, endpoint in db.execute(f"SELECT scope, receipt, {endpoint_column} FROM active_name_keyed"):
            receipt = json.loads(raw)
            zone_id = receipt.get("zone_id")
            zone_name = dns_zone_name(receipt["zone_key"].removeprefix("name/"))
            db.execute(_INSERT_ACTIVE, (
                scope, receipt["submission_id"], raw, endpoint, zone_id if dns_id(zone_id) else None, zone_name,
            ))
        db.execute("DROP TABLE active_name_keyed")

    def claim(self, receipt: dict, review_id: str, expires_at: float) -> None:
        zone_id = receipt["zone_id"]
        zone_name = dns_zone_name(receipt["zone_key"].removeprefix("name/"))
        try:
            with closing(self._open()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                cutoff = db.execute("SELECT high_water FROM review_expiry WHERE id = 1").fetchone()
                if expires_at <= time() or (cutoff is not None and expires_at <= cutoff[0]):
                    raise ValueError("The DNS confirmation expired. Request a fresh review.")
                claimed = db.execute(
                    "INSERT OR IGNORE INTO used_reviews (scope, review_id, expires_at) VALUES (?, ?, ?)",
                    (self.scope, review_id, expires_at),
                )
                if not claimed.rowcount:
                    raise ValueError("This DNS review was already used. Check its receipt or request a fresh review.")
                self._check_zone(db, zone_id, zone_name)
                db.execute(_INSERT_ACTIVE, (
                    self.scope, receipt["submission_id"], canonical_dns_json(receipt), self.endpoint, zone_id, zone_name,
                ))
        except sqlite3.IntegrityError:
            raise ValueError(_BUSY) from None
        except sqlite3.OperationalError:
            raise ValueError("Could not claim the local DNS receipt. Check Pending operations before trying again.") from None

    def _check_zone(self, db: sqlite3.Connection, zone_id: int | None, zone_name: str) -> None:
        # Claim holds the journal write lock across this check and insert.
        # Compare by name only when one side is a create without a known ID.
        found = db.execute("""SELECT 1 FROM active a WHERE (endpoint=? OR endpoint IS NULL)
            AND (zone_id=? OR (zone_name=? AND (zone_id IS NULL OR ? IS NULL)))
            AND NOT EXISTS (SELECT 1 FROM operator_dispositions d WHERE d.marker=a.submission_id AND d.scope=a.scope)
            LIMIT 1""",
            (self.endpoint, zone_id, zone_name, zone_id),
        ).fetchone()
        if found is not None:
            raise ValueError(_BUSY)

    def latest(self, receipt: dict) -> dict:
        with closing(self._open()) as db:
            marker = receipt["submission_id"]
            row = db.execute(
                "SELECT receipt FROM active WHERE scope=? AND submission_id=?",
                (self.scope, marker),
            ).fetchone()
            disposition = read_disposition(db, marker, self.scope)
        current = json.loads(row[0]) if row is not None else receipt
        return {**current, "operator_disposition": disposition} if disposition is not None else current

    def update(self, previous: dict, receipt: dict) -> bool:
        where = """WHERE scope=? AND submission_id=? AND receipt=? AND NOT EXISTS
            (SELECT 1 FROM operator_dispositions d WHERE d.marker=active.submission_id AND d.scope=active.scope)"""
        args = (self.scope, previous["submission_id"], canonical_dns_json(previous))
        with closing(self._open()) as db, db:
            if receipt["status"] in {"unknown", "pending"}:
                changed = db.execute(
                    f"UPDATE active SET receipt=?, zone_id=? {where}",
                    (canonical_dns_json(receipt), receipt["zone_id"], *args),
                )
            else:
                changed = db.execute(f"DELETE FROM active {where}", args)
        return changed.rowcount == 1

    def abandon_unsubmitted(self, initial: dict) -> None:
        self.update(initial, {"status": "failed"})

    def pending(self) -> list[dict]:
        with closing(self._open()) as db:
            rows = db.execute("""SELECT receipt FROM active a WHERE scope=? AND NOT EXISTS
                (SELECT 1 FROM operator_dispositions d WHERE d.marker=a.submission_id AND d.scope=a.scope)
                ORDER BY zone_name, submission_id""", (self.scope,))
            return [json.loads(row[0]) for row in rows]

    def _pending_record(self, db: sqlite3.Connection, marker: str) -> dict:
        row = db.execute("SELECT receipt FROM active WHERE scope=? AND submission_id=?", (self.scope, marker)).fetchone()
        if row is None or read_disposition(db, marker, self.scope) is not None:
            raise ValueError(_UNVERIFIED)
        return json.loads(row[0])

    def pending_record(self, marker: str) -> dict:
        with closing(self._open()) as db:
            return self._pending_record(db, marker)

    def acknowledge(self, marker: str, build: Callable[[dict], dict], *, audit_path: str) -> dict:
        try:
            with closing(self._open()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                receipt = self._pending_record(db, marker)
                disposition = build(receipt)
                append_disposition(db, marker, self.scope, disposition, audit_path=audit_path)
        except sqlite3.Error:
            raise ValueError("Could not record the local DNS acknowledgement. The receipt remains unresolved.") from None
        return {**receipt, "operator_disposition": disposition}

    def earlier_acknowledgement(self, review: dict) -> bool:
        zone = review["zone"]
        zone_name = dns_zone_name(zone["name"] if zone else review["arguments"]["name"])
        zone_id = zone["id"] if zone else None
        with closing(self._open()) as db:
            rows = db.execute("""SELECT a.receipt FROM active a JOIN operator_dispositions d
                ON d.marker=a.submission_id AND d.scope=a.scope
                WHERE a.scope=? AND (zone_id=? OR (zone_id IS NULL AND zone_name=?))""",
                (self.scope, zone_id, zone_name),
            )
            return any(_same_review_target(json.loads(raw), review) for raw, in rows)


def _same_review_target(receipt: dict, review: dict) -> bool:
    return receipt["target"] == review["target"] and receipt["operation"] == review["operation"]
