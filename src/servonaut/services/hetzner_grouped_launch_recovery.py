"""Grouped launch receipts using the shared Hetzner project recovery journal."""
from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import re
import sqlite3
from pathlib import Path
from time import time
from typing import TYPE_CHECKING
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

from servonaut.config.accounts import HETZNER
from servonaut.config.schema import mutation_confirm_ttl_seconds
from servonaut.services.hetzner_image_recovery import ImageRecoveryError, ImageRecoveryJournal

if TYPE_CHECKING:
    from servonaut.config.schema import HetznerConfig

GROUPED_LAUNCH = "grouped_server_create"
GROUPED_LAUNCH_LABEL = "servonaut-placement-launch"
_MARKER_RE = re.compile(r"[0-9a-f]{32}")


def _project_key(value: object) -> str | None:
    if isinstance(value, str) and _MARKER_RE.fullmatch(value):
        return hashlib.sha256(f"hetzner-project:{value}".encode("utf-8")).hexdigest()
    return None


def launch_journal(
    directory: Path, config: HetznerConfig, endpoint: str | None, token: str,
) -> GroupedLaunchJournal:
    if endpoint is None:
        from hcloud import Client

        endpoint = inspect.signature(Client).parameters["api_endpoint"].default
    parts = urlsplit(endpoint)
    authority = parts.netloc.lower()
    if parts.port == (443 if parts.scheme == "https" else 80):
        authority = authority.rsplit(":", 1)[0]
    canonical = urlunsplit((parts.scheme, authority, parts.path.rstrip("/"), "", ""))
    data = json.dumps(("project", canonical), sort_keys=True, separators=(",", ":")).encode("utf-8")
    credential = hmac.digest(token.encode("utf-8"), data, "sha256").hex()
    project = _project_key(config.recovery_scope_id)
    aliases_current = config.recovery_aliases_match_credential(token)
    aliases = tuple(
        key for identity in config.recovery_alias_project_ids
        if (key := _project_key(identity)) is not None and key != project
    ) if aliases_current else ()
    return GroupedLaunchJournal(
        directory, project, credential, aliases, aliases_current=aliases_current,
        identity_unverified=config.recovery_project_id != "" and project is None,
        project_label=config.label.strip() or HETZNER,
    )


class LaunchTargetMissing(ImageRecoveryError):
    """The grouped launch receipt has no recorded placement group row."""


class GroupedLaunchJournal(ImageRecoveryJournal):
    """Retain reviewed group IDs and deterministic preparations across processes."""

    def is_original_credential(self, receipt: sqlite3.Row) -> bool:
        # A transferred resource can prove access to itself, not to its former project.
        return receipt["origin"] == self._credential

    def prepare_launch(self, target: str, name: str, group_id: int, intent: str) -> sqlite3.Row:
        with self._connect(create=True) as db:
            assert db is not None
            scope = self._allow_write(db)
            self._require_resolved(db, scope, GROUPED_LAUNCH, target)
            db.execute("""CREATE TABLE IF NOT EXISTS grouped_launch_targets (
                marker TEXT PRIMARY KEY, group_id INTEGER NOT NULL
            )""")
            prepared = self._receipts(
                db, """scope = ? AND operation = ? AND target = ? AND intent = ?
                       AND status = 'prepared' ORDER BY receipts.rowid DESC""",
                scope, GROUPED_LAUNCH, target, intent,
            ).fetchall()
            for row in prepared:
                if self.is_original_credential(row) and self._review_is_current(row):
                    bound = db.execute(
                        "SELECT group_id FROM grouped_launch_targets WHERE marker = ?", (row["marker"],),
                    ).fetchone()
                    if bound is None or bound["group_id"] != group_id:
                        raise ImageRecoveryError("The reviewed grouped launch target could not be verified.")
                    return row
            self._save_binding(db, scope)
            marker = uuid4().hex
            now = time()
            db.execute(
                """INSERT INTO receipts (marker, scope, origin, operation, target, name, intent, prepared_at, expires_at, status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'prepared')""",
                (marker, scope, self._credential, GROUPED_LAUNCH, target, name, intent, now, now + mutation_confirm_ttl_seconds()),
            )
            db.execute("INSERT INTO grouped_launch_targets VALUES (?, ?)", (marker, group_id))
            row = self._by_marker(db, scope, marker, GROUPED_LAUNCH, target)
            assert row is not None
            return row

    def find_launch(self, target: str, marker: str | None) -> tuple[sqlite3.Row, int] | None:
        if marker is not None and (not isinstance(marker, str) or not _MARKER_RE.fullmatch(marker)):
            raise ImageRecoveryError("The grouped launch marker is malformed.")
        with self._connect() as db:
            if db is None:
                return None
            scope = self._binding(db)
            if marker is None:
                receipt = self._receipts(
                    db, """scope = ? AND operation = ? AND target = ? AND status != 'prepared'
                           ORDER BY receipts.rowid DESC LIMIT 1""",
                    scope, GROUPED_LAUNCH, target,
                ).fetchone()
            else:
                receipt = self._by_marker(db, scope, marker, GROUPED_LAUNCH, target)
            if receipt is None or receipt["status"] == "prepared":
                return None
            row = db.execute(
                "SELECT group_id FROM grouped_launch_targets WHERE marker = ?", (receipt["marker"],),
            ).fetchone()
            if row is None:
                raise LaunchTargetMissing("The stored grouped launch target could not be verified.")
            return receipt, row["group_id"]

    def settle_verified_launch(self, receipt: sqlite3.Row, server_id: int, group_id: int) -> None:
        """Settle only the receipt whose immutable resource and membership were verified."""
        with self._connect() as db:
            if db is None:
                raise ImageRecoveryError("The grouped launch journal is unavailable.")
            current = self._by_marker(db, self._binding(db), receipt["marker"], GROUPED_LAUNCH, receipt["target"])
            linked_group = db.execute(
                "SELECT group_id FROM grouped_launch_targets WHERE marker = ?", (receipt["marker"],),
            ).fetchone()
            if (
                current is None
                or current["status"] not in {"pending", "success"}
                or current["origin"] != receipt["origin"]
                or current["server_id"] != server_id
                or linked_group is None
                or linked_group["group_id"] != group_id
            ):
                raise ImageRecoveryError("The observed server no longer matches this grouped launch receipt.")
            if current["operator_disposition"] is not None:
                return
            db.execute("UPDATE receipts SET status = 'success' WHERE marker = ?", (current["marker"],))
