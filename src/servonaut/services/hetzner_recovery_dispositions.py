"""Store an operator disposition separately from a Hetzner provider receipt."""

import json
import sqlite3

from servonaut.config.accounts import HETZNER


def cloud_acknowledgement_account(configured_label: str, supplied_label: str) -> str:
    """Use the label of the service whose authenticated connection is checked."""
    account = configured_label.strip() or HETZNER
    if not isinstance(supplied_label, str) or supplied_label.strip().casefold() != account.casefold():
        raise ValueError("The selected account does not match the verified Hetzner project connection.")
    return account
from collections.abc import Callable

from servonaut.services.hetzner_pagination import PaginationMessages, read_cloud_pages

PRIOR_ACKNOWLEDGEMENT_WARNING = (
    "An earlier unresolved request for this target was acknowledged. It may already have taken effect. "
    "Review the current state and cost before confirming a new change."
)
_ACTION_PAGES = PaginationMessages(
    invalid="Hetzner returned an invalid action listing.",
    changed="The Hetzner action listing changed during verification.",
    incomplete="Hetzner returned an incomplete action listing.",
)


def require_no_pending_actions(fetch_page: Callable[[int], dict]) -> None:
    if read_cloud_pages(fetch_page, "actions", lambda row: row["id"], _ACTION_PAGES):
        raise ValueError("A Hetzner action is still running for this resource.")


def ensure_dispositions(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS operator_dispositions (
        marker TEXT PRIMARY KEY, scope TEXT NOT NULL, recorded_at REAL NOT NULL, payload TEXT NOT NULL
    )""")


def read_disposition(db: sqlite3.Connection, marker: str, scope: str) -> dict | None:
    row = db.execute(
        "SELECT payload FROM operator_dispositions WHERE marker = ? AND scope = ?", (marker, scope),
    ).fetchone()
    return json.loads(row[0]) if row is not None else None


def append_disposition(
    db: sqlite3.Connection, marker: str, scope: str, disposition: dict, *, audit_path: str,
) -> None:
    """Call inside the receipt's write transaction after validating fresh evidence."""
    from servonaut.utils.hetzner_recovery_acknowledgement import append_disposition_audit

    if not db.in_transaction:
        raise ValueError("The receipt must be locked before recording a disposition.")
    if db.execute("SELECT 1 FROM operator_dispositions WHERE marker = ?", (marker,)).fetchone():
        raise ValueError("This recovery review was already used.")
    if disposition.get("marker") != marker:
        raise ValueError("The disposition does not match the reviewed receipt.")
    db.execute(
        "INSERT INTO operator_dispositions (marker, scope, recorded_at, payload) VALUES (?, ?, ?, ?)",
        (marker, scope, disposition["recorded_at"], json.dumps(disposition, sort_keys=True, separators=(",", ":"))),
    )
    # A failed audit must roll the SQLite receipt back and leave the fence active.
    append_disposition_audit(audit_path, disposition)
