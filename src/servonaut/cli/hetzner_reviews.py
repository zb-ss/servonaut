"""Durable, single-use reviews for local Hetzner CLI actions."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shlex
import sqlite3
import stat
import sys
from contextlib import closing
from time import time
from typing import Any

from servonaut.cli.prompting import ctrl_c_interrupts
from servonaut.config.schema import mutation_confirm_ttl_seconds

REVIEW_UNAVAILABLE = (
    "Confirmation is unknown, expired, or already used. "
    "Check any previous receipt before requesting a new review."
)


def _review_store() -> sqlite3.Connection:
    from servonaut.config.manager import CONFIG_DIR

    CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = CONFIG_DIR / "hetzner-reviews.sqlite3"
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (
        os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077)
    ):
        raise ValueError("The local Hetzner review database must be a private regular file.")
    database = sqlite3.connect(path)
    try:
        # A claim must survive a process or machine crash before the provider write.
        database.execute("PRAGMA synchronous = FULL")
        database.execute(
            """CREATE TABLE IF NOT EXISTS reviews (
                challenge TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, expires_at REAL NOT NULL
            )""",
        )
    except BaseException:
        database.close()
        raise
    return database


def _challenge_hash(challenge: str) -> str:
    return hashlib.sha256(challenge.encode("utf-8")).hexdigest()


def issue_review(target: str, fingerprint: str) -> str:
    """Save an outstanding review before showing its confirmation."""
    challenge = f"{target}@{secrets.token_hex(16)}"
    with closing(_review_store()) as database, database:
        now = time()
        database.execute("DELETE FROM reviews WHERE expires_at <= ?", (now,))
        database.execute(
            "INSERT INTO reviews VALUES (?, ?, ?)",
            (_challenge_hash(challenge), fingerprint, now + mutation_confirm_ttl_seconds()),
        )
    return challenge


def claim_review(challenge: str) -> str | None:
    """Consume a challenge and return the reviewed fingerprint to exactly one caller."""
    digest = _challenge_hash(challenge)
    with closing(_review_store()) as database, database:
        database.execute("BEGIN IMMEDIATE")
        database.execute("DELETE FROM reviews WHERE expires_at <= ?", (time(),))
        row = database.execute("SELECT fingerprint FROM reviews WHERE challenge = ?", (digest,)).fetchone()
        if row is not None:
            database.execute("DELETE FROM reviews WHERE challenge = ?", (digest,))
    return row[0] if row is not None else None


def confirm_review(
    review: dict[str, Any], fingerprint: str, supplied: str | None, claimed: str | None,
) -> bool:
    from servonaut.cli.hetzner import _stdin_is_terminal

    if supplied is not None and claimed is not None and hmac.compare_digest(claimed, fingerprint):
        return True
    confirmation = issue_review(review["target"], fingerprint)
    print(json.dumps({**review, "confirmation": confirmation}, indent=2), file=sys.stderr, flush=True)
    if supplied is None and _stdin_is_terminal():
        print(f"Type {confirmation!r} to confirm: ", end="", file=sys.stderr, flush=True)
        try:
            with ctrl_c_interrupts():
                supplied = input()
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
    if supplied == confirmation:
        reviewed = claim_review(confirmation)
        if reviewed is not None and hmac.compare_digest(reviewed, fingerprint):
            return True
        print(REVIEW_UNAVAILABLE, file=sys.stderr)
        return False
    print(f"No change submitted. After reviewing, use --confirm {shlex.quote(confirmation)}.", file=sys.stderr)
    return False
