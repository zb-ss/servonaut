"""Single-use firewall reviews shared by separate CLI invocations."""
from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import stat
from contextlib import closing
from time import time

from servonaut.config.schema import mutation_confirm_ttl_seconds


def _review_store() -> sqlite3.Connection:
    from servonaut.config.manager import CONFIG_DIR

    CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = CONFIG_DIR / "hetzner-firewall-reviews.sqlite3"
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (
        os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077)
    ):
        raise ValueError("The local firewall review database must be a private regular file.")
    database = sqlite3.connect(path)
    try:
        # Consume consent durably before a call can reach the provider.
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
    return hashlib.sha256(challenge.encode()).hexdigest()


def issue_firewall_review(target: str, fingerprint: str) -> str:
    challenge = f"{target}@{secrets.token_hex(16)}"
    with closing(_review_store()) as database, database:
        now = time()
        database.execute("DELETE FROM reviews WHERE expires_at <= ?", (now,))
        database.execute(
            "INSERT INTO reviews VALUES (?, ?, ?)",
            (_challenge_hash(challenge), fingerprint, now + mutation_confirm_ttl_seconds()),
        )
    return challenge


def claim_firewall_review(challenge: str) -> str | None:
    """Return the saved fingerprint to a single caller before any provider write."""
    digest = _challenge_hash(challenge)
    with closing(_review_store()) as database, database:
        database.execute("BEGIN IMMEDIATE")
        database.execute("DELETE FROM reviews WHERE expires_at <= ?", (time(),))
        row = database.execute(
            "SELECT fingerprint FROM reviews WHERE challenge = ?", (digest,),
        ).fetchone()
        if row is not None:
            database.execute("DELETE FROM reviews WHERE challenge = ?", (digest,))
    return row[0] if row is not None else None
