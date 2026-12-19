"""Local receipts for recoverable Hetzner image writes."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager
from pathlib import Path
from time import time
from typing import Any
from uuid import uuid4

from servonaut.config.schema import mutation_confirm_ttl_seconds
from servonaut.services.hetzner_recovery_dispositions import (
    PRIOR_ACKNOWLEDGEMENT_WARNING, append_disposition, ensure_dispositions,
)
from servonaut.services.hetzner_recovery_lock import receipt_submission_lock
from servonaut.utils.hetzner_recovery_acknowledgement import RELEASE_DISPOSITION


class ImageRecoveryError(Exception):
    """A request could not safely use the local image recovery journal."""


class ImageRecoveryReviewExpired(ImageRecoveryError):
    """A prepared review no longer authorizes submission."""


class ImageRecoveryPending(ImageRecoveryError):
    def __init__(self, marker: str) -> None:
        self.marker = marker
        super().__init__("An earlier Hetzner operation is unresolved. Check its status before submitting again.")


class ImageRecoveryCredentialUnverified(ImageRecoveryError):
    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or (
            "The current Hetzner credential could not be verified against this project's recovery history. "
            "Use `servonaut hetzner images snapshot-status SERVER_ID --account PROJECT` or "
            "`servonaut hetzner images clone-status NAME --account PROJECT` to verify a known snapshot or clone. "
            "If the provider cannot verify it, check with a credential for the original project."
        ))


RELEASE_HINT = "If the original token was revoked, review a release with `--release-unverified --marker MARKER`."

_HOLD_WORDS = {
    'create': 'snapshot', 'clone': 'clone launch', 'rebuild': 'rebuild', 'grouped_server_create': 'grouped launch',
}


# Only a snapshot, clone or grouped launch whose original reply saved its resource ID can be read back by a rotated token.
_SAVED_ID_FIELDS = {'create': 'image_id', 'clone': 'server_id', 'grouped_server_create': 'server_id'}
_STATUS_COMMANDS = {
    'create': 'images snapshot-status SERVER_ID', 'clone': 'images clone-status NAME',
    'grouped_server_create': 'placement-groups launch-status NAME',
}


def saved_id_proof_available(receipt: Mapping[str, Any]) -> bool:
    """Whether the status read can prove access to the resource saved from the original reply."""
    field = _SAVED_ID_FIELDS.get(receipt['operation'])
    return field is not None and receipt['accepted'] == 1 and receipt[field] is not None


class ImageRecoveryHoldUnverified(ImageRecoveryCredentialUnverified):
    """An unresolved receipt blocks a target and the current token has not verified it."""

    def __init__(
        self, *, project: str | None = None, operation: str | None = None, checkable: bool = False,
    ) -> None:
        self.project = project
        self.operation = operation
        if operation is None:
            message = (
                "An unresolved operation in another project on this device blocks this target. "
                "Check or release it from that project."
            )
        else:
            word = _HOLD_WORDS.get(operation, 'operation')
            where = f"project {project}" if project else 'this project'
            if checkable:
                message = (
                    f"An earlier {word} in {where} is unresolved and has not been checked with the current token. "
                    f"Check its status first with `servonaut hetzner {_STATUS_COMMANDS[operation]} "
                    "--marker MARKER` or from Pending operations in Hetzner images. If the saved IDs can't be "
                    "read, that review offers a release."
                )
            else:
                message = (
                    f"An earlier {word} in {where} is unresolved and the current token can't check it. "
                    "Check the Hetzner Console, then release the hold from Pending operations in Hetzner images, "
                    "or add `--release-unverified --marker MARKER` to the matching status command in a local terminal."
                )
        super().__init__(message)


_SCHEMA = """CREATE TABLE IF NOT EXISTS receipts (
    marker TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    origin TEXT,
    operation TEXT NOT NULL,
    target TEXT NOT NULL,
    name TEXT,
    server_id INTEGER,
    image_id INTEGER,
    action_id INTEGER,
    intent TEXT,
    review TEXT,
    accepted INTEGER,
    resource_missing INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL
)"""
_BINDINGS_SCHEMA = """CREATE TABLE IF NOT EXISTS bindings (
    key TEXT PRIMARY KEY,
    scope TEXT NOT NULL
)"""
_CREDENTIALS_SCHEMA = """CREATE TABLE IF NOT EXISTS receipt_credentials (
    marker TEXT NOT NULL,
    credential TEXT NOT NULL,
    PRIMARY KEY (marker, credential)
)"""
_PUBLIC_FIELDS = ('operation', 'name', 'server_id', 'image_id', 'action_id', 'marker', 'status')
_UNRESOLVED = (
    "(status IN ('unknown', 'pending') OR "
    "(status = 'failed' AND operation != 'rebuild' AND resource_missing = 0))"
)
_SERVER_LAUNCH_OPERATIONS = ('clone', 'grouped_server_create')
# Each marker is globally unique in this journal. Even older credential-keyed
# dispositions were appended only after checking the exact receipt in its own scope.
_DISPOSITION_MATCH = 'operator_dispositions.marker = receipts.marker'


class ImageRecoveryJournal:
    def __init__(
        self, directory: Path, project: str | None, credential: str, aliases: tuple[str, ...] = (), *,
        aliases_current: bool = True,
        identity_unverified: bool = False,
        resource_kind: str = "image",
        project_label: str = '',
    ) -> None:
        self._path = directory / 'receipts.sqlite3'
        self._project = project
        self._credential = credential
        self._projects = (project, *aliases) if project is not None else ()
        self._aliases_current = aliases_current
        self._identity_unverified = identity_unverified
        self._resource_kind = resource_kind
        self._project_label = project_label

    @staticmethod
    def _check_private(info: os.stat_result, *, directory: bool) -> None:
        is_expected_type = stat.S_ISDIR if directory else stat.S_ISREG
        if not is_expected_type(info.st_mode):
            raise ImageRecoveryError("Hetzner recovery journal path has an unexpected file type.")
        if os.name == 'posix' and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise ImageRecoveryError("Hetzner recovery journal requires owner-only access.")

    def _open_private_file(self, path: Path, *, create: bool) -> None:
        self._check_private(path.parent.lstat(), directory=True)
        flags = os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(path, flags | (os.O_CREAT if create else 0), 0o600)
        try:
            self._check_private(os.fstat(fd), directory=False)
        finally:
            os.close(fd)

    @contextmanager
    def _connect(self, *, create: bool = False) -> Iterator[sqlite3.Connection | None]:
        try:
            if create:
                self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                self._open_private_file(self._path, create=create)
            except FileNotFoundError:
                if create:
                    raise
                yield None
                return
            with closing(sqlite3.connect(self._path)) as db, db:
                db.row_factory = sqlite3.Row
                db.execute('PRAGMA synchronous = FULL')
                db.execute(_SCHEMA)
                db.execute(_BINDINGS_SCHEMA)
                db.execute(_CREDENTIALS_SCHEMA)
                db.execute('BEGIN IMMEDIATE')
                self._migrate_receipts(db)
                ensure_dispositions(db)
                yield db
        except (OSError, OverflowError, sqlite3.Error):
            raise ImageRecoveryError("Could not access the local Hetzner recovery journal.") from None

    def _migrate_receipts(self, db: sqlite3.Connection) -> None:
        columns = {column['name'] for column in db.execute('PRAGMA table_info(receipts)')}
        if 'origin' not in columns:
            db.execute('ALTER TABLE receipts ADD COLUMN origin TEXT')
        if 'review' not in columns:
            db.execute('ALTER TABLE receipts ADD COLUMN review TEXT')
        if 'accepted' not in columns:
            db.execute('ALTER TABLE receipts ADD COLUMN accepted INTEGER')
        for column in ('prepared_at', 'expires_at'):
            if column not in columns:
                db.execute(f'ALTER TABLE receipts ADD COLUMN {column} REAL')
        if self._resource_kind == 'volume':
            if 'volume_id' not in columns:
                db.execute('ALTER TABLE receipts ADD COLUMN volume_id INTEGER')
            if 'action_status' not in columns:
                db.execute('ALTER TABLE receipts ADD COLUMN action_status TEXT')
            if 'origin_endpoint' not in columns:
                db.execute('ALTER TABLE receipts ADD COLUMN origin_endpoint TEXT')
        elif 'accepted' not in columns:
            # The old schema did not distinguish submitted IDs from marker matches.
            db.execute("""UPDATE receipts SET action_id = NULL, resource_missing = 0, status = 'unknown',
                       image_id = CASE WHEN operation = 'create' THEN NULL ELSE image_id END,
                       server_id = CASE WHEN operation = 'clone' THEN NULL ELSE server_id END
                       WHERE operation IN ('create', 'clone') AND status != 'prepared'""")
            # A rebuild action ID was only written from its original reply.
            db.execute("UPDATE receipts SET accepted = 1 WHERE operation = 'rebuild' AND action_id IS NOT NULL")
            db.execute('DROP TABLE IF EXISTS verified_credentials')

    @staticmethod
    def _bound_scope(db: sqlite3.Connection, key: str | None) -> str | None:
        row = db.execute('SELECT scope FROM bindings WHERE key = ?', (key,)).fetchone()
        return row['scope'] if row is not None else None

    def _binding(self, db: sqlite3.Connection) -> str:
        project_scopes = {
            scope for project in self._projects if (scope := self._bound_scope(db, project)) is not None
        }
        if len(project_scopes) > 1:
            raise ImageRecoveryCredentialUnverified()
        project_scope = next(iter(project_scopes), None)
        credential_scope = self._bound_scope(db, self._credential)
        if credential_scope is None and db.execute(
            'SELECT 1 FROM receipts WHERE scope = ? LIMIT 1', (self._credential,),
        ).fetchone() is not None:
            credential_scope = self._credential  # Legacy receipts used the credential digest as their scope.
        if project_scope is not None and credential_scope not in (None, project_scope):
            raise ImageRecoveryCredentialUnverified()
        if credential_scope is not None:
            self._save_binding(db, credential_scope)
            return credential_scope
        return project_scope or self._project or self._credential

    def _save_binding(self, db: sqlite3.Connection, scope: str) -> None:
        db.executemany(
            'INSERT OR IGNORE INTO bindings VALUES (?, ?)',
            ((key, scope) for key in (self._credential, *self._projects)),
        )

    def _allow_write(self, db: sqlite3.Connection) -> str:
        if self._project is None:
            if self._identity_unverified:
                raise ImageRecoveryError(
                    "The Hetzner project identity could not be verified. Use the verified original "
                    "project or restore a trusted local configuration backup that contains its original "
                    f"project identity before preparing a paid {self._resource_kind} operation."
                )
            raise ImageRecoveryError(
                f"Save this Hetzner project in settings before preparing a paid {self._resource_kind} operation."
            )
        if not self._aliases_current:
            raise ImageRecoveryError(
                "Reload Hetzner project settings after the credential change "
                f"before preparing a paid {self._resource_kind} operation."
            )
        return self._binding(db)

    def _receipts(self, db: sqlite3.Connection, conditions: str, *args: Any) -> sqlite3.Cursor:
        disposition = f"""(SELECT payload FROM operator_dispositions WHERE {_DISPOSITION_MATCH})
                           AS operator_disposition"""
        if self._resource_kind == 'volume':
            return db.execute(
                f"""SELECT receipts.*, COALESCE(receipts.origin, receipts.scope) = ? AS original_credential,
                       COALESCE(receipts.origin, receipts.scope) = ? AS credential_verified,
                       (COALESCE(receipts.origin, receipts.scope) = ? OR EXISTS (
                           SELECT 1 FROM receipt_credentials JOIN operator_dispositions USING (marker)
                           WHERE receipt_credentials.marker = receipts.marker AND credential = ?
                       )) AS disposition_credential_verified, {disposition}
                       FROM receipts WHERE {conditions}""",
                (self._credential, self._credential, self._credential, self._credential, *args),
            )
        return db.execute(
            f"""SELECT receipts.*, COALESCE(receipts.origin, receipts.scope) = ? AS original_credential,
                   (COALESCE(receipts.origin, receipts.scope) = ? OR EXISTS (
                   SELECT 1 FROM receipt_credentials
                   WHERE receipt_credentials.marker = receipts.marker AND credential = ?
                   )) AS credential_verified, {disposition} FROM receipts WHERE {conditions}""",
            (self._credential, self._credential, self._credential, *args),
        )

    def prepare(
        self, operation: str, target: str, *, marker: str | None,
        server_id: int | None, image_id: int | None, name: str | None,
        volume_id: int | None = None, review: str | None = None, volume_origin_endpoint: str | None = None,
    ) -> sqlite3.Row:
        with self._connect(create=marker is None) as db:
            if db is None:
                raise ImageRecoveryError("This Hetzner request marker was not prepared locally.")
            scope = self._allow_write(db)
            if marker is not None:
                row = self._by_marker(db, scope, marker, operation, target, image_id=image_id)
                if row is None:
                    raise ImageRecoveryError("This Hetzner request marker was not prepared locally.")
                if not row['credential_verified']:
                    raise ImageRecoveryCredentialUnverified()
                if operation == 'rebuild' and row['status'] != 'prepared':
                    raise ImageRecoveryError("This rebuild review was already submitted. Check the rebuild status.")
                if review is not None and row['review'] != review:
                    raise ImageRecoveryError("The server or image changed. Request a fresh rebuild review.")
                self._require_current_review(row)
                return row
            self._require_resolved(db, scope, operation, target)
            if self._resource_kind == 'volume' and review is not None and self._has_prior_disposition(db, operation, target):
                review = json.dumps({**json.loads(review), 'prior_disposition': True,
                                     'recovery_warning': PRIOR_ACKNOWLEDGEMENT_WARNING})
            self._save_binding(db, scope)
            marker = uuid4().hex
            now = time()
            db.execute(
                """INSERT INTO receipts (marker, scope, origin, operation, target, name, server_id, image_id, review, prepared_at, expires_at, status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'prepared')""",
                (marker, scope, self._credential, operation, target, name, server_id, image_id, review, now, now + mutation_confirm_ttl_seconds()),
            )
            if self._resource_kind == 'volume':
                db.execute('UPDATE receipts SET volume_id = ?, origin_endpoint = ? WHERE marker = ?',
                           (volume_id, volume_origin_endpoint, marker))
            row = self._by_marker(db, scope, marker, operation, target, image_id=image_id)
            assert row is not None
            return row

    def claim(self, receipt: sqlite3.Row, intent: str) -> bool:
        with self._connect() as db:
            if db is None:
                raise ImageRecoveryError("The local Hetzner recovery journal is missing.")
            scope = self._allow_write(db)
            current = self._by_marker(db, scope, receipt['marker'], receipt['operation'], receipt['target'])
            if current is None:
                raise ImageRecoveryError("This Hetzner request marker was not prepared locally.")
            if not current['credential_verified']:
                raise ImageRecoveryCredentialUnverified()
            if current['status'] != 'prepared':
                if current['origin'] is None and current['scope'] != self._credential:
                    # A legacy intent was token-keyed. Verified rotation permits its read-only replay.
                    return False
                if current['intent'] != intent:
                    raise ImageRecoveryError("This Hetzner request marker belongs to a different submission.")
                return False
            self._require_current_review(current)
            self._require_resolved(db, scope, current['operation'], current['target'])
            if self._has_prior_disposition(db, current['operation'], current['target'], since=current['prepared_at']):
                raise ImageRecoveryReviewExpired("A previous unresolved request was acknowledged. Request a fresh review.")
            if self._resource_kind == 'volume' and current['review'] is not None:
                reviewed = bool(json.loads(current['review']).get('prior_disposition'))
                if reviewed != self._has_prior_disposition(db, current['operation'], current['target']):
                    raise ImageRecoveryError("A previous unresolved volume action was acknowledged. Request a fresh review.")
            db.execute(
                "UPDATE receipts SET intent = ?, status = 'unknown' WHERE marker = ?",
                (intent, current['marker']),
            )
            if current['operation'] == 'rebuild':
                # Distinct token bindings can still reach the same provider server.
                db.execute(
                    """UPDATE receipts SET status = 'superseded' WHERE operation = 'rebuild'
                       AND target = ? AND status = 'prepared'""",
                    (current['target'],),
                )
            return True

    @staticmethod
    def _review_is_current(row: sqlite3.Row) -> bool:
        prepared_at, expires_at = row['prepared_at'], row['expires_at']
        return prepared_at is not None and expires_at is not None and prepared_at <= time() < expires_at

    def _require_current_review(self, row: sqlite3.Row) -> None:
        if row['status'] == 'prepared' and not self._review_is_current(row):
            operation = 'volume' if self._resource_kind == 'volume' else row['operation']
            raise ImageRecoveryReviewExpired(f"The {operation} confirmation expired. Request a fresh preview.")

    def require_server_launch_resolved(self, name: str) -> None:
        """Check a stock launch against submitted same-name launch receipts."""
        with self._connect() as db:
            if db is not None:
                self._require_resolved(db, self._binding(db), 'clone', name)

    def _require_resolved(self, db: sqlite3.Connection, scope: str, operation: str, target: str) -> None:
        target_match, arguments = self._recovery_target(operation, target)
        matching = f"""{target_match} AND {_UNRESOLVED} AND NOT EXISTS (
            SELECT 1 FROM operator_dispositions WHERE {_DISPOSITION_MATCH}
        )"""
        pending = self._receipts(db, f"scope = ? AND {matching}", scope, *arguments).fetchone()
        if pending is not None:
            if not pending['credential_verified']:
                if self._resource_kind == 'volume':
                    raise ImageRecoveryCredentialUnverified()
                raise ImageRecoveryHoldUnverified(
                    project=self._project_label, operation=pending['operation'],
                    checkable=saved_id_proof_available(pending),
                )
            raise ImageRecoveryPending(pending['marker'])
        # Hetzner credentials and local profiles cannot prove project disjointness.
        if db.execute(
            f"SELECT 1 FROM receipts WHERE scope != ? AND {matching} LIMIT 1",
            (scope, *arguments),
        ).fetchone() is not None:
            if self._resource_kind == 'volume':
                raise ImageRecoveryCredentialUnverified()
            raise ImageRecoveryHoldUnverified()

    def _recovery_target(self, operation: str, target: str) -> tuple[str, tuple[str | int, ...]]:
        arguments: tuple[str | int, ...]
        if operation in _SERVER_LAUNCH_OPERATIONS:
            target_match = 'operation IN (?, ?) AND lower(target) = lower(?)'
            arguments = (*_SERVER_LAUNCH_OPERATIONS, target)
        else:
            target_match = 'operation = ? AND target = ?'
            arguments = (operation, target)
            if self._resource_kind == 'volume' and target.startswith('name:'):
                target_match = 'operation = ? AND lower(target) = lower(?)'
            if self._resource_kind == 'volume' and target.startswith('id:'):
                # An acknowledged create ID also fences mutations by that ID.
                target_match = f"""operation = ? AND (target = ? OR (
                    target LIKE 'name:%' AND status IN ('unknown', 'pending') AND (
                        (volume_id = ? AND accepted = 1) OR EXISTS (
                            SELECT 1 FROM operator_dispositions WHERE {_DISPOSITION_MATCH}
                            AND json_extract(payload, '$.observed_volume_id') = ?
                        )
                    )
                ))"""
                volume_id = int(target.removeprefix('id:'))
                arguments += (volume_id, volume_id)
        return target_match, arguments

    def prior_disposition(self, operation: str, target: str) -> bool:
        with self._connect() as db:
            if db is None:
                return False
            return self._has_prior_disposition(db, operation, target)

    def _has_prior_disposition(
        self, db: sqlite3.Connection, operation: str, target: str, *, since: float | None = None,
    ) -> bool:
        return self._prior_dispositions(db, operation, target, since=since).fetchone() is not None

    def disposition_fingerprint(self, operation: str, target: str) -> str | None:
        """Bind a review to its current set of matching dispositions."""
        with self._connect() as db:
            if db is None:
                return None
            rows = self._prior_dispositions(db, operation, target)
            markers = [row[0] for row in rows]
            return hashlib.sha256(''.join(markers).encode()).hexdigest() if markers else None

    def _prior_dispositions(
        self, db: sqlite3.Connection, operation: str, target: str, *, since: float | None = None,
    ) -> sqlite3.Cursor:
        target_match, arguments = self._recovery_target(operation, target)
        # A different credential may still belong to the same provider project.
        # A match requires a fresh review without disclosing its previous receipt.
        return db.execute(f"""SELECT receipts.marker FROM receipts WHERE {target_match} AND EXISTS (
                SELECT 1 FROM operator_dispositions WHERE {_DISPOSITION_MATCH}
                AND (? IS NULL OR recorded_at >= ?)
            ) ORDER BY receipts.marker""", (*arguments, since, since))

    def find(
        self, operation: str, target: str, *, marker: str | None,
        server_id: int | None = None, image_id: int | None = None, action_id: int | None = None,
    ) -> sqlite3.Row | None:
        with self._connect() as db:
            if db is None:
                return None
            scope = self._binding(db)
            if marker is not None:
                receipt = self._by_marker(db, scope, marker, operation, target, image_id=image_id)
                if receipt is not None:
                    return receipt
            candidates = self._receipts(
                db, "scope = ? AND operation = ? AND target = ? AND status NOT IN ('prepared', 'superseded') ORDER BY receipts.rowid DESC",
                scope, operation, target,
            ).fetchall()
            if marker is not None:
                if any(not row['credential_verified'] for row in candidates):
                    raise ImageRecoveryCredentialUnverified()
                return None
            ids = {'server_id': server_id, 'image_id': image_id, 'action_id': action_id}
            matched = [row for row in candidates if self._ids_match(row, ids)]
            # A receipt with an operator disposition no longer holds its target, so a later
            # submission must not become ambiguous because of it. Only disposed receipts older
            # than the newest open one are dropped: a newer disposed receipt still hides nothing.
            newest_open = next((i for i, row in enumerate(matched) if row['operator_disposition'] is None), None)
            rows = matched if newest_open is None else [
                row for i, row in enumerate(matched) if i <= newest_open or row['operator_disposition'] is None
            ]
            if not rows and any(
                not row['credential_verified'] and row['operator_disposition'] is None for row in candidates
            ):
                raise ImageRecoveryCredentialUnverified()
            if len(rows) > 1:
                if any(not row['credential_verified'] for row in rows):
                    # Not CredentialUnverified: its advice is to rerun this very lookup. The markers
                    # stay unlisted because this credential has not verified them.
                    raise ImageRecoveryError(
                        "More than one submitted Hetzner operation matches. Pass --marker MARKER to choose one."
                    )
                markers = ', '.join(row['marker'] for row in rows)
                raise ImageRecoveryError(
                    f"Multiple submitted Hetzner operations match. Use a request marker (newest first): {markers}."
                )
            return rows[0] if rows else None

    @staticmethod
    def _ids_match(row: sqlite3.Row, ids: Mapping[str, int | None]) -> bool:
        return all(
            value is None or value == row[key] or (
                not row['credential_verified'] and row[key] is None
            ) for key, value in ids.items()
        )

    def _by_marker(
        self, db: sqlite3.Connection, scope: str, marker: str, operation: str,
        target: str, *, image_id: int | None = None,
    ) -> sqlite3.Row | None:
        row = self._receipts(db, 'marker = ?', marker).fetchone()
        if row is not None and (
            (row['scope'], row['operation'], row['target']) != (scope, operation, target)
            or (operation in ('clone', 'rebuild') and image_id is not None and row['image_id'] != image_id)
        ):
            if self._resource_kind == 'volume':
                return None
            if row['scope'] == scope and not row['credential_verified']:
                raise ImageRecoveryCredentialUnverified()
            raise ImageRecoveryError("This Hetzner request marker does not belong to this project and target.")
        if row is not None and row['status'] in ('prepared', 'superseded'):
            if not row['credential_verified']:
                raise ImageRecoveryCredentialUnverified()
            if row['status'] == 'superseded':
                raise ImageRecoveryError(
                    "The server requires a different rebuild review. Request a fresh review."
                )
        return row

    @property
    def identity_verified(self) -> bool:
        return self._project is not None and self._aliases_current

    def find_unverified(self, operation: str, target: str, marker: str) -> sqlite3.Row | None:
        """Return an unresolved same-project receipt this credential cannot verify."""
        if self._resource_kind == 'volume':
            raise ImageRecoveryError("Volume receipts cannot be released without provider evidence.")
        with self._connect() as db:
            if db is None:
                return None
            row = self._by_marker(db, self._allow_write(db), marker, operation, target)
            if (
                row is None or row['credential_verified'] or not self.releasable_status(row)
                or row['operator_disposition'] is not None
            ):
                return None
            return row

    @staticmethod
    def is_released(row: sqlite3.Row) -> bool:
        """Whether the hold was released locally without any provider evidence."""
        if row['operator_disposition'] is None:
            return False
        return json.loads(row['operator_disposition']).get('disposition') == RELEASE_DISPOSITION

    @staticmethod
    def released_status(row: sqlite3.Row, next_step: str) -> dict[str, Any]:
        """The only fields a credential that cannot verify the receipt may read from a released one."""
        disposition = json.loads(row['operator_disposition'])['disposition']
        return {'status': row['status'], 'disposition': disposition, 'next_step': next_step}

    @classmethod
    def release_hint(cls, row: sqlite3.Row) -> str:
        """The release pointer for a receipt this credential can't verify, when a release is eligible."""
        eligible = (
            not row['credential_verified'] and row['operator_disposition'] is None
            and cls.releasable_status(row)
        )
        return f" {RELEASE_HINT}" if eligible else ''

    @staticmethod
    def releasable_status(row: sqlite3.Row) -> bool:
        """A release also covers a failed receipt that still holds its target and needs reconciliation."""
        if row['status'] in ('unknown', 'pending'):
            return True
        return row['status'] == 'failed' and row['operation'] != 'rebuild' and not row['resource_missing']

    def has_unresolved(self, operation: str, target: str) -> bool:
        with self._connect() as db:
            if db is None:
                return False
            return db.execute(
                f"""SELECT 1 FROM receipts WHERE scope = ? AND operation = ? AND target = ?
                    AND {_UNRESOLVED} LIMIT 1""",
                (self._binding(db), operation, target),
            ).fetchone() is not None

    def submission_lock(self, receipt: sqlite3.Row):
        return receipt_submission_lock(self._path.parent, receipt['marker'])

    def acknowledge(
        self, receipt: sqlite3.Row, recheck: Callable[[sqlite3.Row], dict], *, audit_path: str,
        allow_receipt_proof: bool = False, verify_current: Callable[[], object] | None = None,
        release_unverified: bool = False,
    ) -> dict:
        with self._connect() as db:
            reviewed = self._acknowledgement_candidate(db, receipt, allow_receipt_proof, release_unverified)
        disposition = recheck(reviewed)
        with self._connect() as db:
            current = self._acknowledgement_candidate(db, receipt, allow_receipt_proof, release_unverified)
            if dict(current) != dict(reviewed):
                raise ImageRecoveryError("The Hetzner receipt changed. Request a fresh acknowledgement review.")
            if verify_current is not None:
                verify_current()
            if self._resource_kind == 'volume' and allow_receipt_proof and not current['original_credential']:
                db.execute(
                    'INSERT OR IGNORE INTO receipt_credentials VALUES (?, ?)',
                    (current['marker'], self._credential),
                )
            append_disposition(db, current['marker'], current['scope'], disposition, audit_path=audit_path)
        return disposition

    def _acknowledgement_candidate(
        self, db: sqlite3.Connection | None, receipt: sqlite3.Row, allow_receipt_proof: bool,
        release_unverified: bool = False,
    ) -> sqlite3.Row:
        if release_unverified and self._resource_kind == 'volume':
            raise ImageRecoveryError("Volume receipts cannot be released without provider evidence.")
        if db is None:
            raise ImageRecoveryCredentialUnverified()
        scope = self._allow_write(db) if release_unverified else self._binding(db)
        current = self._by_marker(db, scope, receipt['marker'], receipt['operation'], receipt['target'])
        if release_unverified:
            if current is None or current['credential_verified']:
                raise ImageRecoveryError("This receipt can't be released without provider evidence.")
        elif current is None or (not current['credential_verified'] and not allow_receipt_proof):
            raise ImageRecoveryCredentialUnverified()
        eligible = self.releasable_status(current) if release_unverified else current['status'] in ('unknown', 'pending')
        if not eligible or current['operator_disposition'] is not None:
            raise ImageRecoveryError("This receipt has no unresolved submission eligible for acknowledgement.")
        return current

    def verify_receipt_credential(self, receipt: sqlite3.Row, resource_id: int) -> None:
        if self._resource_kind == 'volume' or receipt['operation'] not in ('create', 'clone'):
            raise ImageRecoveryCredentialUnverified()
        with self._connect() as db:
            if db is None:
                raise ImageRecoveryCredentialUnverified()
            scope = self._binding(db)
            current = self._by_marker(
                db, scope, receipt['marker'], receipt['operation'], receipt['target'],
            )
            field = 'image_id' if receipt['operation'] == 'create' else 'server_id'
            if current is None or current['accepted'] != 1 or current[field] != resource_id:
                raise ImageRecoveryCredentialUnverified()
            # An image may move projects. Access proves only this receipt.
            db.execute(
                'INSERT OR IGNORE INTO receipt_credentials VALUES (?, ?)',
                (current['marker'], self._credential),
            )

    def remember(self, receipt: sqlite3.Row, result: Mapping[str, Any], *, from_submission: bool = False) -> None:
        with self._connect() as db:
            if db is None:
                raise ImageRecoveryError("The local Hetzner recovery journal is missing.")
            scope = self._binding(db)
            current = self._by_marker(db, scope, receipt['marker'], receipt['operation'], receipt['target'])
            if current is None or current['status'] == 'prepared':
                raise ImageRecoveryError("The submitted Hetzner recovery receipt is no longer active.")
            if not current['credential_verified']:
                raise ImageRecoveryCredentialUnverified()
            if current['operator_disposition'] is not None:
                return
            volume = self._resource_kind == 'volume'
            created = 'image_id' if current['operation'] == 'create' else 'server_id'
            if volume:
                created = 'volume_id'
            status = result['status']
            if not from_submission:
                verified_volume_absence = (
                    volume and status == 'observed_absent' and current['action_id'] is None
                    and json.loads(current['review'])['operation'] == 'delete' and result.get('observed') == 'absent'
                )
                if current['accepted'] is None and status != 'unknown' and not verified_volume_absence:
                    raise ImageRecoveryError("Hetzner did not acknowledge the original submission.")
                if result.get(created) is not None and current[created] is None:
                    if volume or current['action_id'] is None or result.get('action_id') != current['action_id']:
                        raise ImageRecoveryError("The Hetzner result lacks a recorded submission identifier.")
                if current['action_id'] is None and result.get('action_id') is not None:
                    raise ImageRecoveryError("The Hetzner action was not recorded from the original submission.")
            id_fields = ('action_id', 'image_id', 'server_id')
            if volume:
                id_fields += ('volume_id',)
            for key in id_fields:
                provider_id = result.get(key)
                if provider_id is None:
                    continue
                if type(provider_id) is not int or provider_id <= 0:
                    raise ImageRecoveryError("The provider result has an invalid Hetzner ID.")
                if current[key] not in (None, provider_id):
                    raise ImageRecoveryError("The provider result conflicts with the recorded Hetzner IDs.")
            created_id = result.get(created) or current[created]
            if status == 'success' and (type(created_id) is not int or created_id <= 0):
                raise ImageRecoveryError("Hetzner did not identify the resource created by this submission.")
            if volume:
                db.execute(
                    """UPDATE receipts SET volume_id = COALESCE(volume_id, ?),
                           action_status = CASE WHEN action_status IN ('success', 'error') THEN action_status
                               ELSE COALESCE(?, action_status) END WHERE marker = ?""",
                    (result.get('volume_id'), result.get('action_status'), receipt['marker']),
                )
            db.execute(
                """UPDATE receipts SET action_id = COALESCE(action_id, ?),
                           image_id = COALESCE(image_id, ?), server_id = COALESCE(server_id, ?),
                           accepted = COALESCE(accepted, ?), resource_missing = MAX(resource_missing, ?),
                           status = CASE WHEN status IN ('failed', 'observed_absent', 'observed_state', 'not_sent')
                               OR ? = 'unknown' THEN status
                               WHEN ? = 'failed' THEN 'failed'
                               WHEN status = 'success' THEN status ELSE ? END
                   WHERE scope = ? AND marker = ?""",
                (result.get('action_id'), result.get('image_id'), result.get('server_id'),
                 result.get('accepted') if from_submission else None,
                 int(result.get('_resource_missing', False)), status, status, status,
                 scope, receipt['marker']),
            )

    @staticmethod
    def summary(row: sqlite3.Row) -> dict[str, Any]:
        result = {key: row[key] for key in _PUBLIC_FIELDS}
        result['accepted'] = None if row['accepted'] is None else bool(row['accepted'])
        if row['operator_disposition'] is not None:
            result['operator_disposition'] = json.loads(row['operator_disposition'])
        if row['status'] == 'failed' and ImageRecoveryJournal.releasable_status(row):
            result['requires_reconciliation'] = True
        return result

    def pending(
        self, summarize: Callable[[sqlite3.Row], dict[str, Any]] | None = None, *, include_unverified: bool = False,
    ) -> list[dict[str, Any]]:
        with self._connect() as db:
            if db is None:
                return []
            grouped = '' if include_unverified else "operation != 'grouped_server_create' AND "
            rows = self._receipts(
                db,
                f"""scope = ? AND {grouped}{_UNRESOLVED}
                   ORDER BY receipts.rowid DESC""",
                self._binding(db),
            ).fetchall()
            render = self.summary if summarize is None else summarize
            if include_unverified:
                return [
                    {**self.summary(row), 'credential_verified': False} if not row['credential_verified']
                    else render(row)
                    for row in rows
                    if row['operator_disposition'] is None
                    and (not row['credential_verified'] or row['operation'] != 'grouped_server_create')
                ]
            visible = [row for row in rows if row['credential_verified'] and row['operator_disposition'] is None]
            if rows and not any(row['credential_verified'] for row in rows):
                raise ImageRecoveryCredentialUnverified()
            return [render(row) for row in visible]
