"""Authenticated local state used to detect server rollback attempts.

The vault API is not a source of trust.  This tiny store holds only public
trust anchors and monotonic counters; private key material lives in
``identity_store``.  It deliberately refuses symlinks and loose permissions
because its contents decide which server responses the client may accept.
"""
from __future__ import annotations

import json
import logging
import math
import os
import stat
import tempfile
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


class LocalStateError(RuntimeError):
    """Raised when trusted local state is absent, malformed, or unsafe."""


class VaultLocalState:
    """Persist public pins and monotonic version/revision observations."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or Path.home() / ".servonaut" / "vault" / "state.json"

    def load(self) -> dict[str, Any]:
        """Return the persisted state, or an empty state before first use."""
        if not self._path.exists():
            return {"v": 1, "identity_pins": {}, "vault_heads": {}, "item_revisions": {}, "ca_audit_heads": {}}
        _require_safe_file(self._path)
        try:
            with self._path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise LocalStateError("Vault local state cannot be read safely") from exc
        if not isinstance(data, dict) or data.get("v") != 1:
            raise LocalStateError("Vault local state has an unsupported format")
        for key in ("identity_pins", "vault_heads", "item_revisions", "ca_audit_heads"):
            if not isinstance(data.get(key, {}), dict):
                raise LocalStateError("Vault local state has an invalid shape")
        return data

    def save(self, state: dict[str, Any]) -> None:
        """Atomically persist an already validated public state document."""
        if not isinstance(state, dict) or state.get("v") != 1:
            raise LocalStateError("Refusing to save an unsupported local-state format")
        _ensure_safe_directory(self._path.parent)
        if self._path.exists():
            _require_safe_file(self._path)
        encoded = json.dumps(state, separators=(",", ":"), sort_keys=True).encode("utf-8")
        fd, temporary_name = tempfile.mkstemp(
            dir=self._path.parent,
            prefix=f".{self._path.name}.",
            suffix=".tmp",
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, self._path)
            os.chmod(self._path, 0o600)
        except BaseException:
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
            raise

    def start_over_note(self, user_id: int) -> dict[str, Any] | None:
        """This account's vault removal that was sent and not yet settled here, if any."""
        notes = self.load().get("start_over_pending")
        note = notes.get(str(user_id)) if isinstance(notes, dict) else None
        if note is None:
            return None
        if _is_start_over_note(note, user_id):
            now = int(time.time())
            unknown = {
                key: now for key in ("sent_at", "last_sent_at")
                if not _is_time(note.get(key)) or note[key] > now
            }
            if unknown:
                # A time that cannot be read, or lies ahead, counts as now, never as old.
                note = {**note, **unknown}
                self.set_start_over_note(note)
            return dict(note)
        # Nothing can be settled from it, and it must not stand in the way for good.
        logger.warning("Dropping an unreadable note about a vault removal")
        self.clear_start_over_note(user_id)
        return None

    def set_start_over_note(self, note: dict[str, Any]) -> None:
        self._change(lambda state: _notes(state).__setitem__(str(note["user_id"]), dict(note)))

    def clear_start_over_note(self, user_id: int) -> None:
        def clear(state: dict[str, Any]) -> None:
            _notes(state).pop(str(user_id), None)
            _drop_empty_notes(state)

        self._change(clear)

    def reported_grant_note(self, vault_id: str) -> dict[str, Any] | None:
        """The approval of a reported identity's grant that is not settled by a key change yet.

        A note that cannot be read is ``{"damaged": True}``: it approves
        nothing, and the key change it stands for is still due.
        """
        notes = self.load().get("reported_grants")
        if notes is None or (isinstance(notes, dict) and vault_id not in notes):
            return None
        note = notes[vault_id] if isinstance(notes, dict) else None
        return dict(note) if _is_reported_grant_note(note) else {"damaged": True}

    def reported_grant_vault_ids(self) -> list[str]:
        notes = self.load().get("reported_grants")
        return sorted(notes) if isinstance(notes, dict) else []

    def set_reported_grant_note(self, vault_id: str, note: dict[str, Any] | None) -> None:
        self._change(lambda state: _put(state, "reported_grants", vault_id, note))

    def ask_before_access(self, vault_id: str) -> dict[str, Any] | None:
        """The mark left by such a key change: who was confirmed for this vault since.

        ``user_id`` is missing from a mark that cannot be read.
        """
        marks = self.load().get("ask_before_access")
        if marks is None or (isinstance(marks, dict) and vault_id not in marks):
            return None
        mark = marks[vault_id] if isinstance(marks, dict) else None
        if isinstance(mark, dict) and type(mark.get("user_id")) is int and isinstance(mark.get("confirmed"), list):
            return {"user_id": mark["user_id"], "confirmed": [str(value) for value in mark["confirmed"]]}
        return {"confirmed": []}

    def settle_reported_grant(self, vault_id: str, user_id: int) -> None:
        """Drop the note and leave the mark, in one write."""
        def settle(state: dict[str, Any]) -> None:
            _put(state, "reported_grants", vault_id, None)
            _put(state, "ask_before_access", vault_id, {"user_id": user_id, "confirmed": []})

        self._change(settle)

    def confirm_access(self, vault_id: str, user_id: int, fingerprint: str) -> None:
        """Remember that the person let this identity in; only a marked vault keeps track."""
        mark = self.ask_before_access(vault_id)
        if mark is None:
            return
        confirmed = sorted({*(mark["confirmed"] if mark.get("user_id") == user_id else []), fingerprint})
        self._change(lambda state: _put(
            state, "ask_before_access", vault_id, {"user_id": user_id, "confirmed": confirmed},
        ))

    def forget_vault(self, vault_id: str) -> None:
        """Drop what is stored about one removed vault, the pending note included."""
        def forget(state: dict[str, Any]) -> None:
            state.get("vault_heads", {}).pop(vault_id, None)
            _put(state, "reported_grants", vault_id, None)
            _put(state, "ask_before_access", vault_id, None)
            notes = _notes(state)
            for key, note in list(notes.items()):
                if isinstance(note, dict) and note.get("vault_id") == vault_id:
                    del notes[key]
            _drop_empty_notes(state)

        self._change(forget)

    def _change(self, change: Callable[[dict[str, Any]], None]) -> None:
        state = self.load()
        change(state)
        self.save(state)

    def pin_identity(self, user_id: int, fingerprint: str) -> None:
        """Pin a user's identity fingerprint on first verified observation."""
        if type(user_id) is not int or user_id < 1:
            raise LocalStateError("Identity user id must be a positive integer")
        state = self.load()
        pins = state["identity_pins"]
        key = str(user_id)
        previous = pins.get(key)
        if previous is not None and previous != fingerprint:
            raise LocalStateError("Identity fingerprint changed and needs explicit confirmation")
        pins[key] = fingerprint
        self.save(state)

    def record_vault_head(self, vault_id: str, version: int, record_hash: str) -> None:
        """Record a verified chain head, rejecting a rollback locally."""
        if type(version) is not int or version < 1 or not record_hash:
            raise LocalStateError("Invalid verified vault head")
        state = self.load()
        previous = state["vault_heads"].get(vault_id)
        if isinstance(previous, dict):
            previous_version = previous.get("version")
            if type(previous_version) is not int or previous_version < 1:
                raise LocalStateError("Stored vault head has an invalid version")
            if previous_version > version:
                raise LocalStateError("Vault version rollback detected")
        state["vault_heads"][vault_id] = {"version": version, "record_hash": record_hash}
        self.save(state)

    def record_item_revision(self, item_id: str, revision: int) -> None:
        """Record a verified item revision, rejecting a rollback locally."""
        if type(revision) is not int or revision < 1:
            raise LocalStateError("Invalid verified item revision")
        state = self.load()
        previous = state["item_revisions"].get(item_id, 0)
        if type(previous) is not int or previous < 0:
            raise LocalStateError("Stored item revision is invalid")
        if previous > revision:
            raise LocalStateError("Vault item revision rollback detected")
        state["item_revisions"][item_id] = revision
        self.save(state)

    def record_ca_audit_head(self, team_slug: str, head_hash: str) -> None:
        """Persist an independently verified issuance-log head per team."""
        if not isinstance(team_slug, str) or not team_slug:
            raise LocalStateError("CA audit team slug is invalid")
        if not isinstance(head_hash, str) or len(head_hash) != 44:
            raise LocalStateError("CA audit head hash is invalid")
        state = self.load()
        state.setdefault("ca_audit_heads", {})[team_slug] = head_hash
        self.save(state)

    def record_break_glass_reports(self, keys: list[str], *, keep: int = 1000) -> None:
        """Remember which break-glass events were reported, so scans report each once."""
        if not all(isinstance(key, str) and key for key in keys):
            raise LocalStateError("break-glass report keys are invalid")
        state = self.load()
        known = [key for key in state.get("break_glass_reported", []) if isinstance(key, str)]
        known.extend(key for key in keys if key not in known)
        state["break_glass_reported"] = known[-keep:]
        self.save(state)


def _notes(state: dict[str, Any]) -> dict[str, Any]:
    """The pending removals by account id."""
    notes = state.get("start_over_pending")
    if not isinstance(notes, dict):
        notes = state["start_over_pending"] = {}
    return notes


def _drop_empty_notes(state: dict[str, Any]) -> None:
    if not state.get("start_over_pending"):
        state.pop("start_over_pending", None)


def _is_start_over_note(note: object, user_id: int) -> bool:
    if not isinstance(note, dict) or note.get("user_id") != user_id:
        return False
    vault_id, version = note.get("vault_id"), note.get("version")
    if not isinstance(vault_id, str) or not isinstance(note.get("record_hash"), str):
        return False
    try:
        uuid.UUID(vault_id)
    except ValueError:
        return False
    return type(version) is int and version >= 1


def _is_time(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _ensure_safe_directory(path: Path) -> None:
    """Create a private, non-symlinked state directory."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise LocalStateError("Vault state directory is not a real directory")
    if info.st_mode & 0o077:
        os.chmod(path, 0o700)


def _require_safe_file(path: Path) -> None:
    """Reject symlinks, directories, and group/world-readable state files."""
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise LocalStateError("Vault state path is not a regular file")
    if info.st_mode & 0o077:
        raise LocalStateError("Vault state file permissions are too broad")


def _put(state: dict[str, Any], section: str, key: str, value: dict[str, Any] | None) -> None:
    """Set or drop one entry of an optional section; an empty or unreadable section goes."""
    entries = state.get(section)
    entries = dict(entries) if isinstance(entries, dict) else {}
    entries.pop(key, None)
    if value is not None:
        entries[key] = dict(value)
    if entries:
        state[section] = entries
    else:
        state.pop(section, None)


def _is_reported_grant_note(note: Any) -> bool:
    return isinstance(note, dict) and all(
        type(note.get(key)) is int and note[key] > 0 for key in ("user_id", "reported_user_id", "version")
    ) and all(isinstance(note.get(key), str) and note[key] for key in ("identity_id", "fingerprint"))
