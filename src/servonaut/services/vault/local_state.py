"""Authenticated local state used to detect server rollback attempts.

The vault API is not a source of trust.  This tiny store holds only public
trust anchors and monotonic counters; private key material lives in
``identity_store``.  It deliberately refuses symlinks and loose permissions
because its contents decide which server responses the client may accept.

Several processes write it, so every change goes through
:meth:`VaultLocalState.update`.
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
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from . import key_holders
from .errors import VaultUserError
from .format2_state import Format2State, discard_in, note_accepted
from .state_lock import remove_stale_temporaries, state_lock

# For a head recorded without saying what it was checked against.
_UNCHECKED = object()


logger = logging.getLogger(__name__)


#: A request for an identity reset without an answer: its link lasts a day at the service, and an hour on top.
_UNANSWERED_LAPSES_AFTER = 25 * 60 * 60
#: Resets noted per account: the one that waits and requests after it that got no answer.
_NOTES_KEPT = 3


def _reset_notes(state: Mapping[str, Any], user_id: int) -> list[dict[str, Any]]:
    notes = state.get("reset_devices")
    kept = notes.get(str(user_id)) if isinstance(notes, dict) else None
    rows = kept if isinstance(kept, list) else [kept]
    return [dict(note) for note in rows if isinstance(note, dict) and all(
        isinstance(note.get(name), str) and note.get(name) for name in ("identity_id", "device_id"))]


class LocalStateError(RuntimeError):
    """Raised when trusted local state is absent, malformed, or unsafe."""


class VaultHeadMovedError(LocalStateError):
    """The stored head is no longer the one a chain was checked against."""


class LocalStateChangedError(VaultUserError, LocalStateError):
    """Another writer got there first. The message is fixed client text."""


AUDIT_RAN_MEANWHILE = (
    "another Servonaut process checked the issuance log meanwhile; run the audit again"
)


class VaultLocalState(Format2State):
    """Persist public pins and monotonic version/revision observations."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or Path.home() / ".servonaut" / "vault" / "state.json"

    def load(self) -> dict[str, Any]:
        """Return the persisted state, or an empty state before first use."""
        if not self._path.exists():
            return self._with_held(
                {"v": 1, "identity_pins": {}, "vault_heads": {}, "item_revisions": {}, "ca_audit_heads": {}})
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
        return self._with_held(data)

    def update(self, change: Callable[[dict[str, Any]], None]) -> None:
        """Apply one caller's *change* to the state as it is now, and persist it.

        *change* edits the document in place and raises to refuse. It can run
        twice, so it must only depend on the document and its own arguments,
        and it must not wait for anything or call ``update`` again.
        """
        # Most calls repeat what is already recorded: those take no lock.
        with self._stored_only():
            if not _changed_by(change, self.load()):
                return
            _ensure_safe_directory(self._path.parent)
            with state_lock(self._path):
                state = self.load()
                if _changed_by(change, state):
                    self._write(state)

    def _write(self, state: dict[str, Any]) -> None:
        """Atomically persist an already validated public state document."""
        if not isinstance(state, dict) or state.get("v") != 1:
            raise LocalStateError("Refusing to save an unsupported local-state format")
        _ensure_safe_directory(self._path.parent)
        if self._path.exists():
            _require_safe_file(self._path)
        encoded = _encode(state)
        remove_stale_temporaries(self._path.parent, f".{self._path.name}.")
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
        key, now = str(user_id), int(time.time())
        dropped: list[bool] = []

        def tidy(state: dict[str, Any]) -> None:
            dropped.clear()
            notes = state.get("start_over_pending")
            if not isinstance(notes, dict) or notes.get(key) is None:
                return
            note = notes[key]
            if not _is_start_over_note(note, user_id):
                # Nothing can be settled from it, and it must not stand in the way for good.
                del notes[key]
                dropped.append(True)
                _drop_empty_notes(state)
                return
            for name in ("sent_at", "last_sent_at"):
                # A time that cannot be read, or lies ahead, counts as now, never as old.
                if not _is_time(note.get(name)) or note[name] > now:
                    note[name] = now

        self.update(tidy)
        if dropped:
            logger.warning("Dropping an unreadable note about a vault removal")
        notes = self.load().get("start_over_pending")
        note = notes.get(key) if isinstance(notes, dict) else None
        return dict(note) if note is not None and _is_start_over_note(note, user_id) else None

    def record_start_over_sent(self, request: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Note a removal about to be sent; returns that note and the one it replaces.

        The person is told of the earliest open request (``sent_at``); the last
        one sent (``last_sent_at``) decides how long the note is kept.
        """
        key, user_id = str(request["user_id"]), request["user_id"]
        result: list[Any] = []

        def record(state: dict[str, Any]) -> None:
            notes = _notes(state)
            earlier = notes.get(key)
            earlier = dict(earlier) if _is_start_over_note(earlier, user_id) else None
            # One whose vault was found gone is not a request still open.
            first = None if earlier is None or "seen_gone" in earlier else earlier.get("sent_at")
            sent_at = first if _is_time(first) and first <= request["last_sent_at"] else request["last_sent_at"]
            notes[key] = {**request, "sent_at": sent_at}
            result[:] = [dict(notes[key]), earlier]

        self.update(record)
        return result[0], result[1]

    def take_back_start_over_note(self, written: dict[str, Any], earlier: dict[str, Any] | None) -> None:
        """Undo :meth:`record_start_over_sent`, unless the note was changed since."""
        key = str(written["user_id"])

        def take_back(state: dict[str, Any]) -> None:
            notes = _notes(state)
            if notes.get(key) == written:
                if earlier is None:
                    del notes[key]
                else:
                    notes[key] = dict(earlier)
            _drop_empty_notes(state)

        self.update(take_back)

    def set_start_over_note(self, note: dict[str, Any]) -> None:
        self.update(lambda state: _notes(state).__setitem__(str(note["user_id"]), dict(note)))

    def clear_start_over_note(self, user_id: int) -> None:
        def clear(state: dict[str, Any]) -> None:
            _notes(state).pop(str(user_id), None)
            _drop_empty_notes(state)

        self.update(clear)

    def reset_device_notes(self, user_id: int) -> list[dict[str, Any]]:
        """The resets this account asked for that are still noted here, newest last."""
        return _reset_notes(self.load(), user_id)

    def reset_device_note(self, user_id: int) -> dict[str, str] | None:
        """The identity and device of the newest reset noted here."""
        notes = self.reset_device_notes(user_id)
        return {name: notes[-1][name] for name in ("identity_id", "device_id")} if notes else None

    @staticmethod
    def reset_request_unanswered(note: Mapping[str, Any]) -> bool:
        """Whether the request *note* was written for may still be answered."""
        asked = note.get("unanswered")
        return isinstance(asked, (int, float)) and 0 <= time.time() - asked < _UNANSWERED_LAPSES_AFTER

    def set_reset_device_note(
        self, user_id: int, identity_id: str, device_id: str, *, unanswered: bool = False,
    ) -> None:
        """Ids only: no key and no recovery key is noted.

        A request without an answer may never have arrived, so it is noted
        beside the earlier ones.  An answered one is the only reset there is.
        """
        note: dict[str, Any] = {"identity_id": identity_id, "device_id": device_id}
        if unanswered:
            note["unanswered"] = int(time.time())
        self._change_reset_notes(user_id, lambda notes: [
            *(row for row in notes if unanswered and row["identity_id"] != identity_id), note][-_NOTES_KEPT:])

    def set_reset_device_notes(self, user_id: int, notes: list[dict[str, Any]]) -> None:
        self._change_reset_notes(user_id, lambda _notes: notes)

    def _change_reset_notes(
        self, user_id: int, change: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
    ) -> None:
        """Read and write under one lock, so that no note of another window is lost."""
        self.update(lambda state: _put(
            state, "reset_devices", str(user_id), change(_reset_notes(state, user_id)) or None))

    def clear_reset_device_note(self, user_id: int, identity_id: str | None = None) -> None:
        """Drop the note of the reset that made *identity_id*, or every note."""
        self._change_reset_notes(user_id, lambda notes: [
            note for note in notes if identity_id is not None and note["identity_id"] != identity_id])

    def reported_grant_note(self, vault_id: str, state: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """The approval of a reported identity's grant that is not settled by a key change yet.

        A note that cannot be read is ``{"damaged": True}``: it approves
        nothing, and the key change it stands for is still due.
        """
        return _reported_note(self.load() if state is None else state, vault_id)

    def reported_grant_vault_ids(self) -> list[str]:
        notes = self.load().get("reported_grants")
        return sorted(notes) if isinstance(notes, dict) else []

    def set_reported_grant_note(self, vault_id: str, note: dict[str, Any] | None) -> None:
        self.update(lambda state: _put(state, "reported_grants", vault_id, note))

    def ask_before_access(self, vault_id: str) -> dict[str, Any] | None:
        """The mark left by such a key change: who was confirmed for this vault since.

        ``user_id`` is missing from a mark that cannot be read.
        """
        return _access_mark(self.load(), vault_id)

    def settle_reported_grant(self, vault_id: str, user_id: int, seen: Mapping[str, Any]) -> None:
        """Drop the note *seen* and leave the mark, in one write; a note changed since stays."""
        def settle(state: dict[str, Any]) -> None:
            if _reported_note(state, vault_id) != seen:
                return
            _put(state, "reported_grants", vault_id, None)
            _put(state, "ask_before_access", vault_id, {"user_id": user_id, "confirmed": []})

        self.update_once_accepted(settle)

    def accept_recovery(self, accepted: Any, note: Any) -> None:
        """What a recovery goes on with and the note of its key change, in one write before the request."""
        if (accepted.binding.vault_id, accepted.binding.escrow_id) != (note.vault_id, note.escrow_id):
            raise LocalStateError("Refusing to note one recovery as another")
        self.owe_recovery_key_change(note, also=lambda state: note_accepted(state, note.user_id, accepted))

    def owe_recovery_key_change(self, note: Any, *, also: Callable[[dict[str, Any]], None] | None = None) -> None:
        """The note of a recovery and, with it, the mark that everybody is asked about again.

        Both are written before the request goes out, and no answer takes the
        mark back: a refusal or an older grant listed again shows nothing about
        whether the request was carried out. A mark this account already has
        stays as it is, with its confirmations.
        """
        def mark(state: dict[str, Any]) -> None:
            _mark_everybody(state, note.vault_id, note.user_id)
            if also is not None:
                also(state)

        self.owe_rotation(note, also=mark)

    def ask_everybody_again(self, vault_id: str, user_id: int) -> None:
        """The same mark where the key change of a recovery made on another computer is finished."""
        self.update(lambda state: _mark_everybody(state, vault_id, user_id))

    def confirm_access(self, vault_id: str, user_id: int, fingerprint: str) -> None:
        """Remember that the person let this identity in; only a marked vault keeps track."""
        def confirm(state: dict[str, Any]) -> None:
            mark = _access_mark(state, vault_id)
            if mark is None or mark.get("user_id") not in (None, user_id):
                return  # another account's mark says nothing about this one
            known = mark["confirmed"] if mark.get("user_id") == user_id else []
            _put(state, "ask_before_access", vault_id,
                 {"user_id": user_id, "confirmed": sorted({*known, fingerprint})})

        self.update(confirm)

    def forget_vault(self, vault_id: str) -> None:
        """Drop what is stored about one removed vault, the pending note included.

        Its id is kept, so that the vault is not read as a new one if it is shown again.
        """
        def forget(state: dict[str, Any]) -> None:
            discard_in(state, vault_id)
            _put(state, "reported_grants", vault_id, None)
            _put(state, "ask_before_access", vault_id, None)
            notes = state.get("start_over_pending")
            if isinstance(notes, dict):
                for key, note in list(notes.items()):
                    if isinstance(note, dict) and note.get("vault_id") == vault_id:
                        del notes[key]
                _drop_empty_notes(state)

        self.update(forget)

    def pin_identity(self, user_id: int, fingerprint: str) -> None:
        """Pin a user's identity fingerprint on first verified observation."""
        if type(user_id) is not int or user_id < 1:
            raise LocalStateError("Identity user id must be a positive integer")
        key = str(user_id)

        def pin(state: dict[str, Any]) -> None:
            pins = state.setdefault("identity_pins", {})
            previous = pins.get(key)
            if previous is not None and previous != fingerprint:
                raise LocalStateError("Identity fingerprint changed and needs explicit confirmation")
            pins[key] = fingerprint

        self.update(pin)

    def record_vault_head(
        self, vault_id: str, version: int, record_hash: str, checked_against: object = _UNCHECKED,
        *, also: key_holders.Note | None = None,
    ) -> None:
        """Record a verified chain head, rejecting a rollback or a fork locally.

        *checked_against* is the stored ``(version, record_hash)`` the chain
        was verified against, or ``None`` when there was none. The head is
        only recorded while that one, or already the new one, is stored.
        """
        if type(version) is not int or version < 1 or not record_hash:
            raise LocalStateError("Invalid verified vault head")

        def record(state: dict[str, Any]) -> None:
            heads = state.setdefault("vault_heads", {})
            previous = heads.get(vault_id)
            stored = (previous.get("version"), previous.get("record_hash")) if isinstance(previous, dict) else None
            if checked_against is not _UNCHECKED and stored not in (checked_against, (version, record_hash)):
                raise VaultHeadMovedError("Vault version rollback detected")
            if isinstance(previous, dict):
                previous_version = previous.get("version")
                if type(previous_version) is not int or previous_version < 1:
                    raise LocalStateError("Stored vault head has an invalid version")
                if previous_version > version or (
                    previous_version == version and previous.get("record_hash") != record_hash
                ):
                    raise LocalStateError("Vault version rollback detected")
            heads[vault_id] = {"version": version, "record_hash": record_hash}
            if also is not None:  # who holds this head's key, in the same write
                also(state)

        self.update_once_accepted(record)

    def record_item_revision(self, item_id: str, revision: int) -> None:
        """Record a verified item revision, rejecting a rollback locally."""
        if type(revision) is not int or revision < 1:
            raise LocalStateError("Invalid verified item revision")

        def record(state: dict[str, Any]) -> None:
            revisions = state.setdefault("item_revisions", {})
            previous = revisions.get(item_id, 0)
            if type(previous) is not int or previous < 0:
                raise LocalStateError("Stored item revision is invalid")
            if previous > revision:
                raise LocalStateError("Vault item revision rollback detected")
            revisions[item_id] = revision

        self.update(record)

    def record_ca_audit_head(self, team_slug: str, head_hash: str, *, expected: str | None) -> None:
        """Persist an independently verified issuance-log head per team.

        *expected* is the head the audit started from. A head another audit
        recorded meanwhile may be newer, so it is not replaced.
        """
        if not isinstance(team_slug, str) or not team_slug:
            raise LocalStateError("CA audit team slug is invalid")
        if not isinstance(head_hash, str) or len(head_hash) != 44:
            raise LocalStateError("CA audit head hash is invalid")

        def record(state: dict[str, Any]) -> None:
            heads = state.setdefault("ca_audit_heads", {})
            if heads.get(team_slug) not in (expected, head_hash):
                raise LocalStateChangedError(AUDIT_RAN_MEANWHILE)
            heads[team_slug] = head_hash

        self.update(record)

    def record_break_glass_reports(self, keys: list[str], *, keep: int = 1000) -> None:
        """Remember which break-glass events were reported, so scans report each once."""
        if not all(isinstance(key, str) and key for key in keys):
            raise LocalStateError("break-glass report keys are invalid")

        def record(state: dict[str, Any]) -> None:
            known = [key for key in state.get("break_glass_reported", []) if isinstance(key, str)]
            known.extend(key for key in keys if key not in known)
            state["break_glass_reported"] = known[-keep:]

        self.update(record)


def _encode(state: dict[str, Any]) -> bytes:
    return json.dumps(state, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _changed_by(change: Callable[[dict[str, Any]], None], state: dict[str, Any]) -> bool:
    """Apply *change* to *state* and say whether that made a difference."""
    before = _encode(state)
    change(state)
    return _encode(state) != before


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
        os.chmod(path, stat.S_IMODE(info.st_mode) & 0o700)


def _require_safe_file(path: Path) -> None:
    """Reject symlinks, directories, and group/world-readable state files."""
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise LocalStateError("Vault state path is not a regular file")
    if info.st_mode & 0o077:
        raise LocalStateError("Vault state file permissions are too broad")


def _put(state: dict[str, Any], section: str, key: str, value: dict[str, Any] | list[Any] | None) -> None:
    """Set or drop one entry of an optional section; an empty or unreadable section goes."""
    entries = state.get(section)
    entries = dict(entries) if isinstance(entries, dict) else {}
    entries.pop(key, None)
    if value is not None:
        entries[key] = list(value) if isinstance(value, list) else dict(value)
    if entries:
        state[section] = entries
    else:
        state.pop(section, None)


def _reported_note(state: dict[str, Any], vault_id: str) -> dict[str, Any] | None:
    notes = state.get("reported_grants")
    if notes is None or (isinstance(notes, dict) and vault_id not in notes):
        return None
    note = notes[vault_id] if isinstance(notes, dict) else None
    return dict(note) if _is_reported_grant_note(note) else {"damaged": True}


def _mark_everybody(state: dict[str, Any], vault_id: str, user_id: int) -> None:
    found = _access_mark(state, vault_id)
    if found is None or found.get("user_id") not in (None, user_id):
        _put(state, "ask_before_access", vault_id, {"user_id": user_id, "confirmed": []})


def _access_mark(state: dict[str, Any], vault_id: str) -> dict[str, Any] | None:
    marks = state.get("ask_before_access")
    if marks is None or (isinstance(marks, dict) and vault_id not in marks):
        return None
    mark = marks[vault_id] if isinstance(marks, dict) else None
    if isinstance(mark, dict) and type(mark.get("user_id")) is int and isinstance(mark.get("confirmed"), list):
        return {"user_id": mark["user_id"], "confirmed": [str(value) for value in mark["confirmed"]]}
    return {"confirmed": []}


def _is_reported_grant_note(note: Any) -> bool:
    return isinstance(note, dict) and all(
        type(note.get(key)) is int and note[key] > 0 for key in ("user_id", "reported_user_id", "version")
    ) and all(isinstance(note.get(key), str) and note[key] for key in ("identity_id", "fingerprint"))
