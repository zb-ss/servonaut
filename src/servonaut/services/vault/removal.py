"""Remove a personal vault that nothing can open, so an empty one can take its place.

A removal is for good. Everything is read again right before the request, this
computer checks by itself that it cannot open the vault, and anything unclear
means that nothing is removed. The request is never sent a second time by
itself. After a request without a usable answer only a refusal by the service
proves that nothing was removed; a vault that is still there may yet go, so
the note about the request is kept until reading the vault settles it.
"""
from __future__ import annotations

import base64
import contextlib
import logging
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Optional

from servonaut.services.api_client import APIError, VaultFormatRequiredError
from servonaut.services.retry_after import retry_after_seconds, wait_text
from servonaut.utils.validation import ValidationError

from . import crypto, newer_grants, newer_items, newer_start_over
from .app_update import needs_app_update, update_needed_message
from .chain import VaultRefused
from .display import shown_text, terminal_safe
from .errors import (
    NO_LOCAL_IDENTITY, EarlierRemovalFinished, StartOverRefused, loggable_failure, vault_failure_reason,
)
from .identity_store import IdentityStoreError
from .newer_vault import takes_newer_path
from .own_bindings import servers_using_vault
from .auto_bind import is_personal_server
from .personal_targets import instance_target
from .team_vault_client import identity_encryption_public, identity_encryption_secret
from .start_over import (
    is_closed,
    offer_after_reading,
    CONFIRM_PHRASE,
    ESCROW,
    RECOVERY_KEY_EXISTS,
    STILL_OPENABLE,
    DiscardPreview,
    RemovalCounts,
    StartOverConfirmation,
    StartOverResult,
    StartOverReview,
    UnreadableAnswer,
    confirm_word,
    offer,
    personal_state,
    parse_access_recovery,
)

logger = logging.getLogger(__name__)

PERSONAL_VAULT_NAME = "Personal"
# Refusal codes of the service that have a sentence of their own.
_SERVICE_CODES = {
    "vault_still_openable": "vault_still_openable", "recovery_key_exists": "recovery_key_exists",
    "version_conflict": "version_conflict", "invalid_signature": "invalid_signature",
    "concurrent_change": "concurrent_change",
    "no_identity": "no_identity", "identity_unconfirmed": "identity_unconfirmed",
    "identity_compromised": "identity_compromised", "mfa_required": "mfa_required",
    "step_up_required": "mfa_required", "vault_read_only": "vault_read_only",
    "feature_disabled": "feature_disabled", "rate_limited": "rate_limited", "not_found": "vault_gone",
}
_OFFER_CODES = {"has_grant": STILL_OPENABLE}
# A gateway that gave up waiting says nothing about what the service did.
_UNSETTLED_STATUSES = frozenset({408, 499})
# How long a request that got no answer is still expected to be carried out.
_NOTE_KEPT_SECONDS = 24 * 60 * 60
# Which start of the app a note was last read by.
_RUN = uuid.uuid4().hex
_GIVE_UP_RECOVERY_KEY = "recovery_key"
_GIVE_UP_RECOVERED = "recovered"
_GIVE_UP_REFUSALS = {
    (_GIVE_UP_RECOVERY_KEY,): RECOVERY_KEY_EXISTS,
    (_GIVE_UP_RECOVERED,): "recovered_key_exists",
    (_GIVE_UP_RECOVERY_KEY, _GIVE_UP_RECOVERED): "recovery_and_recovered_key_exist",
}


@dataclass(frozen=True)
class _Checked:
    """A vault that may be removed, as it was just read."""

    vault: Mapping[str, Any]
    preview: DiscardPreview
    # What the person has to give up, see ``StartOverReview.give_up``.
    give_up: tuple[str, ...]
    recovery_key_labels: tuple[str, ...]
    # Who was checked: only this identity signs, for this account.
    identity: Any
    user_id: int
    # What has to be typed to confirm.
    word: str
    # Of a vault of the newer format only, see ``StartOverReview``.
    newer: bool = False
    recovery_keys: tuple[tuple[str, str, str], ...] = ()
    recovery_started: bool = False


def seen_gone_in_this_run(note: Mapping[str, Any]) -> bool:
    """Whether this run already found the noted vault gone once; the next start reads it again."""
    return note.get("seen_gone") == _RUN


def _wait(exc: APIError) -> str:
    """When to try again after a rate limit."""
    return wait_text(retry_after_seconds(exc))


def _refusal(exc: BaseException) -> StartOverRefused:
    """Why a read before the request stops it."""
    if isinstance(exc, IdentityStoreError) and str(exc) == NO_LOCAL_IDENTITY:
        return StartOverRefused("no_local_identity")
    if isinstance(exc, APIError) and exc.code in _SERVICE_CODES:
        code = _SERVICE_CODES[exc.code]
        return StartOverRefused(code, _wait(exc) if code == "rate_limited" else "")
    return StartOverRefused("could_not_check", vault_failure_reason(exc))


def check_chain(vault: Mapping[str, Any], stored_head: object) -> bytes:
    """The record hash of the current version, if the chain links up as far as it can be checked.

    The signatures of an earlier identity cannot be verified any more; the
    numbering, the links and the hashes can, and so can the head this computer
    saw before.

    Raises:
        StartOverRefused: the chain does not fit together.
    """
    try:
        records = []
        previous = bytes(32)
        for number, wire in enumerate(vault["versions"], start=1):
            public_key, prev_hash, record, signature = (
                base64.b64decode(wire[name], validate=True)
                for name in ("public_key", "prev_hash", "record_hash", "signature")
            )
            message = crypto.version_message(
                str(vault["vault_id"]), str(vault["scope"]), number, public_key, prev_hash,
                str(wire["creator_identity_id"]),
            )
            if (wire["version"], prev_hash, record) != (number, previous, crypto.record_hash(message, signature)):
                raise StartOverRefused("vault_unverified")
            records.append(record)
            previous = record
        if not records or vault["current_version"] != len(records):
            raise StartOverRefused("vault_unverified")
        if stored_head is not None:
            if not isinstance(stored_head, Mapping):
                raise StartOverRefused("vault_unverified")
            version = stored_head["version"]
            if not 1 <= version <= len(records) or records[version - 1].hex() != stored_head["record_hash"]:
                raise StartOverRefused("vault_unverified")
        return previous
    except (KeyError, TypeError, ValueError, crypto.VaultCryptoError) as exc:
        raise StartOverRefused("vault_unverified") from exc


def recovery_key_labels(vault: Mapping[str, Any]) -> tuple[str, ...]:
    """The labels of the vault's recovery keys that are still in use, escaped.

    Only a revocation time says that a key is no longer in use: an entry that
    cannot be read counts as in use. No list at all is an older service without
    recovery keys.
    """
    entries = vault.get("escrow", [])
    if not isinstance(entries, list):
        raise StartOverRefused("unreadable_answer")
    readable = [entry if isinstance(entry, Mapping) else {} for entry in entries]
    return tuple(
        shown_text(entry.get("label") or "") for entry in readable if not is_revoked(entry)
    )


def is_revoked(entry: Mapping[str, Any]) -> bool:
    revoked_at = entry.get("revoked_at")
    return isinstance(revoked_at, str) and bool(revoked_at)


@contextlib.contextmanager
def _minding_earlier_request(sent_at: Optional[int]) -> Iterator[None]:
    """A refusal ends only the attempt it answers; say so while an earlier one is open."""
    try:
        yield
    except StartOverRefused as refusal:
        if sent_at is None:
            raise
        raise refusal.while_earlier_unanswered() from refusal.__cause__


class StartOverFlow:
    """One review, removal or clean-up, on the command service's own parts."""

    def __init__(self, service: Any) -> None:
        self._service = service

    # -- review -----------------------------------------------------------

    async def review(self, vault_id: str, servers: Sequence[Mapping[str, Any]]) -> StartOverReview:
        """What a removal would take.

        Raises:
            EarlierRemovalFinished: an earlier request whose answer was lost did remove a vault.
        """
        finished = await self.finish_pending()
        if finished is not None:
            raise EarlierRemovalFinished(finished)
        sent_at = await self._unanswered_since()
        with _minding_earlier_request(sent_at):
            checked = await self._check(vault_id)
        preview = checked.preview
        name = checked.vault.get("name")
        names_read = await self._server_names(vault_id, servers)
        can_create = self._service.can_create_personal_vault()
        blocker = await self._new_vault_blocker(checked) if checked.newer and can_create else ""
        return StartOverReview(
            vault_id=vault_id, vault_name=name if isinstance(name, str) else "",
            confirm_word=checked.word, version=preview.version, record_hash=preview.record_hash,
            give_up=checked.give_up, mfa_required=preview.mfa_required,
            would_remove=preview.would_remove, items_by_type=preview.items_by_type,
            ssh_key_fingerprints=preview.ssh_key_fingerprints,
            servers=names_read,
            servers_may_be_incomplete=(
                names_read is not None and len(names_read) != preview.would_remove.credential_bindings
            ),
            recovery_key_labels=checked.recovery_key_labels,
            can_create_new_vault=can_create and not blocker,
            earlier_request_unanswered=sent_at,
            newer=checked.newer, recovery_keys=checked.recovery_keys,
            recovery_started=checked.recovery_started, new_vault_blocker=blocker,
        )

    async def _new_vault_blocker(self, checked: _Checked) -> str:
        """What is known before the removal to stand in the way of the new vault."""
        vaults = self._service.vaults
        try:
            if vaults._switch.ready and newer_grants.is_exposed(vaults, checked.identity):
                return "identity_exposed"
            if not vaults._state.newer_account(checked.user_id):
                return ""
            answer = await self._service.api.get("/api/v1/vault/identity/me")
            taken = answer["settings"]["format2"]["upgrades_enabled"] is True
        except Exception as exc:  # noqa: BLE001 - creating then says what is there
            logger.info("Could not tell whether a new vault can be made (%s)", loggable_failure(exc))
            return ""
        return "" if taken and vaults._switch.usable() else "newer_unavailable"

    async def _unanswered_since(self) -> Optional[int]:
        """When an unsettled request of this account was sent; None without one.

        Read by account: a locked key store does not make the request go away.
        """
        note = self._service.state.start_over_note(await self._service._user_id())
        return None if note is None or "seen_gone" in note else int(note["sent_at"])

    async def _server_names(
        self, vault_id: str, inventory: Sequence[Mapping[str, Any]],
    ) -> Optional[tuple[str, ...]]:
        """The own servers bound to this vault, by the names the inventory shows; None when unread."""
        try:
            targets = await servers_using_vault(self._service.api, vault_id)
        except Exception as exc:  # noqa: BLE001 - the review says that it could not read them
            logger.info("Could not read which servers use a vault (%s)", loggable_failure(exc))
            return None
        names: dict[tuple[str, str], str] = {}
        for server in inventory:
            if not is_personal_server(server):
                continue
            try:
                names[instance_target(server)] = terminal_safe(server.get("name") or server.get("id") or "")
            except ValidationError:
                continue
        return tuple(names.get(target) or terminal_safe(f"{target[0]} {target[1]}") for target in targets)

    # -- the checks of a review and of a removal ----------------------------

    async def _check(self, vault_id: str) -> _Checked:
        """Read everything again and refuse unless this vault may be removed."""
        try:
            return await self._read_checked(vault_id)
        except StartOverRefused:
            raise
        except UnreadableAnswer as exc:
            raise StartOverRefused("unreadable_answer") from exc
        except Exception as exc:
            raise _refusal(exc) from exc

    async def _read_checked(self, vault_id: str) -> _Checked:
        service = self._service
        user_id = await service._user_id()
        status = await service.status()
        self._require_own_identity(status, user_id)
        try:
            vault = await service.vaults.fetch_vault(vault_id)
        except APIError as exc:
            if exc.status == 404:
                raise StartOverRefused("vault_gone") from exc
            raise
        except VaultRefused as exc:
            if exc.code != "vault_discarded":
                raise
            raise StartOverRefused("vault_gone") from exc  # removed from this computer
        if vault.get("kind") != "personal" or not service.items.is_own_personal_vault(vault):
            raise StartOverRefused("not_personal")
        switch = service.vaults._switch
        if needs_app_update(vault, switch):
            # An app that reads the newer format is here only without the library for it.
            reason = update_needed_message("Your personal vault").removesuffix(".") if switch.ready else ""
            raise StartOverRefused("needs_update", reason)
        newer = newer_items.switched_on(service.vaults) and takes_newer_path(
            vault, switch=switch, state=service.vaults._state)
        identity = service.store.identity
        if newer:
            # An open vault has no recovery state: it is told apart before that is asked.
            self._refuse_own_chain(vault, identity)
        # What the service says about access to a newer vault is not asked first.
        decision = offer_after_reading(vault, status) if newer else offer(vault, status, switch)
        if decision.kind == "not_offered":
            raise StartOverRefused(_OFFER_CODES.get(decision.reason, decision.reason))
        if newer:
            head = newer_start_over.current_record(vault, service.state.known_head(vault_id))
        else:
            head = check_chain(vault, service.state.load().get("vault_heads", {}).get(vault_id))
        recovered = self._holds_recovered_key(vault, identity)
        if newer and recovered:
            # Only a newer Servonaut writes such a grant, so updating is always the way out.
            raise StartOverRefused("vault_key_held")
        preview = await service.vaults.discard_preview(vault_id)
        if preview.blocked_by == STILL_OPENABLE:
            raise StartOverRefused(STILL_OPENABLE, from_service=True)
        if (preview.version, base64.b64decode(preview.record_hash)) != (vault["current_version"], head):
            raise StartOverRefused("version_conflict")
        labels = recovery_key_labels(vault)
        has_recovery_key = (
            preview.blocked_by == RECOVERY_KEY_EXISTS or bool(preview.escrow_ids)
            or bool(labels) or personal_state(vault) == ESCROW
        )
        give_up = tuple(reason for reason, holds in (
            (_GIVE_UP_RECOVERY_KEY, has_recovery_key), (_GIVE_UP_RECOVERED, recovered),
        ) if holds)
        if not newer:
            return _Checked(vault, preview, give_up, labels, identity, user_id, confirm_word(vault.get("name")))
        started = service.state.rotation_owed(vault_id, user_id)
        access = parse_access_recovery(vault.get("access_recovery"))
        named = (*preview.escrow_ids, *(access.escrow_ids if access else ()),
                 *((started.escrow_id,) if started else ()))
        keys = newer_start_over.keys_to_ask_about(vault, service.state, named)
        if has_recovery_key and not keys:
            # A key is counted and none can be asked about: no answer the person gives would do.
            raise StartOverRefused("unreadable_answer")
        if keys and _GIVE_UP_RECOVERY_KEY not in give_up:
            give_up = (_GIVE_UP_RECOVERY_KEY, *give_up)
        # The name is the service's word here, so it is never what has to be typed.
        return _Checked(
            vault, preview, give_up, labels, identity, user_id, CONFIRM_PHRASE, newer=True, recovery_keys=keys,
            recovery_started=started is not None)

    def _require_own_identity(self, status: Mapping[str, Any], user_id: int) -> None:
        """This computer holds the identity the account has now, and it is the signed-in account's."""
        identity = self._service.store.identity
        if identity is None and not self._service.store.has_persisted_identity():
            raise StartOverRefused("no_local_identity")
        if identity is None or identity.user_id != user_id:
            raise StartOverRefused("identity_not_ready")
        remote = status.get("remote")
        if not isinstance(remote, Mapping):
            raise StartOverRefused("identity_not_ready")
        if remote.get("pending_reset") is not None:
            raise StartOverRefused("reset_pending")
        current = remote.get("identity")
        if not isinstance(current, Mapping) or not self._service.vaults._matches_local_identity(current, identity):
            raise StartOverRefused("identity_not_ready")
        trust = current.get("trust_status")
        if trust != "confirmed":
            raise StartOverRefused(
                "identity_compromised" if trust == "compromised" else "identity_unconfirmed"
            )

    def _holds_recovered_key(self, vault: Mapping[str, Any], identity: Any) -> bool:
        """This computer's own reading, whatever the service says about access.

        Refuses when this identity can open the vault. True when its grant, of
        this or an earlier version, decrypts although it cannot be verified.
        """
        self._refuse_own_chain(vault, identity)
        grant = vault.get("my_grant")
        if grant is None:
            return False
        decrypts = newer_start_over.grant_decrypts(vault, grant, identity) \
            if newer_items.switched_on(self._service.vaults) else None
        if decrypts is not None:
            return decrypts
        try:
            self._service.vaults.open_my_grant(vault)
        except crypto.IntegrityError:
            return self._grant_decrypts(vault, grant, identity)
        raise StartOverRefused(STILL_OPENABLE)

    @staticmethod
    def _refuse_own_chain(vault: Mapping[str, Any], identity: Any) -> None:
        """No honest chain of a personal vault has an earlier identity sign after the current one."""
        if any(row["creator_identity_id"] == identity.identity_id for row in vault["versions"]):
            raise StartOverRefused(STILL_OPENABLE, opens_here=vault.get("my_grant") is not None)

    @staticmethod
    def _grant_decrypts(vault: Mapping[str, Any], grant: object, identity: Any) -> bool:
        try:
            version = next(row for row in vault["versions"] if row["version"] == grant["version"])
            sealed, public_key = (
                base64.b64decode(value, validate=True)
                for value in (grant["sealed_private_key"], version["public_key"])
            )
        except (KeyError, TypeError, ValueError, StopIteration) as exc:
            raise StartOverRefused("vault_unverified") from exc
        try:
            crypto.open_grant(
                sealed, identity_encryption_public(identity), identity_encryption_secret(identity), public_key,
            )
        except crypto.IntegrityError:
            return False
        return True

    # -- removal ------------------------------------------------------------

    async def start(self, confirmation: StartOverConfirmation) -> StartOverResult:
        finished = await self.finish_pending()
        if finished is not None and finished.vault_id == confirmation.vault_id:
            return await self._confirmed_new_vault(finished, confirmation)
        with _minding_earlier_request(await self._unanswered_since()):
            checked = await self._check(confirmation.vault_id)
            self._require_answers(confirmation, checked)
            result = await self._send(confirmation, checked)
        self._clean_up(result.vault_id, checked.user_id, result.removed)
        return await self._confirmed_new_vault(result, confirmation)

    @staticmethod
    def _require_answers(confirmation: StartOverConfirmation, checked: _Checked) -> None:
        """The answers belong to what would be removed now, and say all that is needed."""
        preview = checked.preview
        shown = (
            confirmation.version, confirmation.record_hash, confirmation.would_remove,
            dict(confirmation.items_by_type), sorted(confirmation.ssh_key_fingerprints),
            set(confirmation.give_up), sorted(confirmation.recovery_key_labels),
        )
        current = (
            preview.version, preview.record_hash, preview.would_remove,
            dict(preview.items_by_type), sorted(preview.ssh_key_fingerprints),
            set(checked.give_up), sorted(checked.recovery_key_labels),
        )
        if shown != current:
            raise StartOverRefused("version_conflict")
        if confirmation.typed_name != checked.word:
            raise StartOverRefused("name_mismatch")
        if not checked.give_up:
            return
        # Every key asked about by itself; a changed list is a new question.
        answered = tuple(sorted(confirmation.lost_keys)) == tuple(sorted(checked.recovery_keys))
        if confirmation.gives_up is not True or not answered:
            raise StartOverRefused(_GIVE_UP_REFUSALS[checked.give_up])
        if _GIVE_UP_RECOVERY_KEY in checked.give_up and preview.mfa_required:
            raise StartOverRefused("mfa_required")

    async def _send(self, confirmation: StartOverConfirmation, checked: _Checked) -> StartOverResult:
        """Sign and send once. Whatever happens, never assume and never send again."""
        preview, identity, user_id = checked.preview, checked.identity, checked.user_id
        vault_id = confirmation.vault_id
        held = self._service.store.identity
        if held is None or (held.identity_id, held.user_id) != (identity.identity_id, identity.user_id):
            raise StartOverRefused("identity_not_ready")
        # The service is told about a recovery key only; nothing else is its concern.
        lost = _GIVE_UP_RECOVERY_KEY in checked.give_up and confirmation.gives_up is True
        signature = crypto.sign(bytes(identity.signing_seed), crypto.discard_message(
            vault_id, preview.version, base64.b64decode(preview.record_hash), identity.identity_id, lost,
        ))
        written, earlier = self._write_note(user_id, preview, newer=checked.newer)
        try:
            removed = await self._service.vaults.discard_vault(
                vault_id, version=preview.version, recovery_key_lost=lost, signature=signature,
            )
        except APIError as exc:
            status = exc.status or 0
            refused = exc.code in _SERVICE_CODES or (400 <= status < 500 and status not in _UNSETTLED_STATUSES)
            if refused and exc.status != 404:
                self._take_back_note(written, earlier)
                code = _SERVICE_CODES.get(exc.code, "refused")
                reason = _wait(exc) if code == "rate_limited" else vault_failure_reason(exc)
                raise StartOverRefused(code, reason, from_service=True) from exc
            outcome = "already_removed" if exc.status == 404 else "removed"
            return await self._settle(vault_id, outcome, exc)
        except Exception as exc:
            return await self._settle(vault_id, "removed", exc)
        return self._result(vault_id, "removed", removed)

    def _write_note(
        self, user_id: int, preview: DiscardPreview, *, newer: bool,
    ) -> tuple[dict[str, Any], Optional[dict[str, Any]]]:
        """Remember what is about to be removed; without the note nothing is sent.

        Returns the note written and that of an earlier request still unsettled, if any.
        """
        try:
            return self._service.state.record_start_over_sent({
                "user_id": user_id, "vault_id": preview.vault_id,
                "version": preview.version, "record_hash": preview.record_hash,
                "last_sent_at": int(time.time()),
                # For such a vault one answer that it is gone is not believed for good.
                **({"newer": True} if newer else {}),
            })
        except Exception as exc:
            raise StartOverRefused("could_not_check", vault_failure_reason(exc)) from exc

    def _take_back_note(self, written: dict[str, Any], earlier: Optional[dict[str, Any]]) -> None:
        """This request was refused; an earlier one without an answer may still be carried out."""
        try:
            self._service.state.take_back_start_over_note(written, earlier)
        except Exception as exc:  # noqa: BLE001 - the newer note settles the same vault
            logger.warning("Could not restore the note about a vault removal (%s)", loggable_failure(exc))

    async def _settle(self, vault_id: str, outcome: str, cause: Exception) -> StartOverResult:
        """The request got no usable answer: read what is there."""
        logger.warning("Removing a vault got no usable answer (%s)", loggable_failure(cause))
        gone = await self._is_gone(vault_id)
        if gone is None:
            raise StartOverRefused("outcome_unknown") from cause
        if not gone:
            raise StartOverRefused("outcome_pending") from cause
        return self._result(vault_id, outcome, None)

    async def _is_gone(self, vault_id: str) -> Optional[bool]:
        """Whether the vault is gone by id and from the list, or there; None when that is unclear."""
        vaults = self._service.vaults
        try:
            if self._service.state.was_discarded(vault_id) is True:
                return True  # another run has settled it
            try:
                await vaults.fetch_vault(vault_id)
                return False
            except VaultFormatRequiredError:
                return False  # there, in a format this version cannot read
            except APIError as exc:
                if exc.status != 404:
                    raise
            listed = any(row.get("vault_id") == vault_id for row in await vaults.list_vaults())
        except Exception as exc:  # noqa: BLE001 - unreadable is its own answer
            logger.info("Could not read whether a vault is gone (%s)", loggable_failure(exc))
            return None
        # The two reads disagree: neither is believed.
        return None if listed else True

    async def owes_finishing(self) -> bool:
        """Whether :meth:`finish_pending` would finish a removal here; changes nothing."""
        service = self._service
        if not service.start_over_unsettled():
            return False
        user_id = await service._user_id()
        held = service.store.identity
        if held is None or held.user_id != user_id:
            return False
        note = service.state.start_over_note(user_id)
        if note is None:
            return False
        gone = await self._is_gone(note["vault_id"])
        if gone is None:
            raise StartOverRefused("outcome_unknown")
        return gone and "seen_gone" not in note

    async def finish_pending(self) -> Optional[StartOverResult]:
        """Settle a removal whose answer never arrived, for the signed-in account only."""
        service = self._service
        if service.store.identity is None:
            return None
        user_id = await service._user_id()
        # Both the note and the signing identity have to be this account's: to
        # another account the vault would merely look gone.
        held = service.store.identity
        if held is None or held.user_id != user_id:
            return None
        note = service.state.start_over_note(user_id)
        if note is None:
            return None
        vault_id = note["vault_id"]
        if seen_gone_in_this_run(note):
            return None
        gone = await self._is_gone(vault_id)
        if gone is None:
            raise StartOverRefused("outcome_unknown")
        if "seen_gone" in note:  # said when it was first seen; this read ends it
            if gone:
                self._forget(vault_id, user_id, None)
            self._drop_note(user_id)
            return None
        if not gone:
            if time.time() - note["last_sent_at"] > _NOTE_KEPT_SECONDS:
                logger.warning("A request to remove a vault got no answer and the vault is still there a day "
                               "later; the request is no longer waited for")
                self._drop_note(user_id)
            return None
        self._clean_up(vault_id, user_id, None)
        return self._result(vault_id, "already_removed", None)

    # -- after the removal ----------------------------------------------------

    @staticmethod
    def _result(vault_id: str, outcome: str, removed: Optional[RemovalCounts]) -> StartOverResult:
        return StartOverResult(vault_id, outcome, removed, "not_asked")

    def _drop_note(self, user_id: int) -> None:
        try:
            self._service.state.clear_start_over_note(user_id)
        except Exception as exc:  # noqa: BLE001 - the next run reads the vault and settles the note
            logger.warning("Could not remove the note about a vault removal (%s)", loggable_failure(exc))

    def _clean_up(self, vault_id: str, user_id: int, removed: Optional[RemovalCounts]) -> None:
        """Forget this vault here. A failure keeps the note, so a later run tries again.

        Without an answer to the request a newer vault is kept on record, and the
        note with it, until a later start finds it gone as well.
        """
        try:
            note = self._service.state.start_over_note(user_id)
            if removed is None and note is not None and note.get("newer") and note["vault_id"] == vault_id:
                self._service.state.set_start_over_note({**note, "seen_gone": _RUN})
                self._service.forget_removed_vault(vault_id, user_id, memory_key_retired=None, keep_records=True)
                return
        except Exception as exc:  # noqa: BLE001 - the vault is gone: that is what gets reported
            logger.warning("Could not note that a removed vault is gone (%s)", loggable_failure(exc))
            return
        self._forget(vault_id, user_id, removed)

    def _forget(self, vault_id: str, user_id: int, removed: Optional[RemovalCounts]) -> None:
        try:
            self._service.forget_removed_vault(
                vault_id, user_id,
                memory_key_retired=None if removed is None else removed.memory_key_retired,
            )
        except Exception as exc:  # noqa: BLE001 - the vault is gone: that is what gets reported
            logger.warning("Could not drop local records of a removed vault (%s)", loggable_failure(exc))

    async def _confirmed_new_vault(
        self, result: StartOverResult, confirmation: StartOverConfirmation,
    ) -> StartOverResult:
        if confirmation.create_new_vault is not True:
            return result
        return await self.add_new_vault(result)

    async def add_new_vault(self, result: StartOverResult) -> StartOverResult:
        """Create the empty vault that takes the removed one's place, when the plan allows.

        An account has one personal vault: one made elsewhere since the removal
        is returned as ``exists`` instead.
        """
        existing = await self._existing_personal_vault(result.vault_id)
        if existing is not None:
            return self._with_existing(result, existing)
        if not self._service.can_create_personal_vault():
            return replace(result, new_vault="not_in_plan")
        try:
            created = await self._service.create_vault(team=None, name=PERSONAL_VAULT_NAME, grant_policy="auto")
        except Exception as exc:  # noqa: BLE001 - the old vault is gone either way
            existing = await self._existing_personal_vault(result.vault_id)  # made while this one was tried
            if existing is not None:
                return self._with_existing(result, existing)
            logger.warning("The new vault was not created (%s)", loggable_failure(exc))
            reported = isinstance(exc, APIError) and exc.code == "identity_compromised"
            return replace(
                result, new_vault="identity_reported" if reported else "failed",
                new_vault_error=vault_failure_reason(exc),
            )
        new_id = str(created.get("vault_id"))
        if new_id == result.vault_id or self._service.state.was_discarded(new_id) is True:
            return replace(result, new_vault="failed",
                           new_vault_error="the service answered with the ID of a removed vault")
        return replace(result, new_vault="created", new_vault_id=new_id)

    async def _existing_personal_vault(self, removed_id: str) -> Optional[Mapping[str, Any]]:
        """The account's own personal vault; None when there is none, or that cannot be read."""
        try:
            for row in await self._service.vaults.list_vaults():
                if (row.get("vault_id") != removed_id and row.get("kind") == "personal"
                        and self._service.items.is_own_personal_vault(row)):
                    return row
        except Exception as exc:  # noqa: BLE001 - creating then says what is there
            logger.info("Could not read whether there is a personal vault (%s)", loggable_failure(exc))
        return None

    @staticmethod
    def _with_existing(result: StartOverResult, vault: Mapping[str, Any]) -> StartOverResult:
        name = vault.get("name")
        return replace(
            result, new_vault="exists", new_vault_id=str(vault.get("vault_id")),
            new_vault_name=name if isinstance(name, str) and name else PERSONAL_VAULT_NAME,
            new_vault_closed=is_closed(vault), new_vault_error=None,
        )
