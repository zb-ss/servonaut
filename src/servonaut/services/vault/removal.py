"""Remove a personal vault that nothing can open, so an empty one can take its place.

A removal is for good. Everything is read again right before the request, this
computer checks by itself that it cannot open the vault, and anything unclear
means that nothing is removed. The request is never sent a second time by
itself: a lost answer is settled by reading the vault and the list.
"""
from __future__ import annotations

import base64
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Optional

from servonaut.services.api_client import APIError
from servonaut.utils.validation import ValidationError

from . import crypto
from .display import terminal_safe
from .errors import StartOverRefused, loggable_failure, vault_failure_reason
from .own_bindings import servers_using_vault
from .auto_bind import is_personal_server
from .personal_targets import instance_target
from .start_over import (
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
)

logger = logging.getLogger(__name__)

PERSONAL_VAULT_NAME = "Personal"
# Refusal codes of the service that have a sentence of their own.
_SERVICE_CODES = {
    "vault_still_openable": "vault_still_openable", "recovery_key_exists": "recovery_key_exists",
    "version_conflict": "version_conflict", "invalid_signature": "invalid_signature",
    "no_identity": "no_identity", "identity_unconfirmed": "identity_unconfirmed",
    "identity_compromised": "identity_compromised", "mfa_required": "mfa_required",
    "step_up_required": "mfa_required", "vault_read_only": "vault_read_only",
    "feature_disabled": "feature_disabled", "rate_limited": "rate_limited", "not_found": "vault_gone",
}
_OFFER_CODES = {"has_grant": STILL_OPENABLE}
# A gateway that gave up waiting says nothing about what the service did.
_UNSETTLED_STATUSES = frozenset({408, 499})


@dataclass(frozen=True)
class _Checked:
    """A vault that may be removed, as it was just read."""

    vault: Mapping[str, Any]
    preview: DiscardPreview
    needs_lost_statement: bool


def _refusal(exc: BaseException) -> StartOverRefused:
    """Why a read before the request stops it."""
    if isinstance(exc, APIError) and exc.code in _SERVICE_CODES:
        return StartOverRefused(_SERVICE_CODES[exc.code])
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
        if isinstance(stored_head, Mapping):
            version = stored_head["version"]
            if not 1 <= version <= len(records) or records[version - 1].hex() != stored_head["record_hash"]:
                raise StartOverRefused("vault_unverified")
        return previous
    except (KeyError, TypeError, ValueError, crypto.VaultCryptoError) as exc:
        raise StartOverRefused("vault_unverified") from exc


class StartOverFlow:
    """One review, removal or clean-up, on the command service's own parts."""

    def __init__(self, service: Any) -> None:
        self._service = service

    # -- review -----------------------------------------------------------

    async def review(self, vault_id: str, servers: Sequence[Mapping[str, Any]]) -> StartOverReview:
        checked = await self._check(vault_id)
        preview = checked.preview
        name = checked.vault.get("name")
        return StartOverReview(
            vault_id=vault_id, vault_name=name if isinstance(name, str) else "",
            confirm_word=confirm_word(name), version=preview.version, record_hash=preview.record_hash,
            needs_lost_statement=checked.needs_lost_statement, mfa_required=preview.mfa_required,
            would_remove=preview.would_remove, items_by_type=preview.items_by_type,
            ssh_key_fingerprints=preview.ssh_key_fingerprints,
            servers=await self._server_names(vault_id, servers),
            can_create_new_vault=self._service.can_create_personal_vault(),
        )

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
        if vault.get("kind") != "personal" or not service.items.is_own_personal_vault(vault):
            raise StartOverRefused("not_personal")
        decision = offer(vault, status)
        if decision.kind == "not_offered":
            raise StartOverRefused(_OFFER_CODES.get(decision.reason, decision.reason))
        stored = service.state.load().get("vault_heads", {}).get(vault_id)
        head = check_chain(vault, stored)
        if self._can_open(vault):
            raise StartOverRefused(STILL_OPENABLE)
        preview = await service.vaults.discard_preview(vault_id)
        if preview.blocked_by == STILL_OPENABLE:
            raise StartOverRefused(STILL_OPENABLE)
        if (preview.version, base64.b64decode(preview.record_hash)) != (vault["current_version"], head):
            raise StartOverRefused("version_conflict")
        has_recovery_key = (
            preview.blocked_by == RECOVERY_KEY_EXISTS or bool(preview.escrow_ids)
            or personal_state(vault) == ESCROW
        )
        return _Checked(vault, preview, has_recovery_key)

    def _require_own_identity(self, status: Mapping[str, Any], user_id: int) -> None:
        """This computer holds the identity the account has now, and it is the signed-in account's."""
        identity = self._service.store.identity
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

    def _can_open(self, vault: Mapping[str, Any]) -> bool:
        """This computer's own reading, whatever the service says about access."""
        grant = vault.get("my_grant")
        if grant is None:
            return False
        if vault["versions"][-1]["creator_identity_id"] == self._service.store.identity.identity_id:
            return True
        try:
            self._service.vaults.open_my_grant(vault)
        except crypto.IntegrityError:
            return False
        return True

    # -- removal ------------------------------------------------------------

    async def start(self, confirmation: StartOverConfirmation) -> StartOverResult:
        finished = await self.finish_pending()
        if finished is not None and finished.vault_id == confirmation.vault_id:
            return await self._with_new_vault(finished, confirmation)
        checked = await self._check(confirmation.vault_id)
        self._require_answers(confirmation, checked)
        user_id = await self._service._user_id()
        result = await self._send(confirmation, checked, user_id)
        self._clean_up(result.vault_id, user_id)
        return await self._with_new_vault(result, confirmation)

    @staticmethod
    def _require_answers(confirmation: StartOverConfirmation, checked: _Checked) -> None:
        """The answers belong to this very vault and version, and say all that is needed."""
        preview = checked.preview
        if (confirmation.version, confirmation.record_hash) != (preview.version, preview.record_hash):
            raise StartOverRefused("version_conflict")
        if confirmation.typed_name != confirm_word(checked.vault.get("name")):
            raise StartOverRefused("name_mismatch")
        if not checked.needs_lost_statement:
            return
        if confirmation.recovery_key_lost is not True:
            raise StartOverRefused(RECOVERY_KEY_EXISTS)
        if preview.mfa_required:
            raise StartOverRefused("mfa_required")

    async def _send(
        self, confirmation: StartOverConfirmation, checked: _Checked, user_id: int,
    ) -> StartOverResult:
        """Sign and send once. Whatever happens, never assume and never send again."""
        preview, identity = checked.preview, self._service.store.identity
        vault_id = confirmation.vault_id
        # Without a recovery key there is nothing to give up, so the statement is not sent.
        lost = checked.needs_lost_statement and confirmation.recovery_key_lost is True
        signature = crypto.sign(bytes(identity.signing_seed), crypto.discard_message(
            vault_id, preview.version, base64.b64decode(preview.record_hash), identity.identity_id, lost,
        ))
        self._write_note(user_id, preview)
        try:
            removed = await self._service.vaults.discard(
                vault_id, version=preview.version, recovery_key_lost=lost, signature=signature,
            )
        except APIError as exc:
            status = exc.status or 0
            refused = exc.code in _SERVICE_CODES or (400 <= status < 500 and status not in _UNSETTLED_STATUSES)
            if refused and exc.status != 404:
                self._drop_note(vault_id)
                raise StartOverRefused(
                    _SERVICE_CODES.get(exc.code, "refused"), vault_failure_reason(exc),
                ) from exc
            outcome = "already_removed" if exc.status == 404 else "removed"
            return await self._settle(vault_id, outcome, exc)
        except Exception as exc:
            return await self._settle(vault_id, "removed", exc)
        return self._result(vault_id, "removed", removed)

    def _write_note(self, user_id: int, preview: DiscardPreview) -> None:
        """Remember what is about to be removed; without the note nothing is sent."""
        try:
            self._service.state.set_start_over_note({
                "user_id": user_id, "vault_id": preview.vault_id,
                "version": preview.version, "record_hash": preview.record_hash,
            })
        except Exception as exc:
            raise StartOverRefused("could_not_check", vault_failure_reason(exc)) from exc

    async def _settle(self, vault_id: str, outcome: str, cause: Exception) -> StartOverResult:
        """The request got no usable answer: read what is there."""
        logger.warning("Removing a vault got no usable answer (%s)", loggable_failure(cause))
        gone = await self._is_gone(vault_id)
        if gone is None:
            raise StartOverRefused("outcome_unknown") from cause
        if not gone:
            self._drop_note(vault_id)
            raise StartOverRefused("not_removed") from cause
        return self._result(vault_id, outcome, None)

    async def _is_gone(self, vault_id: str) -> Optional[bool]:
        """Whether the vault is gone by id and from the list; None when that cannot be read."""
        vaults = self._service.vaults
        try:
            try:
                await vaults.fetch_vault(vault_id)
                return False
            except APIError as exc:
                if exc.status != 404:
                    raise
            return all(row.get("vault_id") != vault_id for row in await vaults.list_vaults())
        except Exception as exc:  # noqa: BLE001 - unreadable is its own answer
            logger.info("Could not read whether a vault is gone (%s)", loggable_failure(exc))
            return None

    async def finish_pending(self) -> Optional[StartOverResult]:
        """Settle a removal whose answer never arrived, for the signed-in account only."""
        service = self._service
        note = service.state.start_over_note()
        if note is None or service.store.identity is None:
            return None
        user_id = await service._user_id()
        # Both the note and the signing identity have to be this account's: to
        # another account the vault would merely look gone.
        if note.get("user_id") != user_id or service.store.identity.user_id != user_id:
            return None
        vault_id = str(note.get("vault_id"))
        gone = await self._is_gone(vault_id)
        if gone is None:
            raise StartOverRefused("outcome_unknown")
        if not gone:
            self._drop_note(vault_id)
            return None
        self._clean_up(vault_id, user_id)
        return self._result(vault_id, "already_removed", None)

    # -- after the removal ----------------------------------------------------

    @staticmethod
    def _result(vault_id: str, outcome: str, removed: Optional[RemovalCounts]) -> StartOverResult:
        return StartOverResult(vault_id, outcome, removed, "not_asked")

    def _drop_note(self, vault_id: str) -> None:
        try:
            self._service.state.clear_start_over_note(vault_id)
        except Exception as exc:  # noqa: BLE001 - the next run reads the vault and settles the note
            logger.warning("Could not remove the note about a vault removal (%s)", loggable_failure(exc))

    def _clean_up(self, vault_id: str, user_id: int) -> None:
        """Forget this vault here. A failure keeps the note, so a later run tries again."""
        try:
            self._service.forget_removed_vault(vault_id, user_id)
        except Exception as exc:  # noqa: BLE001 - the vault is gone: that is what gets reported
            logger.warning("Could not drop local records of a removed vault (%s)", loggable_failure(exc))

    async def _with_new_vault(
        self, result: StartOverResult, confirmation: StartOverConfirmation,
    ) -> StartOverResult:
        if confirmation.create_new_vault is not True:
            return result
        if not self._service.can_create_personal_vault():
            return replace(result, new_vault="not_in_plan")
        try:
            created = await self._service.create_vault(team=None, name=PERSONAL_VAULT_NAME, grant_policy="auto")
        except Exception as exc:  # noqa: BLE001 - the old vault is gone either way
            logger.warning("The new vault was not created (%s)", loggable_failure(exc))
            return replace(result, new_vault="failed", new_vault_error=vault_failure_reason(exc))
        return replace(result, new_vault="created", new_vault_id=str(created.get("vault_id")))
