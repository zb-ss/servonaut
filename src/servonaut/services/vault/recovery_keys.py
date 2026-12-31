"""Vault recovery keys: what one is signed with, and giving it the vault key.

A registered key opens nothing until the current vault key has been sealed to
it, so that is done when it is registered and, should that not have worked, by
later grant runs of the vault's owner.
"""
from __future__ import annotations

import base64
import logging
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from typing import Any

from servonaut.services.api_client import APIError

from . import crypto
from .display import command_word, terminal_safe
from .errors import VaultUserError
from .roster_pins import decode_b64
from .removed_keys import (
    Revocation, excluded_ids, listed_rows, may_remove, remove_command, revocation, unreadable_sentence,
)
from .team_vault_client import (
    TeamVaultClient,
    identity_signing_seed,
    require_current_grant,
)

MAX_LABEL_LENGTH = 100
LABEL_REFUSED = (
    f"a recovery key label has 1 to {MAX_LABEL_LENGTH} characters, no control characters "
    "and no blanks at its start or end"
)

logger = logging.getLogger(__name__)


@dataclass
class RecoveryKeyGrants:
    """Which recovery keys one request gave the vault key to."""

    granted: list[str] = field(default_factory=list)  # got it now
    ready: list[str] = field(default_factory=list)  # can open the vault, now or already
    failed: list[str] = field(default_factory=list)  # still cannot


class ShownRecoveryKey(str):
    """A printed recovery key for its one showing, with the short id that belongs on its sheet."""

    short_id: str

    def __new__(cls, printed: str, key_id: str) -> "ShownRecoveryKey":
        shown = super().__new__(cls, printed)
        shown.short_id = key_id
        return shown


def check_label(label: Any) -> None:
    if (
        not isinstance(label, str) or not 1 <= len(label) <= MAX_LABEL_LENGTH
        or label != label.strip() or terminal_safe(label) != label
    ):
        raise VaultUserError(LABEL_REFUSED)


def _sealing_key(row: Mapping[str, Any]) -> Any:
    """What the first format seals to; whatever else a row lists is nothing it uses."""
    return row.get("enc_public_key")


def keys_of_reported_identities(
    vault: Mapping[str, Any], escrow_ids: Collection[str], reported: Collection[str], *,
    now: Mapping[str, Any] | None, signers: Mapping[str, str] | None = None,
    public_keys: Callable[[Mapping[str, Any]], Any] = _sealing_key,
) -> list[dict[str, str]]:
    """Which of the recovery keys in *escrow_ids* were registered with an identity in *reported*.

    *vault* is the one these keys were checked in and sealed to from.  *signers*
    says whose signature was verified, where the list may name somebody else.
    *now* is the vault as it was read after that; ``None``: no read of it is that new.
    *public_keys* reads what the vault's format seals to from a row.

    Each row says what helps by one command.  A key is removed by its ID, so
    ``remove_command`` is there only where *now* still lists this very key under
    it (``""``: the reader may not remove it).  ``change_command``: it does not,
    so the vault key is changed again.  ``check_command``: nobody knows, so the
    list is looked at first.
    """
    signers, found = signers or {}, []
    vault_word = command_word(vault.get("vault_id"))
    for row in listed_rows(vault):
        escrow_id = str(row.get("escrow_id"))
        # A removed copy of a kept key shares its ID and is not that key.
        if escrow_id not in escrow_ids or revocation(row) is Revocation.REMOVED:
            continue
        if signers.get(escrow_id, str(row.get("owner_identity_id"))) not in reported:
            continue
        key = {"escrow_id": escrow_id, "label": str(row.get("label") or ""), "remove_command": ""}
        if now is None:
            key["check_command"] = f"`servonaut vault escrow list --vault {vault_word}`"
        elif not _still_listed(row, now, public_keys):
            key["change_command"] = f"`servonaut vault rotate --vault {vault_word}`"
        elif may_remove(vault):
            key["remove_command"] = remove_command(vault, escrow_id)
        found.append(key)
    return found


def _still_listed(
    row: Mapping[str, Any], vault: Mapping[str, Any], public_keys: Callable[[Mapping[str, Any]], Any],
) -> bool:
    """Whether the ID of *row* stands for this very key in *vault*, and for no other."""
    sealed_to = public_keys(row)
    under = [other for other in listed_rows(vault) if str(other.get("escrow_id")) == str(row.get("escrow_id"))
             and revocation(other) is not Revocation.REMOVED]
    return sealed_to is not None and bool(under) and all(public_keys(other) == sealed_to for other in under)


def signature_valid(vault_id: str, row: Mapping[str, Any], owner_public: bytes) -> bool:
    """Whether the registration of *row* was signed with *owner_public*'s identity."""
    message = crypto.escrow_message(
        vault_id, str(row["escrow_id"]), decode_b64(row["enc_public_key"], "escrow.enc_public_key"),
        str(row["label"]), str(row["owner_identity_id"]),
    )
    return crypto.verify(owner_public, message, decode_b64(row["signature"], "escrow.signature"))


def recovery_key_grant(
    vault: Mapping[str, Any], version: int, public_key: bytes, vault_key: bytes,
    escrow_id: str, enc_key: bytes, identity: Any,
) -> dict[str, str]:
    """The signed grant of one vault key version to one recovery key."""
    sealed = crypto.seal(vault_key, enc_key)
    message = crypto.grant_message(
        str(vault["vault_id"]), str(vault["scope"]), version, public_key, 0, escrow_id,
        crypto.sha256(enc_key), sealed, str(identity.identity_id),
    )
    return {
        "escrow_id": escrow_id,
        "sealed_private_key": base64.b64encode(sealed).decode(),
        "signature": base64.b64encode(crypto.sign(identity_signing_seed(identity), message)).decode(),
    }


def keys_needing_grant(vault: Mapping[str, Any], identity: Any) -> list[tuple[str, bytes]]:
    """The owner's own live recovery keys not known to hold the current vault key.

    Only keys registered by *identity* itself, with a signature that proves
    it: anyone else's, and an earlier identity's, stay as they are.
    """
    if vault.get("my_role") != "owner":
        return []
    public = crypto.public_from_seed(identity_signing_seed(identity))
    current = vault.get("current_version")
    keys: list[tuple[str, bytes]] = []
    for row in vault.get("escrow") or []:
        if (
            not isinstance(row, Mapping) or revocation(row) is Revocation.REMOVED
            or str(row.get("owner_identity_id")) != str(identity.identity_id)
        ):
            continue
        if revocation(row) is Revocation.UNREADABLE:
            raise VaultUserError(unreadable_sentence(vault, row, granting=True))
        # A service that does not say yet leaves it open: granting again is harmless.
        granted = row.get("granted_version")
        if type(granted) is int and type(current) is int and granted >= current:
            continue
        if signature_valid(str(vault["vault_id"]), row, public):
            keys.append((str(row["escrow_id"]), decode_b64(row["enc_public_key"], "escrow.enc_public_key")))
    return keys


async def grant_recovery_keys(
    vaults: TeamVaultClient, vault: Mapping[str, Any], keys: Collection[tuple[str, bytes]], identity: Any,
) -> RecoveryKeyGrants:
    """Seal the current vault key to *keys*; a vault key changed meanwhile is read once more.

    A key removed on this computer, or one that vanished and is listed again, is left out.
    """
    gone = excluded_ids(vaults, str(vault["vault_id"]))
    keys = [(escrow_id, enc_key) for escrow_id, enc_key in keys if escrow_id not in gone]
    if not keys:
        return RecoveryKeyGrants()
    try:
        answer = await _send(vaults, vault, keys, identity)
    except APIError as exc:
        if exc.code != "version_conflict":
            raise
        answer = await _send(vaults, await vaults.get_vault(str(vault["vault_id"])), keys, identity)
    return _outcome(answer, [escrow_id for escrow_id, _key in keys])


async def _send(
    vaults: TeamVaultClient, vault: Mapping[str, Any], keys: Collection[tuple[str, bytes]], identity: Any,
) -> Mapping[str, Any]:
    vault_key = vaults.open_my_grant(vault)
    require_current_grant(vault)
    # Nothing is sealed with a vault key that still has to be changed.
    vaults.require_no_key_change_due(str(vault["vault_id"]))
    may_write = getattr(vaults, "require_may_write", None)
    if may_write is not None:
        may_write(vault)
    version = int(vault["current_version"])
    record = next(item for item in vault["versions"] if int(item["version"]) == version)
    public_key = decode_b64(record["public_key"], "version.public_key")
    grants = [
        recovery_key_grant(vault, version, public_key, vault_key, escrow_id, enc_key, identity)
        for escrow_id, enc_key in keys
    ]
    return await vaults._signed(
        "POST", f"/api/v1/vaults/{vault['vault_id']}/grants",
        {"version": version, "grants": [], "escrow_grants": grants},
    )


def _outcome(answer: Mapping[str, Any], sent: list[str]) -> RecoveryKeyGrants:
    """What the answer says of each sent key; a request that succeeded proves nothing."""
    def rows(name: str) -> dict[str, Any]:
        listed = answer.get(name) if isinstance(answer, Mapping) else None
        return {str(row.get("escrow_id")): row.get("reason") for row in listed or [] if isinstance(row, Mapping)}

    accepted, skipped = rows("escrow_accepted"), rows("escrow_skipped")
    outcome = RecoveryKeyGrants()
    for escrow_id in sent:
        if escrow_id in accepted:
            outcome.granted.append(escrow_id)
            outcome.ready.append(escrow_id)
        elif skipped.get(escrow_id) == "already_granted":
            outcome.ready.append(escrow_id)
        elif skipped.get(escrow_id) != "unknown_escrow":  # removed meanwhile: nothing to do
            logger.warning("A vault recovery key was not given the vault key: %s", terminal_safe(skipped.get(escrow_id)))
            outcome.failed.append(escrow_id)
    return outcome
