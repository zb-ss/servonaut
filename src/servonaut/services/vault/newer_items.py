"""Items of a vault of the newer format, and what is remembered of every item.

The reading rule itself is the one of :mod:`.items`; this module has what
differs by format (how an item key is wrapped), what a signature of a reported
identity is worth, and the "seen" records that are kept from the moment this app
takes part in the newer format, for vaults of either format.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from . import crypto, newer_grants
from .identity_map import identities_of
from .chain import FORMAT_ONE, VerifiedChain
from .errors import VaultUserError, item_refusal
from .formats import format_for
from .newer_vault import own_identity
from .rewrap_rule import Former, Seen, Signers, contradicts_seen, seen_record
from .roster_pins import decode_b64
from .team_vault_client import VaultChangedMeanwhileError, VaultItemNotTrustedError

if TYPE_CHECKING:
    from .team_vault_client import TeamVaultClient

logger = logging.getLogger(__name__)

# The first byte of an item key wrapped the newer way, and both sizes of one.
_NEWER_WRAP, _NEWER_WRAP_BYTES, _FIRST_WRAP_BYTES = 2, 73, 80


class VaultItemRefused(VaultItemNotTrustedError):
    """An item that is not used; the message names it, says why and what to do.

    A failed check of what the service sent, not a locked vault.
    """

    user_message_safe = True

    def __init__(self, item_id: str, code: str) -> None:
        super().__init__(item_refusal(item_id, code))
        self.item_id, self.code = item_id, code


def switched_on(client: Any) -> bool:
    """Whether this app takes part in the newer format at all."""
    return getattr(getattr(client, "_switch", None), "ready", False) is True


def chain_of(client: Any, vault_id: str) -> VerifiedChain | None:
    """The chain of a vault last read the newer way; ``None`` for every other one."""
    return client.newer_chain(vault_id)


def refuse_no_access(vault: Mapping[str, Any], chain: VerifiedChain) -> None:
    """A write needs access under the newest vault key; say who gives it."""
    grant = vault.get("my_grant")
    if not isinstance(grant, Mapping) or grant.get("version") != chain.head.version:
        raise VaultUserError(item_refusal("", "no_access"))


@contextmanager
def naming(chain: VerifiedChain | None, item_id: str) -> Iterator[None]:
    """In a vault of the newer format, a failed check of an item says which item it was."""
    try:
        yield
    except VaultItemRefused:
        raise
    except (crypto.VaultCryptoError, crypto.IntegrityError, ValueError):
        if chain is None:
            raise
        # Without the cause, which could hold what was decrypted.
        raise VaultItemRefused(item_id, "unreadable") from None


# --- What differs by format ------------------------------------------------------


def check_format(client: Any, chain: VerifiedChain | None, item_id: str, wrapped: Any) -> bytes:
    """The wrapped item key, refused if it is missing or of the other format."""
    if wrapped is None and switched_on(client):
        raise VaultItemRefused(item_id, "no_key")
    key = decode_b64(wrapped, "item.wrapped_item_key")
    newer = len(key) == _NEWER_WRAP_BYTES and key[0] == _NEWER_WRAP
    if chain is not None and chain.format != FORMAT_ONE:
        if not newer:
            raise VaultItemRefused(item_id, "older_format" if len(key) == _FIRST_WRAP_BYTES else "unreadable")
    elif newer and switched_on(client):
        raise VaultItemRefused(item_id, "newer_item")
    return key


def check_key_version(chain: VerifiedChain, item_id: str, key_version: int) -> None:
    if key_version > chain.head.version:
        raise VaultChangedMeanwhileError()
    if key_version < chain.head.version:
        raise VaultItemRefused(item_id, "key_version")


def wrap_message(
    chain: VerifiedChain | None, vault_id: str, item_id: str, revision: int, key_version: int,
    wrapped: bytes, ciphertext_hash: bytes, signer_id: str,
) -> bytes:
    """What the wrapper of an item key signs, in the format of the vault."""
    if chain is None:
        return crypto.item_wrap_message_from_hash(
            vault_id, item_id, revision, key_version, wrapped, ciphertext_hash, signer_id)
    version = chain.version(key_version)
    return format_for(version).wrap_message(
        version, item_id=item_id, revision=revision, wrapped_item_key=wrapped,
        ciphertext_sha256=ciphertext_hash, wrapper_identity_id=signer_id)


def unwrap(chain: VerifiedChain, vault_key: bytes, wrapped: bytes, item_id: str, revision: int) -> bytes:
    try:
        return format_for(chain.head).unwrap_item_key(
            vault_key, chain.head, wrapped, item_id=item_id, revision=revision)
    except crypto.IntegrityError as exc:
        raise VaultItemRefused(item_id, "unreadable") from exc


def wrap(chain: VerifiedChain, vault_key: bytes, item_key: bytes, item_id: str, revision: int) -> bytes:
    return format_for(chain.head).wrap_item_key(
        vault_key, chain.head, item_key, item_id=item_id, revision=revision)


def reported(client: Any, chain: VerifiedChain | None, vault: Mapping[str, Any]) -> set[str]:
    """Signers whose signatures do not count in a newer vault: reported now, or ever seen so."""
    identities = identities_of(vault)
    if chain is None or not isinstance(identities, Mapping):
        return set()
    return client.roster.reported(vault, identities)


# --- What was seen ------------------------------------------------------------


def refuse_contradiction(client: TeamVaultClient, vault_id: str, item: Mapping[str, Any]) -> None:
    """Refuse an item older than, or other than, what was accepted on this computer."""
    item_id = str(item.get("item_id"))
    state = client._state
    if int(item["revision"]) < state.load().get("item_revisions", {}).get(item_id, 0):
        raise VaultItemRefused(item_id, "older_revision")
    code = contradicts_seen(item, state.items_seen(vault_id).get(item_id))
    if code is not None:
        raise VaultItemRefused(item_id, "older_revision" if code == "older_revision" else "other_content")


def seen_revision(client: Any, item_id: str) -> int:
    """The highest revision of an item that any record of this computer holds."""
    tables = client._state.load().get("items_seen", {})
    return max((
        entry.get("revision", 0) for table in tables.values() if isinstance(table, Mapping)
        for key, entry in table.items() if key == item_id and isinstance(entry, Mapping)
    ), default=0)


def record_written(client: TeamVaultClient, vault: Mapping[str, Any], item: Mapping[str, Any]) -> None:
    """Remember what was just saved; the save stands even if the record cannot be written."""
    try:
        record(client, vault, [item])
    except Exception as exc:  # the next read checks the item again
        logger.warning("A saved vault item was not recorded as seen: %s", type(exc).__name__)


def record(client: TeamVaultClient, vault: Mapping[str, Any], items: list[Mapping[str, Any]]) -> None:
    """Remember items that passed the reading rule, or that were just written.

    For a vault of the newer format a record that cannot be written refuses the
    item; for one of the first format the read stays what it was without it.
    """
    vault_id = str(vault["vault_id"])
    newer = chain_of(client, vault_id)
    try:
        refused = _record(client, vault, newer, items)
    except Exception as exc:
        if newer is not None:
            raise
        logger.debug("Vault items were not recorded as seen: %s", type(exc).__name__)
        return
    if newer is not None and refused:
        item_id, why = next(iter(refused.items()))
        raise VaultItemRefused(item_id, "older_revision" if why.value == "older" else "other_content")


def _record(
    client: TeamVaultClient, vault: Mapping[str, Any], newer: VerifiedChain | None,
    items: list[Mapping[str, Any]],
) -> dict[str, Any]:
    me = own_identity(client)
    if me is None or not items:
        return {}
    vault_id = str(vault["vault_id"])
    chain = newer or client._verified_chain(vault, vault_id)
    signers = _signers(client, vault, me)
    seen: dict[str, Seen] = {}
    for item in items:
        made = seen_record(item, chain.head, signers, passed_reading_rule=True)
        if made is not None:
            seen[str(item["item_id"])] = made
    return client._state.record_items_seen(vault_id, seen)


def _signers(client: TeamVaultClient, vault: Mapping[str, Any], me: Any) -> Signers:
    """The current members, and the earlier identities that are pinned."""
    current = newer_grants.signers(client, vault, me)
    held = {member.identity.identity_id for member in current.members} | {me.identity_id}
    identities = identities_of(vault) or {}
    former = []
    for identity_id, wire in identities.items():
        if str(identity_id) in held or not client._pins.is_pinned(wire) or client.roster.waits(wire):
            continue
        former.append(Former(newer_grants.trusted(client, wire)))
    return Signers(
        members=current.members, former=tuple(former), me=me.public,
        compromised_fingerprints=current.compromised_fingerprints,
        compromised_signing_keys=current.compromised_signing_keys,
    )
