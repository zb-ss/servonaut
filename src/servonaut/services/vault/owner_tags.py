"""The owner tags of a vault recovery key, as the vault lists them.

A tag shows, with the printed key alone, that an identity is its owner's.  The
service cannot check one, so everything about the list is judged here.  A tag
is looked at only for an identity the caller asks about.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from . import crypto, crypto_v2
from .chain import OwnIdentity, VaultRefused, wire_bytes
from .removed_keys import Revocation, revocation

#: A list longer than this counts as none at all.  An honest one holds an entry
#: per identity the owner ever had.
MAX_LISTED = 64


def listed_tags(record: Any) -> dict[str, bytes | None]:
    """Identity id to the tag a recovery key lists for it; ``None``: it cannot be one."""
    entries = record.get("owner_tags") if isinstance(record, Mapping) else None
    if not isinstance(entries, list) or len(entries) > MAX_LISTED:
        return {}
    tags: dict[str, bytes | None] = {}
    for entry in entries:
        identity_id = entry.get("identity_id") if isinstance(entry, Mapping) else None
        if not isinstance(identity_id, str):
            continue
        if identity_id in tags:  # two for one identity: neither can be believed
            tags[identity_id] = None
            continue
        try:
            tags[identity_id] = wire_bytes(entry.get("owner_tag"), crypto.FINGERPRINT_BYTES)
        except VaultRefused:
            tags[identity_id] = None
    return tags


def record_of(records: Iterable[Any], escrow_id: str) -> Mapping[str, Any]:
    """The listed record of one recovery key, a live one before any other."""
    matching = [row for row in records if isinstance(row, Mapping) and row.get("escrow_id") == escrow_id]
    live = [row for row in matching if revocation(row) is Revocation.LIVE]
    return (live or matching or [{}])[0]


def tag_state(
    record: Any, secret: bytes, *, vault_id: str, scope: str, escrow_id: str, user_id: int, identity_id: str,
    fingerprint: bytes, keys_fingerprint: bytes | None,
) -> str:
    """``verified``, ``missing`` or ``wrong``, for one identity of the person's own account.

    The fingerprints are those of the keys the caller checked.
    """
    tags = listed_tags(record)
    if identity_id not in tags:
        return "missing"
    tag = tags[identity_id]
    if tag is None or keys_fingerprint is None:
        return "wrong"
    try:
        verifies = crypto_v2.recovery_owner_tag_verifies(
            secret, tag, vault_id=vault_id, scope=scope, escrow_id=escrow_id, user_id=user_id,
            identity_id=identity_id, fingerprint=fingerprint, keys_fingerprint=keys_fingerprint)
    except crypto.VaultCryptoError:
        return "wrong"
    return "verified" if verifies else "wrong"


def own_tag(secret: bytes, *, vault_id: str, scope: str, escrow_id: str, me: OwnIdentity) -> bytes:
    """The tag of the identity unlocked here."""
    return crypto_v2.recovery_owner_tag(
        secret, vault_id=vault_id, scope=scope, escrow_id=escrow_id, user_id=me.user_id,
        identity_id=me.identity_id, fingerprint=me.fingerprint, keys_fingerprint=me.with_keys.keys_fingerprint)
