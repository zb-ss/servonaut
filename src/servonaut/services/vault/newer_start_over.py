"""What starting over reads of a personal vault of the newer format.

After an identity reset such a vault cannot be verified on this computer: an
earlier identity signed its versions, and reading a personal vault across a
reset is not built.  So only what needs no identity is checked, that the chain
links up and agrees with what this computer saw, and whether a key of it is
held here is tried by decrypting alone.  Nothing here counts on what the
service says about who can open the vault.
"""
from __future__ import annotations

import base64
from collections.abc import Mapping
from typing import Any

from .errors import StartOverRefused
from . import crypto, crypto_v2, newer_grants
from .chain import FIRST_SIGHT, FORMAT_ONE, FORMAT_TWO
from .display import shown_text
from .errors import StartOverRefused
from .removed_keys import Revocation, listed_rows, revocation


def current_record(vault: Mapping[str, Any], known: Any) -> bytes:
    """The record hash of the current version, if the chain fits together.

    *known* is the head this computer stored, or ``FIRST_SIGHT``.  No signature
    is checked: the identity that made them is not the one here.

    Raises:
        StartOverRefused: the chain does not link up, or contradicts the stored head.
    """
    try:
        records: list[tuple[int, bytes]] = []
        previous = crypto.ZERO_HASH
        for number, wire in enumerate(vault["versions"], start=1):
            prev_hash, record, signature = (
                base64.b64decode(wire[name], validate=True) for name in ("prev_hash", "record_hash", "signature"))
            fields = (str(vault["vault_id"]), str(vault["scope"]), number)
            creator = str(wire["creator_identity_id"])
            if wire.get("key_commitment") is None:
                layout = FORMAT_ONE
                key = base64.b64decode(wire["public_key"], validate=True)
                message = crypto.version_message(*fields, key, prev_hash, creator)
            else:
                layout = FORMAT_TWO
                commitment = base64.b64decode(wire["key_commitment"], validate=True)
                message = crypto_v2.version_message(*fields, commitment, prev_hash, creator)
            stepped_back = bool(records) and layout < records[-1][0]
            if (wire["version"], prev_hash, record) != (number, previous, crypto.record_hash(message, signature)) \
                    or stepped_back:
                raise StartOverRefused("vault_unverified")
            records.append((layout, record))
            previous = record
        if not records or vault["current_version"] != len(records):
            raise StartOverRefused("vault_unverified")
        if known is not FIRST_SIGHT and not (
            1 <= known.version <= len(records) and records[known.version - 1] == (known.format, known.record_hash)
        ):
            raise StartOverRefused("vault_unverified")
        return previous
    except (KeyError, TypeError, ValueError, AttributeError, crypto.VaultCryptoError) as exc:
        raise StartOverRefused("vault_unverified") from exc


def grant_decrypts(vault: Mapping[str, Any], grant: Mapping[str, Any], identity: Any) -> bool | None:
    """Whether *grant* gives this identity the key its version commits to.

    ``None`` when the grant is for a version of the first format.  The signature
    is not checked: this only ever stands in the way of a removal.
    """
    try:
        version = next(row for row in vault["versions"] if row["version"] == grant["version"])
        if version.get("key_commitment") is None:
            return None
        sealed = base64.b64decode(grant["sealed_private_key"], validate=True)
        commitment = base64.b64decode(version["key_commitment"], validate=True)
    except (KeyError, TypeError, ValueError, AttributeError, StopIteration) as exc:
        raise StartOverRefused("vault_unverified") from exc
    me = newer_grants._from(identity)
    try:
        crypto_v2.open_grant(
            sealed, me.kem_seed, vault_id=str(vault["vault_id"]), scope=str(vault["scope"]),
            version=grant["version"], commitment=commitment, recipient_identity_id=me.identity_id,
            recipient_keys_fingerprint=me.with_keys.keys_fingerprint)
    except (crypto.VaultCryptoError, ValueError):
        return False
    return True


def keys_to_ask_about(vault: Mapping[str, Any], state: Any, listed_by_preview: tuple[str, ...]
) -> tuple[tuple[str, str, str], ...]:
    """Every recovery key a printed paper may belong to, as ``(id, public key, label)``.

    Those listed without a removal date, those the preview names beside them,
    and those this computer verified itself and did not remove.
    """
    found: dict[str, tuple[str, str, str]] = {}
    removed_rows = set()
    for row in listed_rows(vault):
        escrow_id = str(row.get("escrow_id"))
        # A key without an id cannot be asked about, and leaving it out would not be asking.
        if row.get("escrow_id") is None and revocation(row) is not Revocation.REMOVED:
            raise StartOverRefused("unreadable_answer")
        if revocation(row) is Revocation.REMOVED:
            removed_rows.add(escrow_id)
            continue
        public = str(row.get("kem_public_key") or row.get("enc_public_key") or "")
        found[escrow_id] = (escrow_id, public, shown_text(row.get("label") or ""))
    vault_id = str(vault["vault_id"])
    removed = state.removed_recovery_keys(vault_id)
    for escrow_id, known in state.known_recovery_keys(vault_id).items():
        if escrow_id not in found and escrow_id not in removed:
            found[escrow_id] = (escrow_id, "", shown_text(known.label))
    for escrow_id in listed_by_preview:
        if escrow_id not in found and escrow_id not in removed_rows:
            found[escrow_id] = (escrow_id, "", "")
    return tuple(found[escrow_id] for escrow_id in sorted(found))
