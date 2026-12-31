"""One verified read of a vault's version chain, in either format.

Joins the chain rules to what this computer stored: which listed identities may
have made a version, the newest head seen, and which signatures show that a
person claims an identity id.  It asks nothing of the service and pins nobody.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any

from . import crypto, crypto_v2, key_holders
from .chain import (
    FIRST_SIGHT, FORMAT_ONE, AcceptedRecord, KnownHead, OwnIdentity, RecoveryChain,
    TrustedIdentity, UnpinnedChain, VaultRefused, VerifiedChain, check_unpinned_chain, offered_identity, require,
    trust_identity, verify_chain, verify_chain_for_recovery, wire_bytes, wire_int, wire_text,
)


class VaultReader:
    """*state* keeps the heads; *pins* are the pinned identities of other people."""

    def __init__(self, state: Any, pins: Any) -> None:
        self._state = state
        self._pins = pins

    def signed_ids(
        self, vault: Mapping[str, Any], *, vault_id: str, identities: Mapping[str, Any]
    ) -> frozenset[str]:
        """The ids of those *identities* whose key signed a version record naming that id.

        Pass only identities whose keys were pinned before the answer that shows
        them.  Asked before the chain is verified: an identity that waits for a
        person is no creator yet, and its signature is what can end the wait.
        """
        records = vault.get("versions")
        if vault.get("vault_id") != vault_id or not isinstance(records, list):
            return frozenset()
        signed: set[str] = set()
        for record in records:
            if not isinstance(record, Mapping):
                continue
            creator = record.get("creator_identity_id")
            identity = identities.get(creator) if isinstance(creator, str) else None
            if creator in signed or not isinstance(identity, Mapping) or identity.get("identity_id") != creator:
                continue
            if _verifies(record, vault_id, vault.get("scope"), identity):
                signed.add(creator)
        return frozenset(signed)

    def read(
        self, vault: Mapping[str, Any], *, vault_id: str, identities: Mapping[str, Any],
        trusted_ids: Collection[str], me: OwnIdentity | None, sent_header: bool,
        held: tuple[int, bytes] | None = None, accepted: Collection[AcceptedRecord] = (),
    ) -> VerifiedChain:
        """Verify the chain against the stored head and store the new head.

        *trusted_ids* are the listed identities that may have made a version;
        one whose keys are not pinned is left out all the same.  *me* is the
        unlocked identity, whose own key counts whatever the answer lists.

        An answer to a request without the newer format's header shows only the
        first-format part.  Where a newer head is stored, such a chain is checked
        against the last first-format head instead and nothing is stored; it is
        a step back unless it can only ever say "update the app".
        """
        creators = self._creators(identities, trusted_ids, me)
        for last_try in (False, True):
            known, newer = self._known(vault_id, sent_header)
            chain = verify_chain(
                vault, vault_id=vault_id, creators=creators, known=known, sent_header=sent_header, held=held, me=me,
                accepted=accepted)
            if newer is not None:
                _require_only_older_part(chain.head.version, chain.update_needed, newer)
                break
            try:
                self._state.record_known_head(
                    vault_id, chain.known_head, known=known,
                    also=key_holders.noting(vault_id, vault, chain.head.version))
            except VaultRefused as exc:
                # Another window stored a head meanwhile: check against that one.
                if exc.code != "head_moved" or last_try:
                    raise
                continue
            break
        return chain

    def for_recovery(
        self, vault: Mapping[str, Any], *, vault_id: str, identities: Mapping[str, Any],
        trusted_ids: Collection[str], offered_ids: Collection[str], me: OwnIdentity | None, sent_header: bool,
    ) -> RecoveryChain:
        """The chain of a vault somebody is about to be asked about.  Nothing is stored.

        *offered_ids* are listed creators that are not in *trusted_ids*; only
        their self-signature is checked.
        """
        creators = self._creators(identities, trusted_ids, me)
        candidates = [offered_identity(identities[key]) for key in sorted(set(offered_ids) & set(identities))]
        known, newer = self._known(vault_id, sent_header)
        read = verify_chain_for_recovery(
            vault, vault_id=vault_id, creators=creators, candidates=candidates, known=known,
            sent_header=sent_header, me=me)
        if newer is not None:
            _require_only_older_part(read.chain.head.version, read.chain.update_needed, newer)
        return read

    def unpinned(
        self, vault: Mapping[str, Any], *, vault_id: str, identities: Mapping[str, Any],
        offered_ids: Collection[str], me: OwnIdentity | None, sent_header: bool,
    ) -> UnpinnedChain:
        """The same checks with identities a person has yet to approve.  Nothing is stored.

        *offered_ids* are every listed creator that may be shown, ours included:
        the trusted ones and those that wait.
        """
        require(isinstance(identities, Mapping), "malformed")
        candidates = []
        for identity_id in sorted(set(offered_ids) & set(identities)):
            if me is not None and identity_id == me.identity_id:
                candidates.append(offered_identity(_own_wire(identities, me)))
            else:
                candidates.append(offered_identity(identities[identity_id]))
        known, newer = self._known(vault_id, sent_header)
        chain = check_unpinned_chain(
            vault, vault_id=vault_id, candidates=candidates, known=known, sent_header=sent_header, me=me)
        if newer is not None:
            _require_only_older_part(chain.version, chain.update_needed, newer)
        return chain

    def _known(self, vault_id: str, sent_header: bool) -> tuple[Any, KnownHead | None]:
        """The head to check against, and the newer one if only the older part can be checked."""
        known = self._state.known_head(vault_id)
        if sent_header or known is FIRST_SIGHT or known.format == FORMAT_ONE:
            return known, None
        entry = self._state.load().get("vault_heads", {}).get(vault_id)
        if entry is None:
            return FIRST_SIGHT, known
        try:
            head = KnownHead(entry["version"], bytes.fromhex(entry["record_hash"]), FORMAT_ONE)
        except (KeyError, TypeError, ValueError):
            raise VaultRefused("local_state") from None
        return head, known

    def _creators(
        self, identities: Mapping[str, Any], trusted_ids: Collection[str], me: OwnIdentity | None
    ) -> list[TrustedIdentity]:
        require(isinstance(identities, Mapping), "malformed")
        creators = [] if me is None else [me.public]
        for identity_id in sorted(trusted_ids):
            wire = identities.get(identity_id)
            if not isinstance(wire, Mapping) or (me is not None and identity_id == me.identity_id):
                continue
            if wire.get("identity_id") != identity_id or not self._pins.is_pinned(wire):
                continue
            # Which id belongs to whom was decided by who is in *trusted_ids*.
            creators.append(trust_identity(
                wire, user_id=wire.get("user_id"), pinned=self._pins.verify_identity(wire), bound_ids=frozenset()))
        return creators


def _require_only_older_part(version: int, update_needed: bool, newer: KnownHead) -> None:
    """With a newer head stored, anything that could be written under is a step back."""
    require(update_needed and version < newer.version, "rolled_back")


def _own_wire(identities: Mapping[str, Any], me: OwnIdentity) -> Any:
    """Our entry in the answer, which must show our own keys."""
    wire = identities[me.identity_id]
    shown = offered_identity(wire)
    require(
        (shown.identity_id, shown.user_id, shown.sig_public_key, shown.enc_public_key)
        == (me.identity_id, me.user_id, me.sig_public_key, me.enc_public_key),
        "identity_mismatch",
    )
    return wire


def _verifies(record: Mapping[str, Any], vault_id: str, scope: Any, identity: Mapping[str, Any]) -> bool:
    creator = identity["identity_id"]
    try:
        fields = (vault_id, wire_text(scope), wire_int(record.get("version")))
        previous = wire_bytes(record.get("prev_hash"), crypto.FINGERPRINT_BYTES)
        if record.get("key_commitment") is None:
            key = wire_bytes(record.get("public_key"), crypto.KEY_BYTES)
            message = crypto.version_message(*fields, key, previous, creator)
        else:
            commitment = wire_bytes(record.get("key_commitment"), crypto.FINGERPRINT_BYTES)
            message = crypto_v2.version_message(*fields, commitment, previous, creator)
        return crypto.verify(
            wire_bytes(identity.get("sig_public_key"), crypto.KEY_BYTES), message,
            wire_bytes(record.get("signature"), crypto.SIGNATURE_BYTES))
    except (VaultRefused, ValueError, TypeError):
        return False  # the chain check says what is wrong with it
