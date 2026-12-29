"""What differs between the two vault formats, behind one interface.

A caller asks :func:`format_for` for the format of a verified version and calls
it; it never branches on the number itself.  Every method takes the verified
values of :mod:`.chain`, so a grant cannot be opened without the version it
belongs to and the granter, and nothing is read from a raw service record that
was not checked.

Not checked here, because only the caller knows it: whether a granter or an
owner is a current member with the right role, and whether this identity or
this version may still be written to.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import unicodedata
import uuid
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from . import crypto, crypto_v2, hybrid_kem
from .chain import (
    FORMAT_ONE,
    FORMAT_TWO,
    OfferedIdentity,
    OwnIdentity,
    TrustedIdentity,
    VaultRefused,
    VerifiedRecoveryKey,
    VerifiedVersion,
    checked,
    require,
    require_scope,
    wire_bytes,
    wire_int,
)

MAX_LABEL = 100
# What a record of the first format may hold from before the limit was lowered.
_MAX_OLD_LABEL = 200


@dataclass(frozen=True)
class NewVersion:
    """A version this computer made: the key, the record to send, and its facts."""

    vault_key: bytes = field(repr=False)
    record: dict[str, Any]
    facts: VerifiedVersion


@dataclass(frozen=True)
class NewRecoveryKey:
    """A new recovery key: what the person writes down, the request body, and its facts."""

    display: str = field(repr=False)
    body: dict[str, Any]
    facts: VerifiedRecoveryKey


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _wire_uuid(value: Any) -> str:
    try:
        canonical = str(uuid.UUID(value)) if isinstance(value, str) else None
    except ValueError:
        canonical = None
    require(canonical is not None and canonical == value, "malformed")
    return value


def is_label(value: Any) -> bool:
    """A label a recovery key may be given."""
    return (
        isinstance(value, str) and 1 <= len(value) <= MAX_LABEL and value == value.strip()
        and not any(unicodedata.category(character) in ("Cc", "Cs") for character in value)
    )


def recovery_keys_digest(public_key: bytes, proof_public_key: bytes) -> bytes:
    """What names the two registered public keys of a recovery key."""
    return hashlib.sha256(crypto.msg("recovery-key-publics", public_key, proof_public_key)).digest()


class VaultFormat(ABC):
    """One vault format.  Secrets are arguments and results, never kept."""

    number: int

    # --- checks every method starts with -----------------------------------

    def _version(self, version: VerifiedVersion) -> VerifiedVersion:
        require(isinstance(version, VerifiedVersion), "unverified")
        require(version.format == self.number, "wrong_format")
        return version

    def _writable(self, version: VerifiedVersion) -> VerifiedVersion:
        """For everything that makes something new under a version."""
        version = self._version(version)
        require(not version.update_needed, "update_needed")
        return version

    def _recovery(self, recovery: VerifiedRecoveryKey, vault_id: str) -> VerifiedRecoveryKey:
        require(isinstance(recovery, VerifiedRecoveryKey), "unverified")
        require(recovery.format == self.number, "wrong_format")
        require(recovery.vault_id == vault_id, "vault_mismatch")
        return recovery

    @staticmethod
    def _own(me: OwnIdentity) -> OwnIdentity:
        require(isinstance(me, OwnIdentity), "unverified")
        return me

    @staticmethod
    def _trusted(identity: TrustedIdentity) -> TrustedIdentity:
        require(isinstance(identity, TrustedIdentity), "unverified")
        return identity

    def _refuse_foreign_keys(
        self, version: VerifiedVersion, me: OwnIdentity, other: TrustedIdentity
    ) -> None:
        """Nothing may pass as my identity with other keys; a personal vault knows only me."""
        if version.personal:
            require(
                version.scope == f"user:{me.user_id}" and other.identity_id == me.identity_id,
                "not_sole_owner",
            )
        if other.identity_id != me.identity_id:
            return
        own = self._recipient(me)
        require(
            (other.user_id, other.sig_public_key, other.enc_public_key)
            == (own.user_id, own.sig_public_key, own.enc_public_key)
            and (own.kem_public_key is None or other.kem_public_key in (None, own.kem_public_key))
            and (own.dsa_public_key is None or other.dsa_public_key in (None, own.dsa_public_key)),
            "not_own_keys",
        )

    # --- versions ----------------------------------------------------------

    @abstractmethod
    def check_key(self, vault_key: bytes, version: VerifiedVersion) -> None:
        """Refuse a key that is not the one of this version."""

    @abstractmethod
    def _key_field(self, vault_key: bytes, vault_id: str, scope: str, number: int) -> bytes: ...

    @abstractmethod
    def _version_message(
        self, vault_id: str, scope: str, number: int, key_field: bytes, prev_hash: bytes, creator: str
    ) -> bytes: ...

    @abstractmethod
    def _version_record(self, number: int, key_field: bytes, prev_hash: bytes, signature: str) -> dict[str, Any]: ...

    def new_version(
        self,
        *,
        vault_id: str,
        scope: str,
        creator: OwnIdentity,
        previous: VerifiedVersion | None = None,
        previous_key: bytes | None = None,
    ) -> NewVersion:
        """A fresh vault key and its signed record: version 1, or the successor of *previous*."""
        creator = self._own(creator)
        _wire_uuid(vault_id)
        require_scope(scope)
        require(
            not scope.startswith("user:") or scope == f"user:{creator.user_id}", "personal_owner"
        )
        if previous is None:
            require(previous_key is None, "unverified")
            number, prev_hash = 1, crypto.ZERO_HASH
        else:
            require(isinstance(previous, VerifiedVersion) and previous_key is not None, "unverified")
            require(not previous.update_needed, "update_needed")
            require(previous.format <= self.number, "wrong_format")
            require(previous.vault_id == vault_id and previous.scope == scope, "vault_mismatch")
            format_for(previous).check_key(previous_key, previous)
            number, prev_hash = previous.version + 1, previous.record_hash
        vault_key = secrets.token_bytes(crypto.KEY_BYTES)
        key_field = self._key_field(vault_key, vault_id, scope, number)
        if previous_key is not None:
            self._refuse_reused_key(previous_key, vault_id, scope, number, key_field)
        message = self._version_message(vault_id, scope, number, key_field, prev_hash, creator.identity_id)
        signature = crypto.sign(creator.signing_seed, message)
        record = self._version_record(number, key_field, prev_hash, _b64(signature))
        facts = checked(
            VerifiedVersion, vault_id, scope, number, self.number,
            key_field if self.number == FORMAT_ONE else None,
            key_field if self.number == FORMAT_TWO else None,
            prev_hash, crypto.record_hash(message, signature), creator.identity_id,
        )
        return NewVersion(vault_key, record, facts)

    def _refuse_reused_key(
        self, previous_key: bytes, vault_id: str, scope: str, number: int, key_field: bytes
    ) -> None:
        unchanged = self._key_field(previous_key, vault_id, scope, number)
        require(not hmac.compare_digest(unchanged, key_field), "key_reused")

    # --- grants ------------------------------------------------------------

    @abstractmethod
    def grant_message(
        self, version: VerifiedVersion, recipient: TrustedIdentity, sealed_key: bytes, granter_identity_id: str
    ) -> bytes: ...

    @abstractmethod
    def _seal_grant(self, vault_key: bytes, version: VerifiedVersion, recipient: TrustedIdentity) -> bytes: ...

    @abstractmethod
    def _open_grant(self, sealed_key: bytes, version: VerifiedVersion, me: OwnIdentity) -> bytes: ...

    @abstractmethod
    def _recipient(self, me: OwnIdentity) -> TrustedIdentity: ...

    def seal_grant(
        self, vault_key: bytes, version: VerifiedVersion, recipient: TrustedIdentity, granter: OwnIdentity
    ) -> dict[str, Any]:
        """The wire grant of this version's key to a verified, pinned recipient."""
        version, recipient, granter = self._writable(version), self._trusted(recipient), self._own(granter)
        self._refuse_foreign_keys(version, granter, recipient)
        self.check_key(vault_key, version)
        sealed = self._seal_grant(vault_key, version, recipient)
        message = self.grant_message(version, recipient, sealed, granter.identity_id)
        return {
            "recipient_user_id": recipient.user_id,
            "recipient_identity_id": recipient.identity_id,
            "sealed_private_key": _b64(sealed),
            "signature": granter.sign(message),
        }

    def open_grant(
        self, grant: Mapping[str, Any], version: VerifiedVersion, granter: TrustedIdentity, me: OwnIdentity
    ) -> bytes:
        """The vault key of *version* from my grant, signed by *granter*.

        The signed message holds my own identity and fingerprints, derived here,
        so a grant made out to other keys does not verify.
        """
        version, granter, me = self._version(version), self._trusted(granter), self._own(me)
        require(isinstance(grant, Mapping), "malformed")
        require(wire_int(grant.get("version")) == version.version, "numbering")
        require(grant.get("granter_identity_id") == granter.identity_id, "other_identity")
        self._refuse_foreign_keys(version, me, granter)
        sealed = wire_bytes(grant.get("sealed_private_key"))
        message = self.grant_message(version, self._recipient(me), sealed, granter.identity_id)
        signature = wire_bytes(grant.get("signature"), crypto.SIGNATURE_BYTES)
        require(crypto.verify(granter.sig_public_key, message, signature), "signature")
        # Opening also checks the key against the version.
        return self._open_grant(sealed, version, me)

    # --- approvals ---------------------------------------------------------

    @abstractmethod
    def approval_message(self, vault_id: str, recipient: TrustedIdentity, approver_identity_id: str) -> bytes: ...

    def _approval_fields(self, recipient: TrustedIdentity) -> dict[str, str]:
        return {"identity_id": recipient.identity_id, "fingerprint": recipient.fingerprint.hex()}

    def approve(self, vault_id: str, recipient: TrustedIdentity, approver: OwnIdentity) -> dict[str, str]:
        """The request body that approves a recipient the person has compared.

        Its form goes by the recipient: one with a keys record is approved with
        both fingerprints, in a vault of either format.
        """
        recipient, approver = self._trusted(recipient), self._own(approver)
        maker = TWO if recipient.has_keys else self
        message = maker.approval_message(vault_id, recipient, approver.identity_id)
        return {**maker._approval_fields(recipient), "approval_signature": approver.sign(message)}

    # --- items -------------------------------------------------------------

    @abstractmethod
    def wrap_item_key(
        self, vault_key: bytes, version: VerifiedVersion, item_key: bytes, *, item_id: str, revision: int
    ) -> bytes: ...

    @abstractmethod
    def unwrap_item_key(
        self, vault_key: bytes, version: VerifiedVersion, wrapped_item_key: bytes, *, item_id: str, revision: int
    ) -> bytes:
        """The item key.  *version* is the one the item names as its ``key_version``."""

    @abstractmethod
    def wrap_message(
        self,
        version: VerifiedVersion,
        *,
        item_id: str,
        revision: int,
        wrapped_item_key: bytes,
        ciphertext_sha256: bytes,
        wrapper_identity_id: str,
    ) -> bytes:
        """What the wrapper signs.  A hash taken from a list is recomputed by whoever reads the item."""

    def refuse_reused_key(self, previous_key: bytes, version: VerifiedVersion) -> None:
        """For a key held from before: refuse a later version that committed to it again.

        A version of the first format has nothing to check here.
        """
        self._version(version)

    # --- vault recovery keys -----------------------------------------------

    recovery_prefix: str
    _public_key_field: str

    @abstractmethod
    def recovery_public_key(self, recovery_key: bytes, escrow_id: str) -> bytes: ...

    @abstractmethod
    def _proof_public_key(self, recovery_key: bytes, escrow_id: str) -> bytes | None: ...

    def recovery_keys_digest_of(self, recovery_key: bytes, escrow_id: str) -> bytes:
        """What a printed key is recognised by, without a listed record."""
        return recovery_keys_digest(
            self.recovery_public_key(recovery_key, escrow_id), self._proof_public_key(recovery_key, escrow_id))

    @abstractmethod
    def _registration_message(self, recovery: VerifiedRecoveryKey) -> bytes: ...

    @abstractmethod
    def _registration_body(self, recovery: VerifiedRecoveryKey) -> dict[str, Any]: ...

    @abstractmethod
    def _registered_keys(self, record: Mapping[str, Any]) -> tuple[bytes, bytes | None]: ...

    def parse_recovery_key(self, text: str) -> bytes:
        require(isinstance(text, str), "malformed")
        return crypto.parse_recovery_key(text, prefix=self.recovery_prefix)

    def new_recovery_key(self, *, vault_id: str, label: str, owner: OwnIdentity) -> NewRecoveryKey:
        """A fresh recovery key.  Nothing is registered until the caller sends the body."""
        owner = self._own(owner)
        _wire_uuid(vault_id)
        require(is_label(label), "malformed")
        secret = secrets.token_bytes(crypto.KEY_BYTES)
        escrow_id = str(uuid.uuid4())
        facts = checked(
            VerifiedRecoveryKey, vault_id, escrow_id, self.number, label,
            self.recovery_public_key(secret, escrow_id), self._proof_public_key(secret, escrow_id),
            owner.identity_id,
        )
        body = self._registration_body(facts)
        body["signature"] = owner.sign(self._registration_message(facts))
        display = crypto.format_recovery_key(secret, prefix=self.recovery_prefix)
        return NewRecoveryKey(display, body, facts)

    def verify_recovery_key(
        self, record: Mapping[str, Any], *, vault_id: str, owner: TrustedIdentity
    ) -> VerifiedRecoveryKey:
        """A registered recovery key, checked against its pinned owner."""
        owner = self._trusted(owner)
        require(isinstance(record, Mapping), "malformed")
        require(record.get("owner_identity_id") == owner.identity_id, "other_identity")
        public_key, proof_public_key = self._registered_keys(record)
        facts = checked(
            VerifiedRecoveryKey, vault_id, _wire_uuid(record.get("escrow_id")), self.number,
            self._record_label(record.get("label")), public_key, proof_public_key, owner.identity_id,
        )
        signature = wire_bytes(record.get("signature"), crypto.SIGNATURE_BYTES)
        require(crypto.verify(owner.sig_public_key, self._registration_message(facts), signature), "signature")
        return facts

    def _record_label(self, value: Any) -> str:
        require(is_label(value), "malformed")
        return value

    def proved_recovery_key(
        self, record: Mapping[str, Any], *, version: VerifiedVersion, secret: bytes,
        owner: TrustedIdentity | None,
    ) -> VerifiedRecoveryKey:
        """A registered key that the typed key *secret* proves, for a recovery only.

        Every public key of the record must be the one the secret makes.  With a
        pinned *owner* the registration signature must verify as well; without
        one it is not needed, and the label is then nobody's word.  The vault is
        that of the verified *version*, never one a caller only names.
        """
        vault_id = self._version(version).vault_id
        require(isinstance(record, Mapping), "malformed")
        escrow_id = _wire_uuid(record.get("escrow_id"))
        public_key, proof_public_key = self._registered_keys(record)
        require(
            self.recovery_public_key(secret, escrow_id) == public_key
            and self._proof_public_key(secret, escrow_id) == proof_public_key,
            "key_mismatch",
        )
        if owner is not None:
            return self.verify_recovery_key(record, vault_id=vault_id, owner=owner)
        return self._unsigned_recovery_key(record, vault_id, escrow_id, public_key, proof_public_key)

    def noted_recovery_key(
        self, record: Mapping[str, Any], *, vault_id: str, keys_digest: bytes
    ) -> VerifiedRecoveryKey:
        """A registered key whose public keys are the ones noted in a recovery."""
        require(isinstance(record, Mapping), "malformed")
        escrow_id = _wire_uuid(record.get("escrow_id"))
        public_key, proof_public_key = self._registered_keys(record)
        require(recovery_keys_digest(public_key, proof_public_key) == keys_digest, "key_mismatch")
        return self._unsigned_recovery_key(record, vault_id, escrow_id, public_key, proof_public_key)

    def _unsigned_recovery_key(
        self, record: Mapping[str, Any], vault_id: str, escrow_id: str, public_key: bytes,
        proof_public_key: bytes | None,
    ) -> VerifiedRecoveryKey:
        """Public keys proven by other means than the signature, so nothing else is anybody's word.

        No owner is named: the record's claim of one was never checked.
        """
        label = record.get("label")
        return checked(
            VerifiedRecoveryKey, vault_id, escrow_id, self.number, label if is_label(label) else "",
            public_key, proof_public_key, None, False,
        )

    @abstractmethod
    def recovery_grant_message(
        self, version: VerifiedVersion, recovery: VerifiedRecoveryKey, sealed_key: bytes, granter_identity_id: str
    ) -> bytes: ...

    @abstractmethod
    def _seal_recovery(self, vault_key: bytes, version: VerifiedVersion, recovery: VerifiedRecoveryKey) -> bytes: ...

    @abstractmethod
    def _open_recovery(
        self, sealed_key: bytes, version: VerifiedVersion, recovery: VerifiedRecoveryKey, secret: bytes
    ) -> bytes: ...

    def seal_recovery_grant(
        self, vault_key: bytes, version: VerifiedVersion, recovery: VerifiedRecoveryKey, granter: OwnIdentity
    ) -> dict[str, str]:
        version, granter = self._writable(version), self._own(granter)
        recovery = self._recovery(recovery, version.vault_id)
        self.check_key(vault_key, version)
        sealed = self._seal_recovery(vault_key, version, recovery)
        message = self.recovery_grant_message(version, recovery, sealed, granter.identity_id)
        return {
            "escrow_id": recovery.escrow_id,
            "sealed_private_key": _b64(sealed),
            "signature": granter.sign(message),
        }

    def open_recovery_grant(
        self,
        grant: Mapping[str, Any],
        version: VerifiedVersion,
        recovery: VerifiedRecoveryKey,
        granter: TrustedIdentity | OfferedIdentity,
        secret: bytes,
    ) -> bytes:
        """The vault key from the recovery key's grant.  *secret* is the parsed recovery key.

        Only the signing key of *granter* is used; whether it may be believed is the caller's to decide.
        """
        require(isinstance(granter, (TrustedIdentity, OfferedIdentity)), "unverified")
        version = self._version(version)
        recovery = self._recovery(recovery, version.vault_id)
        require(isinstance(grant, Mapping), "malformed")
        require(grant.get("granter_identity_id") == granter.identity_id, "other_identity")
        require(self.recovery_public_key(secret, recovery.escrow_id) == recovery.public_key, "key_mismatch")
        sealed = wire_bytes(grant.get("sealed_private_key"))
        message = self.recovery_grant_message(version, recovery, sealed, granter.identity_id)
        signature = wire_bytes(grant.get("signature"), crypto.SIGNATURE_BYTES)
        require(crypto.verify(granter.sig_public_key, message, signature), "signature")
        # Opening also checks the key against the version.
        return self._open_recovery(sealed, version, recovery, secret)

    @abstractmethod
    def recovery_proof(
        self,
        challenge: Mapping[str, Any],
        version: VerifiedVersion,
        recovery: VerifiedRecoveryKey,
        secret: bytes,
        me: OwnIdentity,
    ) -> dict[str, str]:
        """The fields that prove possession of the recovery key in the recover request."""


class FormatOne(VaultFormat):
    """X25519 sealed boxes: exactly the values of :mod:`.crypto`."""

    number = FORMAT_ONE
    recovery_prefix = "SVTR1"

    def _record_label(self, value: Any) -> str:
        # A lone surrogate is valid JSON and cannot be signed.
        require(isinstance(value, str) and 1 <= len(value) <= _MAX_OLD_LABEL, "malformed")
        require(not any(unicodedata.category(character) == "Cs" for character in value), "malformed")
        return value

    def check_key(self, vault_key: bytes, version: VerifiedVersion) -> None:
        version = self._version(version)
        require(isinstance(vault_key, bytes) and len(vault_key) == crypto.KEY_BYTES, "key_mismatch")
        require(crypto.x25519_public(vault_key) == version.public_key, "key_mismatch")

    def _key_field(self, vault_key: bytes, vault_id: str, scope: str, number: int) -> bytes:
        return crypto.x25519_public(vault_key)

    def _version_message(
        self, vault_id: str, scope: str, number: int, key_field: bytes, prev_hash: bytes, creator: str
    ) -> bytes:
        return crypto.version_message(vault_id, scope, number, key_field, prev_hash, creator)

    def _version_record(self, number: int, key_field: bytes, prev_hash: bytes, signature: str) -> dict[str, Any]:
        return {"version": number, "public_key": _b64(key_field), "prev_hash": _b64(prev_hash),
                "signature": signature}

    def grant_message(
        self, version: VerifiedVersion, recipient: TrustedIdentity, sealed_key: bytes, granter_identity_id: str
    ) -> bytes:
        version, recipient = self._version(version), self._trusted(recipient)
        return crypto.grant_message(
            version.vault_id, version.scope, version.version, version.public_key, recipient.user_id,
            recipient.identity_id, recipient.fingerprint, sealed_key, granter_identity_id,
        )

    def _seal_grant(self, vault_key: bytes, version: VerifiedVersion, recipient: TrustedIdentity) -> bytes:
        return crypto.seal(vault_key, recipient.enc_public_key)

    def _open_grant(self, sealed_key: bytes, version: VerifiedVersion, me: OwnIdentity) -> bytes:
        return crypto.open_grant(sealed_key, me.enc_public_key, me.encryption_secret_key, version.public_key)

    def _recipient(self, me: OwnIdentity) -> TrustedIdentity:
        return me.public

    def approval_message(self, vault_id: str, recipient: TrustedIdentity, approver_identity_id: str) -> bytes:
        recipient = self._trusted(recipient)
        return crypto.recipient_approval_message(
            vault_id, recipient.user_id, recipient.identity_id, recipient.fingerprint, approver_identity_id
        )

    def wrap_item_key(
        self, vault_key: bytes, version: VerifiedVersion, item_key: bytes, *, item_id: str, revision: int
    ) -> bytes:
        self.check_key(vault_key, self._writable(version))
        return crypto.seal(item_key, version.public_key)

    def unwrap_item_key(
        self, vault_key: bytes, version: VerifiedVersion, wrapped_item_key: bytes, *, item_id: str, revision: int
    ) -> bytes:
        self.check_key(vault_key, version)
        return crypto.open_sealed(wrapped_item_key, version.public_key, vault_key)

    def wrap_message(
        self,
        version: VerifiedVersion,
        *,
        item_id: str,
        revision: int,
        wrapped_item_key: bytes,
        ciphertext_sha256: bytes,
        wrapper_identity_id: str,
    ) -> bytes:
        version = self._version(version)
        return crypto.item_wrap_message_from_hash(
            version.vault_id, item_id, revision, version.version, wrapped_item_key,
            ciphertext_sha256, wrapper_identity_id,
        )

    def recovery_public_key(self, recovery_key: bytes, escrow_id: str) -> bytes:
        return crypto.x25519_public(recovery_key)

    def _proof_public_key(self, recovery_key: bytes, escrow_id: str) -> None:
        return None

    def _registration_message(self, recovery: VerifiedRecoveryKey) -> bytes:
        return crypto.escrow_message(
            recovery.vault_id, recovery.escrow_id, recovery.public_key, recovery.label, recovery.owner_identity_id
        )

    def _registration_body(self, recovery: VerifiedRecoveryKey) -> dict[str, Any]:
        return {"escrow_id": recovery.escrow_id, "label": recovery.label,
                "enc_public_key": _b64(recovery.public_key)}

    def _registered_keys(self, record: Mapping[str, Any]) -> tuple[bytes, None]:
        require(record.get("kem_public_key") is None and record.get("proof_public_key") is None, "key_fields")
        return wire_bytes(record.get("enc_public_key"), crypto.KEY_BYTES), None

    def recovery_grant_message(
        self, version: VerifiedVersion, recovery: VerifiedRecoveryKey, sealed_key: bytes, granter_identity_id: str
    ) -> bytes:
        version = self._version(version)
        recovery = self._recovery(recovery, version.vault_id)
        # A recovery key is the recipient "user 0" of the first format.
        return crypto.grant_message(
            version.vault_id, version.scope, version.version, version.public_key, 0, recovery.escrow_id,
            crypto.sha256(recovery.public_key), sealed_key, granter_identity_id,
        )

    def _seal_recovery(self, vault_key: bytes, version: VerifiedVersion, recovery: VerifiedRecoveryKey) -> bytes:
        return crypto.seal(vault_key, recovery.public_key)

    def _open_recovery(
        self, sealed_key: bytes, version: VerifiedVersion, recovery: VerifiedRecoveryKey, secret: bytes
    ) -> bytes:
        return crypto.open_grant(sealed_key, recovery.public_key, secret, version.public_key)

    def recovery_proof(
        self,
        challenge: Mapping[str, Any],
        version: VerifiedVersion,
        recovery: VerifiedRecoveryKey,
        secret: bytes,
        me: OwnIdentity,
    ) -> dict[str, str]:
        version = self._writable(version)
        recovery = self._recovery(recovery, version.vault_id)
        require(isinstance(challenge, Mapping), "malformed")
        proof = crypto.open_sealed(wire_bytes(challenge.get("sealed")), recovery.public_key, secret)
        require(len(proof) == crypto_v2.CHALLENGE_BYTES, "malformed")
        return {"proof": _b64(proof)}


class FormatTwo(VaultFormat):
    """The hybrid format: the values of :mod:`.crypto_v2`."""

    number = FORMAT_TWO
    recovery_prefix = crypto_v2.RECOVERY_KEY_PREFIX

    def check_key(self, vault_key: bytes, version: VerifiedVersion) -> None:
        version = self._version(version)
        require(isinstance(vault_key, bytes) and len(vault_key) == crypto_v2.VAULT_KEY_BYTES, "key_mismatch")
        actual = crypto_v2.key_commitment(vault_key, version.vault_id, version.scope, version.version)
        require(hmac.compare_digest(actual, version.key_commitment), "key_mismatch")

    def _key_field(self, vault_key: bytes, vault_id: str, scope: str, number: int) -> bytes:
        return crypto_v2.key_commitment(vault_key, vault_id, scope, number)

    def _refuse_reused_key(
        self, previous_key: bytes, vault_id: str, scope: str, number: int, key_field: bytes
    ) -> None:
        # At the upgrade *previous_key* is the secret key of the first format.
        require(not crypto_v2.reuses_key(previous_key, vault_id, scope, number, key_field), "key_reused")

    def refuse_reused_key(self, previous_key: bytes, version: VerifiedVersion) -> None:
        version = self._version(version)
        self._refuse_reused_key(
            previous_key, version.vault_id, version.scope, version.version, version.key_commitment
        )

    def _version_message(
        self, vault_id: str, scope: str, number: int, key_field: bytes, prev_hash: bytes, creator: str
    ) -> bytes:
        return crypto_v2.version_message(vault_id, scope, number, key_field, prev_hash, creator)

    def _version_record(self, number: int, key_field: bytes, prev_hash: bytes, signature: str) -> dict[str, Any]:
        return {"version": number, "format": self.number, "key_commitment": _b64(key_field),
                "prev_hash": _b64(prev_hash), "signature": signature}

    def grant_message(
        self, version: VerifiedVersion, recipient: TrustedIdentity, sealed_key: bytes, granter_identity_id: str
    ) -> bytes:
        version, recipient = self._version(version), self._trusted(recipient)
        return crypto_v2.grant_message(
            version.vault_id, version.scope, version.version, version.key_commitment, recipient.user_id,
            recipient.identity_id, recipient.fingerprint, recipient.keys_fingerprint, sealed_key,
            granter_identity_id,
        )

    def _seal_grant(self, vault_key: bytes, version: VerifiedVersion, recipient: TrustedIdentity) -> bytes:
        return crypto_v2.seal_grant(
            vault_key, recipient.kem_public_key, vault_id=version.vault_id, scope=version.scope,
            version=version.version, recipient_identity_id=recipient.identity_id,
            recipient_keys_fingerprint=recipient.keys_fingerprint,
        )

    def _open_grant(self, sealed_key: bytes, version: VerifiedVersion, me: OwnIdentity) -> bytes:
        return crypto_v2.open_grant(
            sealed_key, me.kem_seed, vault_id=version.vault_id, scope=version.scope, version=version.version,
            commitment=version.key_commitment, recipient_identity_id=me.identity_id,
            recipient_keys_fingerprint=me.with_keys.keys_fingerprint,
        )

    def _recipient(self, me: OwnIdentity) -> TrustedIdentity:
        return me.with_keys

    def approval_message(self, vault_id: str, recipient: TrustedIdentity, approver_identity_id: str) -> bytes:
        recipient = self._trusted(recipient)
        return crypto_v2.recipient_approval_message(
            vault_id, recipient.user_id, recipient.identity_id, recipient.fingerprint,
            recipient.keys_fingerprint, approver_identity_id,
        )

    def _approval_fields(self, recipient: TrustedIdentity) -> dict[str, str]:
        return {**super()._approval_fields(recipient), "keys_fingerprint": recipient.keys_fingerprint.hex()}

    def _wrap_key(self, vault_key: bytes, version: VerifiedVersion) -> bytes:
        self.check_key(vault_key, version)
        return crypto_v2.wrap_key(vault_key, version.vault_id, version.scope, version.version)

    def wrap_item_key(
        self, vault_key: bytes, version: VerifiedVersion, item_key: bytes, *, item_id: str, revision: int
    ) -> bytes:
        key = self._wrap_key(vault_key, self._writable(version))
        return crypto_v2.wrap_item_key(
            key, item_key, vault_id=version.vault_id, item_id=item_id, revision=revision,
            key_version=version.version,
        )

    def unwrap_item_key(
        self, vault_key: bytes, version: VerifiedVersion, wrapped_item_key: bytes, *, item_id: str, revision: int
    ) -> bytes:
        key = self._wrap_key(vault_key, version)
        return crypto_v2.unwrap_item_key(
            key, wrapped_item_key, vault_id=version.vault_id, item_id=item_id, revision=revision,
            key_version=version.version,
        )

    def wrap_message(
        self,
        version: VerifiedVersion,
        *,
        item_id: str,
        revision: int,
        wrapped_item_key: bytes,
        ciphertext_sha256: bytes,
        wrapper_identity_id: str,
    ) -> bytes:
        version = self._version(version)
        return crypto_v2.item_wrap_message_from_hash(
            version.vault_id, item_id, revision, version.version, wrapped_item_key,
            ciphertext_sha256, wrapper_identity_id,
        )

    def recovery_public_key(self, recovery_key: bytes, escrow_id: str) -> bytes:
        return crypto_v2.recovery_public_keys(recovery_key, escrow_id)[0]

    def _proof_public_key(self, recovery_key: bytes, escrow_id: str) -> bytes:
        return crypto_v2.recovery_public_keys(recovery_key, escrow_id)[1]

    def _registration_message(self, recovery: VerifiedRecoveryKey) -> bytes:
        return crypto_v2.escrow_message(
            recovery.vault_id, recovery.escrow_id, recovery.label, recovery.public_key,
            recovery.proof_public_key, recovery.owner_identity_id,
        )

    def _registration_body(self, recovery: VerifiedRecoveryKey) -> dict[str, Any]:
        return {"escrow_id": recovery.escrow_id, "label": recovery.label, "format": self.number,
                "kem_public_key": _b64(recovery.public_key),
                "proof_public_key": _b64(recovery.proof_public_key)}

    def _registered_keys(self, record: Mapping[str, Any]) -> tuple[bytes, bytes]:
        require(record.get("enc_public_key") is None, "key_fields")
        return (
            wire_bytes(record.get("kem_public_key"), hybrid_kem.PUBLIC_KEY_BYTES),
            wire_bytes(record.get("proof_public_key"), crypto.KEY_BYTES),
        )

    def recovery_grant_message(
        self, version: VerifiedVersion, recovery: VerifiedRecoveryKey, sealed_key: bytes, granter_identity_id: str
    ) -> bytes:
        version = self._version(version)
        recovery = self._recovery(recovery, version.vault_id)
        return crypto_v2.escrow_grant_message(
            version.vault_id, version.scope, version.version, version.key_commitment, recovery.escrow_id,
            recovery.public_key, sealed_key, granter_identity_id,
        )

    def verify_grant_proof(
        self, record: Mapping[str, Any], version: VerifiedVersion, recovery: VerifiedRecoveryKey,
        granter: TrustedIdentity | OfferedIdentity,
    ) -> bool:
        """Whether *record* shows that *granter* gave this recovery key the key of *version*.

        ``False``: there is no proof for this version by this granter.  A proof
        that is there and wrong is refused, never read as no proof.  As with
        :meth:`open_recovery_grant`, whether *granter* may be believed is the caller's to decide.
        """
        require(isinstance(granter, (TrustedIdentity, OfferedIdentity)), "unverified")
        version = self._version(version)
        recovery = self._recovery(recovery, version.vault_id)
        require(isinstance(record, Mapping) and record.get("escrow_id") == recovery.escrow_id,
                "grant_proof_invalid")
        proof = record.get("grant_proof")
        if proof is None:
            return False
        require(isinstance(proof, Mapping) and type(proof.get("version")) is int, "grant_proof_invalid")
        if proof["version"] != version.version or proof.get("granter_identity_id") != granter.identity_id:
            return False
        try:
            message = crypto_v2.escrow_grant_message_of_hash(
                version.vault_id, version.scope, version.version, version.key_commitment,
                recovery.escrow_id, recovery.public_key,
                wire_bytes(proof.get("sealed_key_sha256"), crypto.FINGERPRINT_BYTES), granter.identity_id,
            )
            signature = wire_bytes(proof.get("signature"), crypto.SIGNATURE_BYTES)
            verified = crypto.verify(granter.sig_public_key, message, signature)
        except (VaultRefused, ValueError):
            raise VaultRefused("grant_proof_invalid") from None
        require(verified, "grant_proof_invalid")
        return True

    def _seal_recovery(self, vault_key: bytes, version: VerifiedVersion, recovery: VerifiedRecoveryKey) -> bytes:
        return crypto_v2.seal_escrow_grant(
            vault_key, recovery.public_key, vault_id=version.vault_id, scope=version.scope,
            version=version.version, escrow_id=recovery.escrow_id,
        )

    def _open_recovery(
        self, sealed_key: bytes, version: VerifiedVersion, recovery: VerifiedRecoveryKey, secret: bytes
    ) -> bytes:
        kem_seed = crypto_v2.recovery_key_seeds(secret, recovery.escrow_id)[0]
        return crypto_v2.open_escrow_grant(
            sealed_key, kem_seed, vault_id=version.vault_id, scope=version.scope, version=version.version,
            commitment=version.key_commitment, escrow_id=recovery.escrow_id,
        )

    def recovery_proof(
        self,
        challenge: Mapping[str, Any],
        version: VerifiedVersion,
        recovery: VerifiedRecoveryKey,
        secret: bytes,
        me: OwnIdentity,
    ) -> dict[str, str]:
        version, me = self._writable(version), self._own(me)
        recovery = self._recovery(recovery, version.vault_id)
        require(isinstance(challenge, Mapping), "malformed")
        value = wire_bytes(challenge.get("value"), crypto_v2.CHALLENGE_BYTES)
        message = crypto_v2.escrow_proof_message(
            version.vault_id, version.version, recovery.escrow_id, me.user_id, me.identity_id,
            me.with_keys.keys_fingerprint, value,
        )
        proof_seed = crypto_v2.recovery_key_seeds(secret, recovery.escrow_id)[1]
        signature = crypto.sign(proof_seed, message)
        return {"proof": _b64(value), "proof_signature": _b64(signature)}


ONE: VaultFormat = FormatOne()
TWO: VaultFormat = FormatTwo()
_FORMATS = {FORMAT_ONE: ONE, FORMAT_TWO: TWO}


def format_for(version: VerifiedVersion) -> VaultFormat:
    """The format of a verified version."""
    if not isinstance(version, VerifiedVersion) or version.format not in _FORMATS:
        raise VaultRefused("unverified")
    return _FORMATS[version.format]
