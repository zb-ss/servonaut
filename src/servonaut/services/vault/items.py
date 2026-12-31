"""Encrypted Team Vault item reads and writes."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import inspect
import json
import logging
import re
import secrets
from datetime import datetime
from urllib.parse import urlencode
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from ..api_client import APIError
from . import crypto, newer_items
from .identity_map import identities_of
from .display import key_change_required, terminal_safe, vault_allows
from .errors import VaultUserError, item_refusal
from .roster_pins import decode_b64
from .reported_holder import counts_as_wrapper
from .team_vault_client import (
    TeamVaultClient,
    VaultChangedMeanwhileError,
    VaultItemNotTrustedError,
    VaultItemSignerNotApproved,
    VaultStateError,
    _uuid,
    _positive_int,
    current_identity,
    identity_signing_seed,
    is_personal_scope,
    require_current_grant,
)


MEMORY_KEY = "memory_key"
CONFIG_SYNC_KEY = "config_sync_key"
# Keys other Servonaut features keep in the personal vault: never shown, renamed or deleted by hand.
APP_KEY_TYPES = frozenset({MEMORY_KEY, CONFIG_SYNC_KEY})
APP_KEY_LABELS = {
    MEMORY_KEY: "Servonaut Memory Sync key",
    CONFIG_SYNC_KEY: "Servonaut config sync key",
}
ITEM_TYPES = {"ssh_key", "secret", "connection_extra", "break_glass", "host_pins"} | APP_KEY_TYPES
_SSH_TYPES = {"ssh_key", "break_glass"}
_FINGERPRINT_HEX = re.compile(r"[0-9a-f]{64}")
CONFIG_KEY_ID_LABEL = b"servonaut-config-sync-key-id-v1"
logger = logging.getLogger(__name__)
_ITEM_NAME_MAX = 200


def clean_item_name(value: object, *, truncate: bool = False) -> str:
    """*value* as a stored item name: no terminal controls, trimmed, 1 to 200 characters."""
    name = terminal_safe(value).strip()
    if truncate:
        name = name[:_ITEM_NAME_MAX].strip()
    if not 1 <= len(name) <= _ITEM_NAME_MAX:
        raise ValueError("vault key name must contain 1 to 200 characters")
    return name


@dataclass(frozen=True)
class _RewrapSigner:
    """Who signed an item, as a key rotation needs to know it."""

    signing_key: bytes
    # This computer trusts the identity (see TeamVaultClient.is_untrusted_signer).
    approved: bool
    # Its user is an owner or admin of the vault now.
    manages: bool


#: The vaults one run of removals has already found readable.
_FORMAT_CHECKED: ContextVar[set[str] | None] = ContextVar("vault_format_checked", default=None)


@contextmanager
def one_run_of_removals() -> Iterator[None]:
    """For as long as this lasts, a vault's format is checked once, not once per item."""
    token = _FORMAT_CHECKED.set(set())
    try:
        yield
    finally:
        _FORMAT_CHECKED.reset(token)


def _refuse_until_key_change(vault: Mapping[str, Any]) -> None:
    """The service's own answer, given before anything is encrypted for a key that has to be changed.

    Who may not write items at all is left to the service, which gives that reason first.
    """
    if key_change_required(vault) and vault_allows(vault, "write_items"):
        raise APIError(
            code="vault_rotation_required", message="The vault key has to be changed first.", status=409,
            details={"current_version": vault.get("current_version")},
        )


class VaultItemService:
    """Use verified vault state to read and mutate encrypted item records."""

    def __init__(self, api: Any, vaults: TeamVaultClient) -> None:
        self._api = api
        self._vaults = vaults

    async def _signed(self, method: str, path: str, payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
        refuse = getattr(self._vaults, "refuse_change", None)
        if refuse is not None:
            refuse(method, path)
        try:
            return await self._api.request_signed(
                method, path, json=dict(payload or {}), device=self._vaults._signer()
            )
        except APIError as exc:
            said = getattr(self._vaults, "say_who_waits", None)
            if said is not None:
                await said(path, exc)
            raise

    async def list_items(
        self,
        vault_id: str,
        *,
        cursor: str | None = None,
        limit: int = 200,
        include_deleted: bool = False,
        updated_since: str | None = None,
    ) -> dict[str, Any]:
        _uuid(vault_id, "vault_id")
        if not 1 <= limit <= 500:
            raise ValueError("item list limit must be between 1 and 500")
        query: dict[str, str | int] = {"limit": limit, "include_deleted": int(include_deleted)}
        if cursor is not None:
            query["cursor"] = cursor
        if updated_since is not None:
            query["updated_since"] = updated_since
        page = await self._signed("GET", f"/api/v1/vaults/{vault_id}/items?{urlencode(query)}")
        if newer_items.switched_on(self._vaults):
            await self._record_listed(vault_id, page.get("data"))
        return page

    async def _record_listed(self, vault_id: str, rows: Any) -> None:
        """Remember every listed item that passes the reading rule; the listing itself never fails."""
        try:
            vault = self._vaults.last_verified(vault_id) or await self._vaults.get_vault(vault_id)
            chain = newer_items.chain_of(self._vaults, vault_id)
            passed = [
                row for row in rows or []
                if isinstance(row, Mapping) and self._listed_passes(vault, chain, row)
            ]
            newer_items.record(self._vaults, vault, passed)
        except Exception as exc:  # reading an item reports what is wrong with it
            logger.debug("Listed vault items were not recorded as seen: %s", type(exc).__name__)

    def _listed_passes(self, vault: Mapping[str, Any], chain: Any, row: Mapping[str, Any]) -> bool:
        """The reading rule on a list row, whose signatures cover the hash of the ciphertext."""
        try:
            if row.get("deleted") is True:
                return False
            ciphertext_hash = decode_b64(row["ciphertext_sha256"], "item.ciphertext_sha256")
            wrapped = newer_items.check_format(
                self._vaults, chain, str(row["item_id"]), row["wrapped_item_key"])
            if chain is not None:
                newer_items.check_key_version(chain, str(row["item_id"]), int(row["key_version"]))
                newer_items.refuse_contradiction(self._vaults, str(vault["vault_id"]), row)
            self._verify_item_trust(vault, row, ciphertext_hash, wrapped, chain)
        except (crypto.VaultCryptoError, crypto.IntegrityError, KeyError, TypeError, ValueError):
            return False
        return True

    async def get_item(self, vault_id: str, item_id: str) -> dict[str, Any]:
        _uuid(vault_id, "vault_id")
        _uuid(item_id, "item_id")
        item = await self._signed("GET", f"/api/v1/vaults/{vault_id}/items/{item_id}")
        _positive_int(item.get("revision"), "item.revision")
        return item

    def read_item(self, vault: Mapping[str, Any], item: Mapping[str, Any]) -> dict[str, Any]:
        """Verify the current trust rule and decrypt a complete item response."""
        # Checked first: a team vault must not even be opened for these items.
        if item.get("type") in APP_KEY_TYPES and not is_personal_scope(vault):
            raise VaultStateError("Servonaut keys are only read from the personal vault")
        self._vaults.verify_vault(vault)
        chain = newer_items.chain_of(self._vaults, str(vault.get("vault_id")))
        vault_key = (
            self._vaults.open_my_grant(vault) if chain is None
            else self._vaults.open_my_grant(vault, for_newer=True)
        )
        item_id = str(item["item_id"])
        revision = _positive_int(item.get("revision"), "item.revision")
        key_version = _positive_int(item.get("key_version"), "item.key_version")
        item_type = str(item["type"])
        if item_type not in ITEM_TYPES:
            raise VaultStateError("unsupported vault item type")
        ciphertext = decode_b64(item["ciphertext"], "item.ciphertext")
        with newer_items.naming(chain, item_id):
            if crypto.sha256(ciphertext) != decode_b64(item["ciphertext_sha256"], "item.ciphertext_sha256"):
                raise VaultStateError("item ciphertext hash does not match")
        wrapped_key = newer_items.check_format(self._vaults, chain, item_id, item["wrapped_item_key"])
        if chain is None:
            version = self._version(vault, key_version)
        else:
            newer_items.check_key_version(chain, item_id, key_version)
        try:
            self._verify_item_trust(vault, item, crypto.sha256(ciphertext), wrapped_key, chain)
        except VaultItemSignerNotApproved:
            raise
        except VaultStateError as exc:
            if chain is None:
                raise
            raise newer_items.VaultItemRefused(item_id, "untrusted") from exc
        if newer_items.switched_on(self._vaults):
            newer_items.refuse_contradiction(self._vaults, str(vault["vault_id"]), item)
        if chain is None:
            item_key = crypto.open_sealed(
                wrapped_key, decode_b64(version["public_key"], "version.public_key"), vault_key
            )
        else:
            item_key = newer_items.unwrap(chain, vault_key, wrapped_key, item_id, revision)
        with newer_items.naming(chain, item_id):
            plaintext = crypto.decrypt_item(
                item_key,
                decode_b64(item["nonce"], "item.nonce"),
                ciphertext,
                crypto.item_aad(str(vault["vault_id"]), item_id, item_type, revision),
            )
            try:
                payload = json.loads(plaintext.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                # The cause would hold the decrypted text.
                raise VaultStateError("item plaintext is not valid JSON") from None
            if not isinstance(payload, dict):
                raise VaultStateError("item plaintext must be an object")
            self._validate_payload(item_type, payload, item.get("public_fingerprint"))
        if chain is None:
            self._vaults._state.record_item_revision(item_id, revision)
        if newer_items.switched_on(self._vaults):
            newer_items.record(self._vaults, vault, [item])
        return payload

    async def write_item(
        self,
        vault_id: str,
        item_id: str,
        item_type: str,
        payload: Mapping[str, Any],
        *,
        expected_revision: int,
        retry_stale_once: bool = True,
        retry_confirmation: Callable[[], bool | Awaitable[bool]] | None = None,
    ) -> dict[str, Any]:
        """Encrypt a fresh item key on every write, retrying one stale conflict."""
        _uuid(vault_id, "vault_id")
        _uuid(item_id, "item_id")
        if isinstance(expected_revision, bool) or not isinstance(expected_revision, int) or expected_revision < 0:
            raise ValueError("expected_revision must not be negative")
        try:
            return await self._write_once(
                vault_id, item_id, item_type, payload, expected_revision=expected_revision
            )
        except Exception as exc:
            if not retry_stale_once or getattr(exc, "code", None) not in {"revision_conflict", "key_version_stale"}:
                raise
        if retry_confirmation is None:
            raise VaultStateError("item changed remotely; review it before retrying the write")
        confirmed = retry_confirmation()
        if inspect.isawaitable(confirmed):
            confirmed = await confirmed
        if confirmed is not True:
            raise VaultStateError("item write retry was not confirmed")
        vault = await self._vaults.get_vault(vault_id)
        latest = await self.get_item(vault_id, item_id) if expected_revision else {"revision": 0}
        return await self._write_once(
            vault_id,
            item_id,
            item_type,
            payload,
            expected_revision=_positive_int(latest.get("revision"), "item.revision"),
            vault=vault,
        )

    def is_own_personal_vault(self, vault: Mapping[str, Any]) -> bool:
        """True only when the SIGNED scope and owner say this is the caller's personal vault.

        The unsigned ``kind`` label is service-controlled, so it is never trusted
        on its own: a relabelled team vault must not receive a Servonaut key.
        """
        identity = current_identity(self._vaults._identity_store)
        user_id = getattr(identity, "user_id", None)
        owner_user_id = vault.get("owner_user_id")
        return (
            is_personal_scope(vault)
            and isinstance(user_id, int) and not isinstance(user_id, bool) and user_id >= 1
            and isinstance(owner_user_id, int) and not isinstance(owner_user_id, bool)
            and owner_user_id == user_id
            and vault.get("scope") == f"user:{user_id}"
        )

    async def _write_once(
        self,
        vault_id: str,
        item_id: str,
        item_type: str,
        payload: Mapping[str, Any],
        *,
        expected_revision: int,
        vault: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if item_type not in ITEM_TYPES:
            raise ValueError("unsupported vault item type")
        self._validate_payload(item_type, payload, payload.get("public_fingerprint"))
        vault = await self._vaults.get_vault(vault_id) if vault is None else vault
        if item_type in APP_KEY_TYPES and not self.is_own_personal_vault(vault):
            raise ValueError("Servonaut keys can only be stored in the personal vault")
        # The chain of this very answer: a vault handed in may differ from the last one read.
        self._vaults.verify_vault(vault)
        chain = newer_items.chain_of(self._vaults, vault_id)
        if chain is None:
            self._vaults.open_my_grant(vault)
        else:
            if chain.head.version != vault.get("current_version"):
                raise VaultChangedMeanwhileError()
            self._vaults.require_access(vault)
            newer_items.refuse_no_access(vault, chain)
            vault_key = self._vaults.open_my_grant(vault, for_newer=True)
        require_current_grant(vault)
        self._vaults.require_no_key_change_due(vault_id)
        self._vaults.require_may_write(vault)
        _refuse_until_key_change(vault)
        identity = current_identity(self._vaults._identity_store)
        revision = expected_revision + 1
        key_version = _positive_int(vault.get("current_version"), "vault.current_version")
        version = self._version(vault, key_version) if chain is None else None
        plaintext = json.dumps(dict(payload), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        item_key = secrets.token_bytes(32)
        nonce, ciphertext = crypto.encrypt_item(
            item_key, plaintext, crypto.item_aad(vault_id, item_id, item_type, revision)
        )
        wrapped_key = (
            crypto.seal(item_key, decode_b64(version["public_key"], "version.public_key")) if chain is None
            else newer_items.wrap(chain, vault_key, item_key, item_id, revision)
        )
        fingerprint = payload.get("public_fingerprint")
        identity_id = str(identity.identity_id)
        content_signature = crypto.sign(
            identity_signing_seed(identity),
            crypto.item_content_message(vault_id, item_id, item_type, revision, nonce, ciphertext, fingerprint, identity_id),
        )
        wrap_signature = crypto.sign(
            identity_signing_seed(identity),
            newer_items.wrap_message(
                chain, vault_id, item_id, revision, key_version, wrapped_key, crypto.sha256(ciphertext), identity_id),
        )
        body = {
            "type": item_type,
            "expected_revision": expected_revision,
            "revision": revision,
            "key_version": key_version,
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "public_fingerprint": fingerprint,
            "author_identity_id": identity_id,
            "content_signature": base64.b64encode(content_signature).decode(),
            "wrapped_item_key": base64.b64encode(wrapped_key).decode(),
            # A fresh write's wrapper is the same current identity that
            # created its content.  The server must retain this signed
            # linkage so later reads can apply the current-admin wrap rule.
            "wrapper_identity_id": identity_id,
            "wrap_signature": base64.b64encode(wrap_signature).decode(),
        }
        try:
            written = await self._signed("PUT", f"/api/v1/vaults/{vault_id}/items/{item_id}", body)
        except APIError as exc:
            details = exc.details if isinstance(exc.details, Mapping) else {}
            if exc.status == 403 and details.get("reason") == "grant_required":
                raise VaultUserError(item_refusal(item_id, "no_access")) from exc
            raise
        if newer_items.switched_on(self._vaults):
            sent = {**body, "item_id": item_id, "ciphertext_sha256": base64.b64encode(
                crypto.sha256(ciphertext)).decode()}
            newer_items.record_written(self._vaults, vault, sent)
        return written

    async def delete_item(
        self, vault_id: str, item_id: str, revision: int, *, unbind: bool = False, unverified: bool = False,
    ) -> dict[str, Any]:
        _uuid(vault_id, "vault_id")
        _uuid(item_id, "item_id")
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
            raise ValueError("delete revision must be positive")
        # Removing an item that does not verify is what a key change asks for, and
        # it writes nothing with the vault key.
        if not unverified and self._vaults.key_change_due(vault_id):
            # A key change made on this computer is only settled once it was verified.
            self._vaults.verify_vault(await self._vaults.get_vault(vault_id))
            self._vaults.require_no_key_change_due(vault_id)
        if newer_items.switched_on(self._vaults):
            vault = self._vaults.last_verified(vault_id) or await self._vaults.get_vault(vault_id)
            self._vaults.require_may_write(vault, writes_with_key=False)
        elif (require := getattr(self._vaults, "require_openable", None)) is not None:
            # The service takes a removal from any app; one that cannot read the vault must not send it.
            checked = _FORMAT_CHECKED.get()
            if checked is None or vault_id not in checked:
                require(await self._vaults.fetch_vault(vault_id))
                if checked is not None:
                    checked.add(vault_id)
        identity = current_identity(self._vaults._identity_store)
        next_revision = revision + 1
        signature = crypto.sign(
            identity_signing_seed(identity),
            crypto.item_tombstone_message(vault_id, item_id, next_revision, str(identity.identity_id)),
        )
        body: dict[str, Any] = {
            "revision": next_revision,
            "deleter_identity_id": str(identity.identity_id),
            "signature": base64.b64encode(signature).decode(),
        }
        if unbind is True:
            # Not part of the tombstone signature; only ever sent when true.
            body["unbind"] = True
        answer = await self._signed("DELETE", f"/api/v1/vaults/{vault_id}/items/{item_id}", body)
        if newer_items.switched_on(self._vaults):
            self._vaults._state.forget_item(vault_id, item_id)
        return answer

    async def items_usage(self, vault_id: str, item_ids: Sequence[str]) -> dict[str, Any]:
        """Ask the service which servers use the given items (one batch, at most 500 ids)."""
        _uuid(vault_id, "vault_id")
        ids: list[str] = []
        for item_id in item_ids:
            normalized = _uuid(item_id, "item_id").lower()
            if normalized not in ids:
                ids.append(normalized)
        if not 1 <= len(ids) <= 500:
            raise ValueError("item usage needs 1 to 500 item ids")
        return await self._signed("POST", f"/api/v1/vaults/{vault_id}/items/usage", {"item_ids": ids})

    def verify_for_rewrap(self, vault: Mapping[str, Any], item: Mapping[str, Any]) -> None:
        """Check both of an item's signatures before its key is wrapped for a new vault key.

        *item* is a complete item, or a list row that carries ``nonce`` and
        ``content_signature``: the signatures cover the hash of the ciphertext,
        so the ciphertext itself is only needed to read the item.

        The author's present role does not matter, so items of someone who was
        demoted or has left are kept. An author this computer has not approved
        needs a wrap by an approved current owner or admin, as for reading.
        A revision older than one read on this computer does not pass.
        """
        try:
            self._check_rewrap_signatures(vault, item)
        except VaultStateError:
            raise
        except (crypto.VaultCryptoError, KeyError, TypeError, ValueError) as exc:
            raise VaultItemNotTrustedError("item signatures are missing or malformed") from exc

    def is_older_copy(self, item_id: str, revision: int) -> bool:
        """Whether this computer has read a later revision of the item."""
        if newer_items.switched_on(self._vaults) and revision < newer_items.seen_revision(self._vaults, item_id):
            return True
        return revision < self._vaults._state.load().get("item_revisions", {}).get(item_id, 0)

    def is_signed_app_key(self, vault: Mapping[str, Any], item_id: str, item: Mapping[str, Any]) -> bool:
        """Whether the content signature is that of a Servonaut key, also when the answer names another type."""
        identity = current_identity(self._vaults._identity_store)
        signers = [(str(identity.identity_id), crypto.public_from_seed(identity_signing_seed(identity)))]
        identities = identities_of(vault, {})
        author_id = str(item.get("author_identity_id"))
        author = identities.get(author_id) if isinstance(identities, Mapping) else None
        try:
            if isinstance(author, Mapping) and not is_personal_scope(vault):
                signers.append((author_id, decode_b64(author["sig_public_key"], "author.sig_public_key")))
            signature = decode_b64(item["content_signature"], "item.content_signature")
            nonce = decode_b64(item["nonce"], "item.nonce")
            hashes = [decode_b64(item["ciphertext_sha256"], "item.ciphertext_sha256")]
            if "ciphertext" in item:
                hashes.append(crypto.sha256(decode_b64(item["ciphertext"], "item.ciphertext")))
            return any(
                crypto.verify(signing_key, crypto.item_content_message_from_hash(
                    str(vault["vault_id"]), item_id, app_type, item["revision"], nonce, ciphertext_hash,
                    item.get("public_fingerprint"), signer_id,
                ), signature)
                for app_type in APP_KEY_TYPES
                for signer_id, signing_key in signers
                for ciphertext_hash in hashes
            )
        except (crypto.VaultCryptoError, KeyError, TypeError, ValueError):
            return False  # An answer this incomplete shows no Servonaut key.

    def _take_proofs(self, vault: Mapping[str, Any], item: Mapping[str, Any], ciphertext_hash: bytes) -> None:
        """A signature by pinned keys over a signer id shows that their holder claims it."""
        identities = identities_of(vault)
        if is_personal_scope(vault) or not isinstance(identities, Mapping):
            return
        chain = newer_items.chain_of(self._vaults, str(vault.get("vault_id")))
        for signature_field, signer_field in (
            ("content_signature", "author_identity_id"), ("wrap_signature", "wrapper_identity_id"),
        ):
            signer_id = str(item.get(signer_field))
            signer = identities.get(signer_id)
            try:
                if not isinstance(signer, Mapping) or str(signer.get("identity_id")) != signer_id:
                    continue
                if not self._vaults.roster.wants_proof(signer):
                    continue
                vault_id, item_id = str(vault["vault_id"]), str(item["item_id"])
                if signer_field == "author_identity_id":
                    message = crypto.item_content_message_from_hash(
                        vault_id, item_id, str(item["type"]), int(item["revision"]),
                        decode_b64(item["nonce"], "item.nonce"), ciphertext_hash, item.get("public_fingerprint"),
                        signer_id,
                    )
                else:
                    message = newer_items.wrap_message(
                        chain, vault_id, item_id, int(item["revision"]), int(item["key_version"]),
                        decode_b64(item["wrapped_item_key"], "item.wrapped_item_key"), ciphertext_hash, signer_id,
                    )
                key = decode_b64(signer["sig_public_key"], "signer.sig_public_key")
                if crypto.verify(key, message, decode_b64(item[signature_field], signature_field)):
                    self._vaults.roster.prove(signer)
            except (crypto.VaultCryptoError, KeyError, TypeError, ValueError):
                continue  # the checks of the item say what is wrong with it

    def _check_rewrap_signatures(self, vault: Mapping[str, Any], item: Mapping[str, Any]) -> None:
        ciphertext_hash = decode_b64(item["ciphertext_sha256"], "item.ciphertext_sha256")
        if "ciphertext" in item and crypto.sha256(decode_b64(item["ciphertext"], "item.ciphertext")) != ciphertext_hash:
            raise VaultItemNotTrustedError("item ciphertext hash does not match")
        if item["type"] in APP_KEY_TYPES and not is_personal_scope(vault):
            raise VaultItemNotTrustedError("Servonaut keys belong in the personal vault")
        vault_id, item_id = str(vault["vault_id"]), str(item["item_id"])
        revision = _positive_int(item.get("revision"), "item.revision")
        if self.is_older_copy(item_id, revision):
            raise VaultItemNotTrustedError("item revision is older than one read on this computer")
        key_version = _positive_int(item.get("key_version"), "item.key_version")
        current_version = _positive_int(vault.get("current_version"), "vault.current_version")
        if key_version > current_version:
            raise VaultChangedMeanwhileError(item_id=item_id, ahead=newer_items.switched_on(self._vaults))
        if key_version < current_version:
            raise VaultItemNotTrustedError("item is left at an older vault key version")
        author_id, wrapper_id = str(item["author_identity_id"]), str(item["wrapper_identity_id"])
        self._take_proofs(vault, item, ciphertext_hash)
        author, wrapper = self._rewrap_signer(vault, author_id), self._rewrap_signer(vault, wrapper_id)
        content_ok = crypto.verify(
            author.signing_key,
            crypto.item_content_message_from_hash(
                vault_id, item_id, str(item["type"]), revision, decode_b64(item["nonce"], "item.nonce"),
                ciphertext_hash, item.get("public_fingerprint"), author_id,
            ),
            decode_b64(item["content_signature"], "item.content_signature"),
        )
        wrap_ok = crypto.verify(
            wrapper.signing_key,
            newer_items.wrap_message(
                newer_items.chain_of(self._vaults, vault_id), vault_id, item_id, revision, key_version,
                decode_b64(item["wrapped_item_key"], "item.wrapped_item_key"), ciphertext_hash, wrapper_id,
            ),
            decode_b64(item["wrap_signature"], "item.wrap_signature"),
        )
        if not content_ok or not wrap_ok:
            raise VaultItemNotTrustedError("item content or wrap signature does not match its signer")
        counts = counts_as_wrapper(wrapper_id, self._vaults.reported_grant_note(vault_id))
        if not (author.approved or (wrapper.approved and wrapper.manages and counts)):
            raise self._signer_not_approved(vault, author_id, wrapper_id)

    def _rewrap_signer(self, vault: Mapping[str, Any], identity_id: str) -> _RewrapSigner:
        """The listed identity behind a signature; for a personal vault only the unlocked local one."""
        if is_personal_scope(vault):
            identity = self._own_personal_identity(vault)
            if identity_id != str(identity.identity_id):
                raise VaultItemNotTrustedError("personal vault item was not signed by the local identity")
            return _RewrapSigner(crypto.public_from_seed(identity_signing_seed(identity)), approved=True, manages=True)
        identities = identities_of(vault, {})
        signer = identities.get(identity_id) if isinstance(identities, Mapping) else None
        if not isinstance(signer, Mapping) or str(signer.get("identity_id")) != identity_id:
            raise VaultItemNotTrustedError("item signer is not listed in the vault")
        self._vaults._pins.verify_identity(signer)
        return _RewrapSigner(
            decode_b64(signer["sig_public_key"], "signer.sig_public_key"),
            approved=not self._vaults.is_untrusted_signer(vault, signer),
            manages=any(
                isinstance(entry, Mapping) and entry.get("user_id") == signer["user_id"]
                and str(entry.get("role")) in {"admin", "owner"}
                for entry in vault.get("roster", [])
            ),
        )

    def _version(self, vault: Mapping[str, Any], number: int) -> Mapping[str, Any]:
        for version in vault.get("versions", []):
            if int(version.get("version", 0)) == number:
                return version
        raise VaultStateError("item references a missing vault version")

    def _signer_not_approved(self, vault: Mapping[str, Any], *identity_ids: str) -> VaultItemSignerNotApproved:
        roster = self._vaults.roster
        return VaultItemSignerNotApproved(
            registered_again=roster.waits_under(vault, identity_ids),
            disputed_id=roster.disputed_under(vault, identity_ids),
        )

    def _verify_item_trust(
        self, vault: Mapping[str, Any], item: Mapping[str, Any], ciphertext_hash: bytes,
        wrapped_key: bytes, chain: Any,
    ) -> None:
        if is_personal_scope(vault):
            self._verify_personal_item_trust(vault, item, ciphertext_hash, wrapped_key, chain)
            return
        self._take_proofs(vault, item, ciphertext_hash)
        reported = newer_items.reported(self._vaults, chain, vault)
        identities = identities_of(vault, {})
        roster = vault.get("roster", [])
        roles = {int(entry["user_id"]): str(entry.get("role", "viewer")) for entry in roster if isinstance(entry, Mapping)}
        by_identity = {str(identity_id): identity for identity_id, identity in identities.items() if isinstance(identity, Mapping)}
        author_id = str(item["author_identity_id"])
        author = by_identity.get(author_id)
        author_ok = False

        def role_ok(identity: Mapping[str, Any], allowed: set[str]) -> bool:
            return roles.get(int(identity["user_id"]), "viewer") in allowed

        # A member's replaced identity stays untrusted until its safety number is
        # approved; everything else follows the usual role rules.
        active_ids = self._vaults._active_identity_ids(vault)
        author_untrusted = author is not None and self._vaults.is_untrusted_signer(vault, author, active_ids)
        if author is not None and not author_untrusted and author_id not in reported \
                and role_ok(author, {"member", "admin", "owner"}):
            author_ok = crypto.verify(
                decode_b64(author["sig_public_key"], "author.sig_public_key"),
                crypto.item_content_message_from_hash(
                    str(vault["vault_id"]), str(item["item_id"]), str(item["type"]), int(item["revision"]),
                    decode_b64(item["nonce"], "item.nonce"), ciphertext_hash, item.get("public_fingerprint"),
                    author_id,
                ),
                decode_b64(item["content_signature"], "item.content_signature"),
            )
        wrapper_id = str(item["wrapper_identity_id"])
        wrapper = by_identity.get(wrapper_id)
        wrapper_ok = False
        wrapper_untrusted = wrapper is not None and self._vaults.is_untrusted_signer(vault, wrapper, active_ids)
        counts = counts_as_wrapper(wrapper_id, self._vaults.reported_grant_note(str(vault["vault_id"])))
        if wrapper is not None and counts and not wrapper_untrusted and wrapper_id not in reported \
                and role_ok(wrapper, {"admin", "owner"}):
            wrapper_ok = int(item["key_version"]) == int(vault["current_version"]) and crypto.verify(
                decode_b64(wrapper["sig_public_key"], "wrapper.sig_public_key"),
                newer_items.wrap_message(
                    chain, str(vault["vault_id"]), str(item["item_id"]), int(item["revision"]),
                    int(item["key_version"]), wrapped_key, ciphertext_hash, wrapper_id,
                ),
                decode_b64(item["wrap_signature"], "item.wrap_signature"),
            )
        if not author_ok and not wrapper_ok:
            if author_untrusted or wrapper_untrusted:
                raise self._signer_not_approved(vault, author_id, wrapper_id)
            raise VaultItemNotTrustedError("item has no trusted content or current admin wrap signature")

    def _own_personal_identity(self, vault: Mapping[str, Any]) -> Any:
        """The unlocked identity, once the vault's owner and scope are confirmed to be this user's."""
        identity = current_identity(self._vaults._identity_store)
        user_id = getattr(identity, "user_id", None)
        owner_user_id = vault.get("owner_user_id")
        if (
            isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1
            or isinstance(owner_user_id, bool) or owner_user_id != user_id
            or vault.get("scope") != f"user:{user_id}"
        ):
            raise VaultStateError("personal vault ownership does not match local identity")
        return identity

    def _verify_personal_item_trust(
        self, vault: Mapping[str, Any], item: Mapping[str, Any], ciphertext_hash: bytes,
        wrapped_key: bytes, chain: Any,
    ) -> None:
        """Verify sparse personal-vault items against local custody only.

        Personal responses intentionally omit roster and identity maps.  Their
        owner and scope must nevertheless match the unlocked identity already
        used to verify the vault chain; no signing key supplied by the server
        is accepted for either item signature.
        """
        identity = self._own_personal_identity(vault)
        identity_id = str(identity.identity_id)
        signing_key = crypto.public_from_seed(identity_signing_seed(identity))
        author_id = str(item["author_identity_id"])
        author_ok = author_id == identity_id and crypto.verify(
            signing_key,
            crypto.item_content_message_from_hash(
                str(vault["vault_id"]), str(item["item_id"]), str(item["type"]), int(item["revision"]),
                decode_b64(item["nonce"], "item.nonce"), ciphertext_hash, item.get("public_fingerprint"), author_id,
            ),
            decode_b64(item["content_signature"], "item.content_signature"),
        )
        wrapper_id = str(item["wrapper_identity_id"])
        wrapper_ok = (
            wrapper_id == identity_id
            and int(item["key_version"]) == int(vault["current_version"])
            and crypto.verify(
                signing_key,
                newer_items.wrap_message(
                    chain, str(vault["vault_id"]), str(item["item_id"]), int(item["revision"]),
                    int(item["key_version"]), wrapped_key, ciphertext_hash, wrapper_id,
                ),
                decode_b64(item["wrap_signature"], "item.wrap_signature"),
            )
        )
        if not author_ok and not wrapper_ok:
            raise VaultStateError("item has no trusted content or current admin wrap signature")

    @staticmethod
    def _validate_payload(item_type: str, payload: Mapping[str, Any], fingerprint: Any) -> None:
        if item_type in APP_KEY_TYPES:
            _validate_app_key_payload(item_type, payload, fingerprint)
            return
        if not isinstance(payload.get("name"), str) or not 1 <= len(payload["name"]) <= _ITEM_NAME_MAX:
            raise ValueError("vault item name must contain 1 to 200 characters")
        if not isinstance(payload.get("notes", ""), str) or len(payload.get("notes", "")) > 4000:
            raise ValueError("vault item notes must contain at most 4000 characters")
        if item_type in _SSH_TYPES:
            if not isinstance(fingerprint, str) or not fingerprint.startswith("SHA256:"):
                raise ValueError("SSH vault items require their public key fingerprint")
            if not isinstance(payload.get("public_key"), str) or not isinstance(payload.get("private_key_openssh"), str):
                raise ValueError("SSH vault items require an OpenSSH public and private key")
            public_key = payload["public_key"]
            private_key = payload["private_key_openssh"]
            actual_fingerprint = crypto.ssh_public_fingerprint(public_key)
            derived_public_key = crypto.openssh_public_key_from_private(private_key.encode("utf-8"))
            if actual_fingerprint != fingerprint or crypto.ssh_public_fingerprint(derived_public_key) != fingerprint:
                raise ValueError("SSH public key, private key, and fingerprint must match")
            if payload.get("key_type") != public_key.split()[0]:
                raise ValueError("SSH item key_type must match the OpenSSH public key")
        elif fingerprint is not None:
            raise ValueError("only SSH vault items may carry a public fingerprint")


def _b64_exact(value: Any, length: int, field: str) -> bytes:
    """Decode strict base64 of exactly *length* bytes; the message never holds the value."""
    try:
        raw = base64.b64decode(value, validate=True) if isinstance(value, str) else b""
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) != length:
        raise ValueError(f"Servonaut key {field} must be base64 of {length} bytes")
    return raw


def _validate_app_key_payload(item_type: str, payload: Mapping[str, Any], fingerprint: Any) -> None:
    """Check a Memory Sync or config sync key payload against its own fingerprint.

    Messages name the field only, never a value, because the payload holds key material.
    """
    if payload.get("v") != 1 or isinstance(payload.get("v"), bool):
        raise ValueError("Servonaut key payload version is not supported")
    name = payload.get("name")
    if not isinstance(name, str) or not 1 <= len(name) <= _ITEM_NAME_MAX:
        raise ValueError("vault item name must contain 1 to 200 characters")
    if not isinstance(fingerprint, str) or not _FINGERPRINT_HEX.fullmatch(fingerprint):
        raise ValueError("Servonaut key fingerprint must be 64 lowercase hex characters")
    if payload.get("public_fingerprint") != fingerprint:
        raise ValueError("Servonaut key fingerprint does not match the item")
    created_at = payload.get("created_at")
    try:
        datetime.fromisoformat(created_at.replace("Z", "+00:00") if isinstance(created_at, str) else "")
    except ValueError as exc:
        raise ValueError("Servonaut key created_at must be an ISO timestamp") from exc
    if item_type == MEMORY_KEY:
        _validate_memory_key(payload, fingerprint)
    else:
        _validate_config_sync_key(payload, fingerprint)


def _validate_memory_key(payload: Mapping[str, Any], fingerprint: str) -> None:
    user_id = payload.get("user_id")
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
        raise ValueError("Servonaut Memory Sync key user_id must be a positive integer")
    public_key = _b64_exact(payload.get("public_key"), 32, "public_key")
    private_key = _b64_exact(payload.get("private_key"), 32, "private_key")
    if not hmac.compare_digest(hashlib.sha256(public_key).hexdigest(), fingerprint):
        raise ValueError("Servonaut Memory Sync key fingerprint does not match its public key")
    if not hmac.compare_digest(crypto.x25519_public(private_key), public_key):
        raise ValueError("Servonaut Memory Sync key private key does not match its public key")


def _validate_config_sync_key(payload: Mapping[str, Any], fingerprint: str) -> None:
    key = _b64_exact(payload.get("key"), 32, "key")
    if not hmac.compare_digest(hmac.new(key, CONFIG_KEY_ID_LABEL, hashlib.sha256).hexdigest(), fingerprint):
        raise ValueError("Servonaut config sync key id does not match its key")
