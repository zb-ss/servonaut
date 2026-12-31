"""Where the Memory Sync key is kept, and how a device gets at it.

A key kept in the user's vault is a ``memory_key`` item of the personal
vault; a key kept under a passphrase is a wrapped blob at the service (and,
on devices that unlocked it before, a local ``keys.json``).  This module
decides which applies, loads the key from the vault when it can, and
enrols a new key in the vault.  It holds no state beyond a small public
marker file, so every surface (app, CLI, MCP server, relay) can build one.

The marker (``key_custody.json``) holds public values only.  It lets a
device start without asking the service where the key is kept, because
that lookup is rate limited and a vault-custody account has no local
``keys.json`` to stand in for it.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import json
import logging
import os
import re
import tempfile
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional

import httpx

from servonaut.config.schema import MemoryConfig
from servonaut.services.api_client import APIError, NotFoundError, RateLimitedError
from servonaut.services.memory import crypto
from servonaut.services.memory.interfaces import (
    KeyMaterial,
    VaultCustodyLocked,
    VaultCustodyUnavailable,
)
from servonaut.services.memory.rate_limiter import RateLimitKey, RateLimitWouldBlockError
from servonaut.services.vault.app_keys import AppKeyItems, PersonalVaultNeedsUpdate, PersonalVaultUnopenable
from servonaut.services.vault.crypto import IntegrityError
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.state_lock import StateLockError
from servonaut.services.vault.items import MEMORY_KEY
from servonaut.services.vault.team_vault_client import VaultNoAccessError

logger = logging.getLogger(__name__)

#: Where every surface keeps the public custody marker (the app, the CLI, the MCP server).
DEFAULT_MARKER_PATH = Path.home() / ".servonaut" / "memory" / "key_custody.json"

#: What a lookup over the network can raise: a service answer, a socket error, or an
#: httpx transport error (``httpx.ConnectError`` is not an ``OSError``).
NETWORK_ERRORS: tuple[type[BaseException], ...] = (APIError, OSError, httpx.HTTPError)
_LOOKUP_ERRORS: tuple[type[BaseException], ...] = NETWORK_ERRORS + (VaultCustodyUnavailable,)
#: What reading an open vault can raise; an answer that does not verify is an IntegrityError.
_VAULT_READ_ERRORS: tuple[type[BaseException], ...] = NETWORK_ERRORS + (IntegrityError,)

CUSTODY_VAULT = "vault"
CUSTODY_PASSPHRASE = "passphrase"

MODE_VAULT = "vault"
MODE_NEEDS_VAULT_DEVICE = "needs_vault_device"
MODE_PASSPHRASE = "passphrase"

_KEYS_ME_PATH = "/api/v1/memory/keys/me"
_KEYS_PATH = "/api/v1/memory/keys"
_KEYS_ROTATE_PATH = "/api/v1/memory/keys/rotate"
_MEMORY_KEY_IN_USE = "memory_key_in_use"
_ITEM_TYPE_EXISTS = "item_type_exists"
_MARKER_FILE_VERSION = 1
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
_KEY_ITEM_NAME = "Servonaut Memory Sync key"
_KEY_ITEM_VERSION = 1
_RAW_KEY_BYTES = 32


@dataclass(frozen=True)
class KeyRecord:
    """The service's record of the active key; ``custody`` is already fail-closed."""

    id: Any
    fingerprint: str
    public_key: str
    wrapped_private_key: Any
    custody: str
    custody_changed_at: Optional[str]


def parse_key_record(data: Any) -> KeyRecord:
    """Read ``GET /keys/me`` so that anything unclear means vault custody.

    Passphrase custody needs a non-empty wrapped key and a custody value
    that is absent or ``"passphrase"``.  A record with a null wrap, an
    explicit vault value or an unknown value is vault custody: treating it
    as a passphrase key would prompt for a passphrase that cannot open it.
    ``custody_changed_at`` may be null (a key enrolled directly in the vault).
    """
    if not isinstance(data, dict):
        raise VaultCustodyUnavailable("The key record from the service is unreadable.")
    # A 200 without an identity is a malformed answer, not "the key is in the
    # vault": acting on it would run the vault cleanup with no key behind it.
    for field in ("fingerprint", "public_key"):
        if not isinstance(data.get(field), str) or not data[field]:
            raise VaultCustodyUnavailable("The key record from the service is unreadable.")
    wrapped = data.get("wrapped_private_key")
    custody = data.get("custody")
    has_wrap = bool(wrapped) and isinstance(wrapped, (str, dict))
    is_passphrase = has_wrap and custody in (None, CUSTODY_PASSPHRASE)
    return KeyRecord(
        id=data.get("id"),
        fingerprint=str(data.get("fingerprint") or ""),
        public_key=str(data.get("public_key") or ""),
        wrapped_private_key=wrapped if is_passphrase else None,
        custody=CUSTODY_PASSPHRASE if is_passphrase else CUSTODY_VAULT,
        custody_changed_at=data.get("custody_changed_at") or None,
    )


class ResolutionKind(str, Enum):
    VAULT_KEY = "vault_key"
    VAULT_LOCKED = "vault_locked"
    PASSPHRASE = "passphrase"
    NOT_ENROLLED = "not_enrolled"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class Resolution:
    """The outcome of :meth:`MemoryKeyCustody.resolve`.

    ``material`` is set for ``VAULT_KEY``; ``record`` for ``PASSPHRASE`` when
    the service was asked (``None`` means "use keys.json"); ``reason`` explains
    ``VAULT_LOCKED`` and ``UNAVAILABLE``; ``error`` carries the failure behind
    an ``UNAVAILABLE`` (for example a rate limit) so the caller can re-raise it.
    """

    kind: ResolutionKind
    material: Optional[KeyMaterial] = None
    fingerprint: Optional[str] = None
    record: Optional[KeyRecord] = None
    reason: Optional[str] = None
    error: Optional[BaseException] = None
    custody: Optional[str] = None


@dataclass(frozen=True)
class CustodyMarker:
    """Public facts about where this account's key is kept, as last seen."""

    user_id: int
    custody: str
    fingerprint: str
    public_key: str
    checked_at: str


@dataclass(frozen=True)
class RotationResult:
    """How a vault-mode key rotation ended (public values only).

    ``old_item_kept`` is true when the service still needs the previous key
    for older memory; the next vault unlock retries the delete through
    :meth:`MemoryKeyCustody.retry_pending_item_cleanup`.  ``upload_error`` is
    ``None`` when local memory was uploaded again under the new key, else the
    reason the queue was left non-empty.
    """

    fingerprint: str
    previous_fingerprint: str
    old_item_kept: bool
    upload_error: Optional[str] = None


#: Called with the new key once the service accepted it; uploads local memory
#: again under it and returns an error reason, or ``None`` when the queue drained.
RotationUploader = Callable[[KeyMaterial], Awaitable[Optional[str]]]


@dataclass
class _VaultOutcome:
    """Either a final answer from the vault step, or what it learned for the next step."""

    resolution: Optional[Resolution] = None
    record: Optional[KeyRecord] = None
    looked_up: bool = False
    #: The vault was read and holds no key item (not merely locked or absent).
    open_without_key: bool = False


def _vault_failed(exc: BaseException) -> _VaultOutcome:
    # A vault that needs a newer version carries its own code, not the unopenable one.
    reason = exc.code if isinstance(exc, PersonalVaultUnopenable) else "vault_unreadable"
    return _VaultOutcome(Resolution(ResolutionKind.UNAVAILABLE, reason=reason, error=exc))


def _previous_key_in_use() -> APIError:
    return APIError(
        code=_ITEM_TYPE_EXISTS, status=409,
        message="a previous Memory Sync key item is still in use",
    )


class MemoryKeyCustody:
    """Decide where the key lives, load it from the vault, enrol it in the vault.

    Args:
        api_client: Service client (``get`` for the key record, ``request_signed`` for key writes).
        auth_service: Resolves the signed-in user id.
        rate_limiter: The Memory Sync limiter; the key lookup takes a ``KEYS_ME`` slot.
        app_keys_provider: Returns the vault's :class:`AppKeyItems`, or ``None``
            while the vault is absent or locked.
        signer_provider: Returns the device signer; raises ``VaultUserError`` when locked.
        marker_path: Where the public marker lives.
        writable: Whether this process may write the marker, enrol and clean up.
            Headless processes pass ``False``.
        remote_identity_provider: Tells whether the account has a vault
            identity anywhere; needed by :meth:`enrolment_mode`.
        memory_config_provider: Supplies the custody check interval.
        on_vault_detected: Called (writable only) when the throttled check
            finds the key moved to the vault; the owner runs the local cleanup.
        key_cache_path: The passphrase key file; defaults to ``keys.json``
            beside the marker.
        clock: Seconds since the epoch; tests replace it.
    """

    def __init__(
        self,
        api_client: Any,
        auth_service: Any,
        rate_limiter: Any,
        app_keys_provider: Callable[[], Optional[AppKeyItems]],
        signer_provider: Callable[[], Any],
        marker_path: Path,
        writable: bool,
        *,
        remote_identity_provider: Optional[Callable[[], Awaitable[bool]]] = None,
        memory_config_provider: Optional[Callable[[], MemoryConfig]] = None,
        on_vault_detected: Optional[Callable[[], None]] = None,
        key_cache_path: Optional[Path] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._api = api_client
        self._auth = auth_service
        self._limiter = rate_limiter
        self._app_keys_provider = app_keys_provider
        self._signer_provider = signer_provider
        self._marker_path = Path(marker_path)
        self._writable = writable
        self._remote_identity_provider = remote_identity_provider
        self._memory_config_provider = memory_config_provider
        self._on_vault_detected = on_vault_detected
        self._key_cache_path = key_cache_path or self._marker_path.parent / "keys.json"
        self._clock = clock
        # (when, record) of the last ``GET /keys/me`` this process made.
        self._record_cache: Optional[tuple[float, Optional[KeyRecord]]] = None
        # The key the service still names although the open vault does not hold it.
        self._missing_fingerprint: Optional[str] = None
        self._asked_again = False

    # ------------------------------------------------------------------
    # Resolution
    # ------------------------------------------------------------------

    async def resolve(self, *, quiet: bool = False) -> Resolution:
        """Say where the key is and, for the vault, hand it over.

        ``quiet`` is for start-up: it never asks the service when nothing
        local says an account has a key (no item, no marker, no ``keys.json``),
        and never runs the periodic custody check, so a start makes no
        ``GET /keys/me`` for someone who never set Memory Sync up.
        """
        resolution = await self._resolve(quiet)
        #: The last answer: the personal vault takes a newer version to open.
        self.vault_needs_update = resolution.reason == PersonalVaultNeedsUpdate.code
        return resolution

    async def _resolve(self, quiet: bool) -> Resolution:
        try:
            user_id = await self._user_id()
        except _LOOKUP_ERRORS as exc:
            return Resolution(ResolutionKind.UNAVAILABLE, reason="user_id_unavailable", error=exc)
        marker = self._read_marker(user_id)
        items = self._app_keys_provider()
        if items is not None:
            outcome = await self._resolve_from_vault(items, user_id, marker)
            if outcome.resolution is not None:
                return outcome.resolution
            return await self._resolve_without_item(
                user_id, marker, outcome.record, outcome.looked_up, quiet,
                open_without_key=outcome.open_without_key)
        return await self._resolve_without_item(user_id, marker, None, False, quiet)

    async def _resolve_from_vault(
        self, items: AppKeyItems, user_id: int, marker: Optional[CustodyMarker],
    ) -> _VaultOutcome:
        try:
            refs = await items.list(MEMORY_KEY)
        except StateLockError as exc:
            return _VaultOutcome(Resolution(
                ResolutionKind.UNAVAILABLE, reason="vault_records_busy", error=exc))
        except (PersonalVaultUnopenable, VaultNoAccessError) as exc:
            return _vault_failed(exc)
        except VaultUserError:
            return _VaultOutcome()  # locked: handled like an absent vault
        except _VAULT_READ_ERRORS as exc:
            return _vault_failed(exc)
        if not refs:
            return _VaultOutcome(open_without_key=True)
        fingerprints = [ref.public_fingerprint for ref in refs]
        # A marker that says passphrase never stands in for the service: the
        # item may be the half-finished end of a move.
        trust_marker = (
            marker is not None and marker.custody == CUSTODY_VAULT
            and marker.fingerprint in fingerprints
        )
        if self._writable:
            if trust_marker and len(refs) == 1:
                return await self._adopt(items, user_id, marker.fingerprint, marker.custody)
            return await self._resolve_by_service(items, user_id, fingerprints)
        return await self._resolve_read_only(items, user_id, fingerprints, marker, trust_marker)

    async def _resolve_read_only(
        self, items: AppKeyItems, user_id: int, fingerprints: list[str],
        marker: Optional[CustodyMarker], trust_marker: bool,
    ) -> _VaultOutcome:
        """A reader that must not write: no call for one item, the service for two.

        With two items a marker can be stale after a rotation elsewhere, so
        the service's (cached, rate limited) answer wins; the marker only
        stands in when the service cannot be reached.
        """
        if len(fingerprints) == 1:
            if trust_marker:
                return await self._adopt(items, user_id, marker.fingerprint, marker.custody)
            return await self._adopt(items, user_id, fingerprints[0], None)
        outcome = await self._resolve_by_service(items, user_id, fingerprints)
        unreachable = (
            outcome.resolution is not None
            and outcome.resolution.kind is ResolutionKind.UNAVAILABLE
            and outcome.resolution.reason == "keys_me_unavailable"
        )
        if unreachable and trust_marker:
            return await self._adopt(items, user_id, marker.fingerprint, None)
        return outcome

    async def _resolve_by_service(
        self, items: AppKeyItems, user_id: int, fingerprints: list[str],
    ) -> _VaultOutcome:
        try:
            record = await self._fetch_record()
        except _LOOKUP_ERRORS as exc:
            return _VaultOutcome(Resolution(
                ResolutionKind.UNAVAILABLE, reason="keys_me_unavailable", error=exc))
        if record is None:
            # Items without a key at the service: an enrolment that crashed
            # before its POST. The enrolment resumes from the item.
            return _VaultOutcome(Resolution(ResolutionKind.NOT_ENROLLED))
        if record.fingerprint in fingerprints:
            return await self._adopt(items, user_id, record.fingerprint, record.custody)
        return _VaultOutcome(record=record, looked_up=True)

    async def _adopt(
        self, items: AppKeyItems, user_id: int, fingerprint: str, custody: Optional[str],
    ) -> _VaultOutcome:
        try:
            payload = await items.read(MEMORY_KEY, fingerprint)
        except StateLockError as exc:
            return _VaultOutcome(Resolution(
                ResolutionKind.UNAVAILABLE, reason="vault_records_busy", error=exc))
        except (PersonalVaultUnopenable, VaultNoAccessError) as exc:
            return _vault_failed(exc)
        except VaultUserError:
            return _VaultOutcome()
        except _VAULT_READ_ERRORS as exc:
            return _vault_failed(exc)
        material = self._material_from_payload(payload, user_id, fingerprint)
        if material is None:
            return _VaultOutcome(Resolution(
                ResolutionKind.UNAVAILABLE, reason="vault_key_invalid"))
        self._write_marker(CustodyMarker(
            user_id=user_id,
            custody=custody or CUSTODY_VAULT,
            fingerprint=fingerprint,
            public_key=base64.b64encode(material.public_key).decode(),
            checked_at=self._now_iso(),
        ))
        return _VaultOutcome(Resolution(
            ResolutionKind.VAULT_KEY, material=material, fingerprint=fingerprint, custody=custody))

    async def _resolve_without_item(
        self, user_id: int, marker: Optional[CustodyMarker],
        record: Optional[KeyRecord], looked_up: bool, quiet: bool = False,
        *, open_without_key: bool = False,
    ) -> Resolution:
        if marker is not None and marker.custody == CUSTODY_VAULT:
            if open_without_key and not quiet:
                return await self._check_missing_key(user_id, marker)
            return Resolution(ResolutionKind.VAULT_LOCKED, fingerprint=marker.fingerprint,
                              reason="vault_locked")
        if looked_up:
            return self._from_record(user_id, record)
        if self._key_cache_path.exists():
            return await self._throttled_check(user_id, marker, quiet)
        if quiet:
            return Resolution(ResolutionKind.NOT_ENROLLED)
        try:
            record = await self._fetch_record()
        except _LOOKUP_ERRORS as exc:
            return Resolution(ResolutionKind.UNAVAILABLE, reason="keys_me_unavailable", error=exc)
        if record is None:
            return Resolution(ResolutionKind.NOT_ENROLLED)
        return self._from_record(user_id, record)

    def ask_again(self) -> None:
        """The person asked: the next look for a missing key goes to the service at once."""
        self._asked_again = True
        self._record_cache = None

    async def _check_missing_key(self, user_id: int, marker: CustodyMarker) -> Resolution:
        """The marker says "in the vault" but the open vault holds no key.

        The vault may have been replaced on another computer, so the service
        is asked: once per check interval, or at once after :meth:`ask_again`.
        Only its answer that no key is registered allows a new one to be set up.
        """
        asked, self._asked_again = self._asked_again, False
        locked = Resolution(ResolutionKind.VAULT_LOCKED, fingerprint=marker.fingerprint,
                            reason="vault_key_missing")
        if not asked and not self._check_due(marker):
            if self._missing_fingerprint == marker.fingerprint:
                return locked
            return dataclasses.replace(locked, reason="vault_key_unchecked")
        try:
            record = await self._fetch_record()
        except _LOOKUP_ERRORS as exc:
            limited = isinstance(exc, (VaultCustodyUnavailable, RateLimitedError))
            return Resolution(ResolutionKind.UNAVAILABLE, error=exc,
                              reason="keys_me_limited" if limited else "keys_me_unavailable")
        if record is None:
            self._delete_marker()
            return Resolution(ResolutionKind.NOT_ENROLLED)
        resolution = self._from_record(user_id, record)
        if record.fingerprint != marker.fingerprint or resolution.kind is not ResolutionKind.VAULT_LOCKED:
            return resolution
        self._missing_fingerprint = record.fingerprint
        return dataclasses.replace(resolution, reason="vault_key_missing")

    def _from_record(self, user_id: int, record: Optional[KeyRecord]) -> Resolution:
        if record is None:
            return Resolution(ResolutionKind.NOT_ENROLLED)
        self._write_marker(CustodyMarker(
            user_id=user_id, custody=record.custody, fingerprint=record.fingerprint,
            public_key=record.public_key, checked_at=self._now_iso(),
        ))
        if record.custody == CUSTODY_VAULT:
            return Resolution(ResolutionKind.VAULT_LOCKED, fingerprint=record.fingerprint,
                              record=record, reason="vault_locked")
        return Resolution(ResolutionKind.PASSPHRASE, fingerprint=record.fingerprint, record=record)

    async def _throttled_check(
        self, user_id: int, marker: Optional[CustodyMarker], quiet: bool = False,
    ) -> Resolution:
        """Devices on the ``keys.json`` fast path ask the service at most once per interval."""
        fast_path = Resolution(ResolutionKind.PASSPHRASE, record=None)
        if quiet or not self._writable or not self._check_due(marker):
            return fast_path
        try:
            record = await self._fetch_record()
        except _LOOKUP_ERRORS as exc:
            logger.debug("custody check skipped: %s", exc.__class__.__name__)
            return fast_path
        if record is None:
            return fast_path
        resolution = self._from_record(user_id, record)
        if resolution.kind is ResolutionKind.VAULT_LOCKED:
            self._run_vault_detected()
            return resolution
        return fast_path

    def _check_due(self, marker: Optional[CustodyMarker]) -> bool:
        if marker is None:
            return True
        try:
            checked = datetime.fromisoformat(marker.checked_at).timestamp()
        except ValueError:
            return True
        return self._clock() - checked >= self._check_interval_seconds()

    def _memory_config(self) -> MemoryConfig:
        return self._memory_config_provider() if self._memory_config_provider else MemoryConfig()

    def _check_interval_seconds(self) -> float:
        return self._memory_config().custody_check_interval_seconds()

    def _run_vault_detected(self) -> None:
        if self._on_vault_detected is None:
            return
        try:
            self._on_vault_detected()
        except Exception:  # noqa: BLE001 — cleanup is best effort; a re-run finishes it
            logger.warning("passphrase leftovers cleanup failed", exc_info=True)

    async def _fetch_record(self, *, fresh: bool = False) -> Optional[KeyRecord]:
        """``GET /keys/me``; ``None`` when the account has no key.

        The answer is kept for ``vault_key_recheck_seconds`` so the callers of
        one start or one set-up share a lookup. The limiter is asked without
        waiting: the server allows only a few of these per hour, and a lookup
        that sleeps for the rest of the window would hang whatever asked.
        ``fresh`` skips the kept answer (a key change must see the truth).

        Raises:
            VaultCustodyUnavailable: ``keys_me_limited`` when no slot is free.
        """
        cached = self._record_cache
        if cached is not None and not fresh:
            stamp, kept = cached
            if self._clock() - stamp < self._memory_config().vault_key_recheck_wait():
                return kept
        try:
            await self._limiter.acquire(RateLimitKey.KEYS_ME, block=False)
        except RateLimitWouldBlockError as exc:
            raise VaultCustodyUnavailable("keys_me_limited") from exc
        record: Optional[KeyRecord]
        try:
            data = await self._api.get(_KEYS_ME_PATH, retry_on_401=False)
        except NotFoundError:
            record = None
        except RateLimitedError:
            self._limiter.record_429(RateLimitKey.KEYS_ME)
            raise
        else:
            record = parse_key_record(data)
        self._record_cache = (self._clock(), record)
        return record

    async def _user_id(self) -> int:
        try:
            user_id = await self._auth.fetch_user_id()
        except NETWORK_ERRORS as exc:
            raise VaultCustodyUnavailable("user_id_unavailable") from exc
        if user_id is None:
            raise VaultCustodyUnavailable("Could not resolve your user id.")
        return int(user_id)

    @staticmethod
    def _material_from_payload(
        payload: Optional[dict], user_id: int, fingerprint: str,
    ) -> Optional[KeyMaterial]:
        """The key from a verified item payload, or ``None`` when it is not this account's key."""
        if not isinstance(payload, dict):
            return None
        try:
            public = base64.b64decode(payload["public_key"], validate=True)
            private = base64.b64decode(payload["private_key"], validate=True)
            owner = int(payload["user_id"])
        except (KeyError, TypeError, ValueError, binascii.Error):
            return None
        if owner != user_id or crypto.fingerprint(public) != fingerprint:
            return None
        if len(private) != _RAW_KEY_BYTES or _derive_public(private) != public:
            return None
        return KeyMaterial(user_id=user_id, public_key=public, private_key=private)

    # ------------------------------------------------------------------
    # Enrolment
    # ------------------------------------------------------------------

    async def enrolment_mode(self) -> str:
        """How a new key would be kept: ``vault``, ``needs_vault_device`` or ``passphrase``.

        An account that has a vault never gets a passphrase key: when this
        device cannot reach the vault the answer is ``needs_vault_device``.
        """
        if self._app_keys_provider() is not None:
            return MODE_VAULT
        if self._remote_identity_provider is None:
            return MODE_PASSPHRASE
        try:
            has_identity = await self._remote_identity_provider()
        except (IntegrityError, VaultUserError, *NETWORK_ERRORS) as exc:
            raise VaultCustodyUnavailable("Could not check your vault.") from exc
        return MODE_NEEDS_VAULT_DEVICE if has_identity else MODE_PASSPHRASE

    async def enrol_in_vault(self) -> KeyMaterial:
        """Create the key in the vault, then register it with the service.

        Safe to run again after a crash: an item that already exists while
        the service has no key is reused.  A refusal by the service deletes
        the item this call created; a transport failure keeps it, because
        the request may have been applied.
        """
        if not self._writable:
            raise RuntimeError("a read-only custody cannot enrol a key")
        items = self._app_keys_provider()
        if items is None:
            raise VaultCustodyLocked("vault_locked")
        signer = self._signer()
        user_id = await self._user_id()
        await self._require_no_service_key()
        material, created = await self._existing_or_new_item(items, user_id)
        fingerprint = crypto.fingerprint(material.public_key)
        try:
            await self._post_vault_key(material, fingerprint, signer)
        except APIError as exc:
            # A 5xx or a gateway timeout may have been applied: the item stays.
            if created and _is_definite_refusal(exc):
                await self._drop_item(items, fingerprint)
            raise
        self._record_cache = None
        self._write_marker(CustodyMarker(
            user_id=user_id, custody=CUSTODY_VAULT, fingerprint=fingerprint,
            public_key=base64.b64encode(material.public_key).decode(),
            checked_at=self._now_iso(),
        ))
        return material

    def _signer(self) -> Any:
        try:
            return self._signer_provider()
        except VaultUserError as exc:
            raise VaultCustodyLocked("device_signature_required") from exc

    async def _require_no_service_key(self) -> None:
        if await self._fetch_record() is not None:
            raise VaultCustodyUnavailable("A Memory Sync key is already registered for your account.")

    async def _existing_or_new_item(
        self, items: AppKeyItems, user_id: int,
    ) -> tuple[KeyMaterial, bool]:
        refs = await items.list(MEMORY_KEY)
        if len(refs) > 1:
            raise VaultCustodyUnavailable("Your vault holds more than one Memory Sync key.")
        if refs:
            payload = await items.read(MEMORY_KEY, refs[0].public_fingerprint)
            material = self._material_from_payload(payload, user_id, refs[0].public_fingerprint)
            if material is None:
                raise VaultCustodyUnavailable("The Memory Sync key in your vault could not be read.")
            return material, False
        return await self._create_item(items, user_id), True

    async def _create_item(self, items: AppKeyItems, user_id: int) -> KeyMaterial:
        pair = crypto.generate_keypair()
        payload = {
            "v": _KEY_ITEM_VERSION,
            "name": _KEY_ITEM_NAME,
            "user_id": user_id,
            "public_key": base64.b64encode(pair.public_key).decode(),
            "private_key": base64.b64encode(pair.private_key).decode(),
            "public_fingerprint": pair.fingerprint,
            "created_at": self._now_iso(),
        }
        await items.create(MEMORY_KEY, payload)
        stored = await items.read(MEMORY_KEY, pair.fingerprint)
        material = self._material_from_payload(stored, user_id, pair.fingerprint)
        if material is None or material.private_key != pair.private_key:
            await self._drop_item(items, pair.fingerprint)
            raise VaultCustodyUnavailable("The new key did not read back from your vault. Nothing was changed.")
        return material

    async def _post_vault_key(self, material: KeyMaterial, fingerprint: str, signer: Any) -> None:
        await self._limiter.acquire(RateLimitKey.GENERAL)
        await self._api.request_signed(
            "POST", _KEYS_PATH,
            json={
                "public_key": base64.b64encode(material.public_key).decode(),
                "fingerprint": fingerprint,
                "custody": CUSTODY_VAULT,
            },
            device=signer,
        )

    @staticmethod
    async def _drop_item(items: AppKeyItems, fingerprint: str) -> None:
        try:
            await items.delete(MEMORY_KEY, fingerprint)
        except Exception:  # noqa: BLE001 — cleanup must not hide the refusal that led here
            logger.warning("could not delete the unused Memory Sync key item", exc_info=True)

    # ------------------------------------------------------------------
    # Rotation
    # ------------------------------------------------------------------

    async def rotate_in_vault(self, upload: RotationUploader) -> RotationResult:
        """Replace the vault-held key: next item, signed rotate call, re-upload, delete the old item.

        Every step can be repeated after a crash.  A crash after the next
        item exists leaves it as a non-active item that the next run deletes
        (the service never learned of it); a crash after the service accepted
        the key leaves the old item as a non-active item whose delete the
        service allows once no memory is wrapped to it.  Either way the
        active key is whichever the service names, and that is the one
        :meth:`resolve` adopts.

        Raises:
            VaultCustodyLocked: The vault or the device signer is not available.
            VaultCustodyUnavailable: The account is not in vault custody, or
                the vault does not hold the active key.
            APIError: The service refused (an ``item_type_exists`` answer means
                the previous key is still needed); the next item is deleted again.
        """
        if not self._writable:
            raise RuntimeError("a read-only custody cannot rotate a key")
        items = self._app_keys_provider()
        if items is None:
            raise VaultCustodyLocked("vault_locked")
        signer = self._signer()
        user_id = await self._user_id()
        await self._refuse_while_previous_key_in_use(items, user_id)
        previous = await self._active_fingerprint_in_vault(items)
        if await self._finish_earlier_rotation(items, previous):
            raise _previous_key_in_use()
        material = await self._create_item(items, user_id)
        fingerprint = crypto.fingerprint(material.public_key)
        try:
            await self._post_rotation(material, fingerprint, signer)
        except APIError as exc:
            if _is_definite_refusal(exc):
                await self._drop_item(items, fingerprint)
            raise
        self._record_cache = None
        self._write_marker(CustodyMarker(
            user_id=user_id, custody=CUSTODY_VAULT, fingerprint=fingerprint,
            public_key=base64.b64encode(material.public_key).decode(),
            checked_at=self._now_iso(),
        ))
        upload_error = await self._run_upload(upload, material)
        kept = await self._delete_unless_in_use(items, previous)
        return RotationResult(
            fingerprint=fingerprint, previous_fingerprint=previous,
            old_item_kept=kept, upload_error=upload_error,
        )

    async def _refuse_while_previous_key_in_use(self, items: AppKeyItems, user_id: int) -> None:
        """Refuse a rotation the vault already blocks, without a key lookup.

        With the marker naming a held key, any other item is a previous or
        next key; the service refuses to delete one that is active or in use,
        so trying the delete is safe even when the marker is stale.  A stale
        marker at worst blocks here until the next attempt; it never deletes
        the active item.  Anything else falls through to the service's answer.
        """
        marker = self._read_marker(user_id)
        if marker is None or marker.custody != CUSTODY_VAULT:
            return
        held = [ref.public_fingerprint for ref in await items.list(MEMORY_KEY)]
        if marker.fingerprint not in held or len(held) < 2:
            return
        if await self._finish_earlier_rotation(items, marker.fingerprint):
            raise _previous_key_in_use()

    async def retry_pending_item_cleanup(self) -> bool:
        """Delete a previous key's item that a rotation had to keep; never raises.

        Call it after the vault unlocks.  Returns ``True`` when the vault is
        left with no item besides the active key (or there was nothing to do),
        ``False`` when an item was kept or the check could not be made.  The
        service decides what may go: it refuses to delete a key that is
        active or still has memory wrapped to it.
        """
        if not self._writable:
            return True
        items = self._app_keys_provider()
        if items is None:
            return False
        try:
            refs = await items.list(MEMORY_KEY)
            if len(refs) < 2:
                return True
            active = await self._known_active_fingerprint()
            if active is None or active not in [ref.public_fingerprint for ref in refs]:
                return False
            return not await self._finish_earlier_rotation(items, active)
        except (IntegrityError, VaultUserError, *_LOOKUP_ERRORS):
            logger.debug("pending key item cleanup skipped", exc_info=True)
            return False

    async def _known_active_fingerprint(self) -> Optional[str]:
        """The service's active key when it is kept in the vault, else ``None``.

        Never the marker alone: after a rotation on another device it names
        the previous key, and deleting by it would remove the active item.
        The lookup is the shared, rate limited one.
        """
        record = await self._fetch_record()
        if record is None or record.custody != CUSTODY_VAULT:
            return None
        return record.fingerprint

    async def _active_fingerprint_in_vault(self, items: AppKeyItems) -> str:
        """The service's active key, required to be vault custody and held by this vault."""
        record = await self._fetch_record(fresh=True)
        if record is None or record.custody != CUSTODY_VAULT:
            raise VaultCustodyUnavailable("Your Memory Sync key is not kept in your vault.")
        held = [ref.public_fingerprint for ref in await items.list(MEMORY_KEY)]
        if record.fingerprint not in held:
            raise VaultCustodyUnavailable("Your vault does not hold your active Memory Sync key.")
        return record.fingerprint

    async def _finish_earlier_rotation(self, items: AppKeyItems, active: str) -> bool:
        """Delete every item but the active key's; return ``True`` when one had to stay.

        A non-active item is either a "next" key the service never saw or a
        previous key.  Deleting is right for both, and safe: the service
        refuses the delete of a key that is active or still has memory wrapped
        to it.  A kept item makes a new rotation stop with ``item_type_exists``
        (the service's own limit of two items per kind).
        """
        kept = False
        for ref in await items.list(MEMORY_KEY):
            if ref.public_fingerprint == active:
                continue
            kept = await self._delete_unless_in_use(items, ref.public_fingerprint) or kept
        return kept

    async def _delete_unless_in_use(self, items: AppKeyItems, fingerprint: str) -> bool:
        """Delete one item; ``True`` when it was kept (still in use or not deletable now)."""
        try:
            await items.delete(MEMORY_KEY, fingerprint)
        except APIError as exc:
            if exc.code != _MEMORY_KEY_IN_USE:
                logger.warning("could not delete a Memory Sync key item (%s)", exc.code)
            return True
        except (IntegrityError, VaultUserError, OSError, httpx.HTTPError):
            logger.warning("could not delete a Memory Sync key item", exc_info=True)
            return True
        return False

    async def _post_rotation(self, material: KeyMaterial, fingerprint: str, signer: Any) -> None:
        await self._limiter.acquire(RateLimitKey.KEYS_ROTATE)
        try:
            await self._api.request_signed(
                "POST", _KEYS_ROTATE_PATH,
                json={
                    "public_key": base64.b64encode(material.public_key).decode(),
                    "fingerprint": fingerprint,
                    "custody": CUSTODY_VAULT,
                },
                device=signer,
            )
        except RateLimitedError:
            self._limiter.record_429(RateLimitKey.KEYS_ROTATE)
            raise

    @staticmethod
    async def _run_upload(upload: RotationUploader, material: KeyMaterial) -> Optional[str]:
        """The rotation is done once the service accepted the key; an upload problem is reported, not raised."""
        try:
            return await upload(material)
        except Exception as exc:  # noqa: BLE001 — the key change already happened
            logger.warning("re-upload after rotation failed (%s)", exc.__class__.__name__)
            return "upload_failed"

    # ------------------------------------------------------------------
    # Local leftovers and marker
    # ------------------------------------------------------------------

    def forget_passphrase_leftovers(self, sync: Any, config_manager: Any) -> None:
        """Remove what only a passphrase key needs: ``keys.json``, the keychain entry, the remember flags.

        Writable callers only, idempotent, never raises.
        """
        if not self._writable:
            return
        try:
            sync.clear_local_keypair_cache()
        except Exception:  # noqa: BLE001
            logger.warning("could not remove the local key file", exc_info=True)
        try:
            from servonaut.services.memory import passphrase_store

            passphrase_store.clear_passphrase()
        except Exception:  # noqa: BLE001
            logger.warning("could not clear the remembered passphrase", exc_info=True)
        self._reset_remember_flags(config_manager)

    @staticmethod
    def _reset_remember_flags(config_manager: Any) -> None:
        try:
            memory = config_manager.get().memory
            if not memory.sync_remember_device and not memory.sync_remember_expires_at:
                return
            config_manager.update(memory=dataclasses.replace(
                memory, sync_remember_device=False, sync_remember_expires_at=""))
        except Exception:  # noqa: BLE001
            logger.warning("could not reset the remember flags", exc_info=True)

    def marker_says_vault(self, user_id: Optional[int]) -> bool:
        """Whether the local marker records vault custody for *user_id* (no network, no writes)."""
        if user_id is None:
            return False
        marker = self._read_marker(int(user_id))
        return marker is not None and marker.custody == CUSTODY_VAULT

    async def mark_vault_custody(self, material: KeyMaterial) -> None:
        """Record that the active key is kept in the vault (after the service confirmed it).

        Writable callers only. Overwrites an older marker that still says the
        key is under a passphrase, which would otherwise be trusted at the
        next start.
        """
        if not self._writable:
            return
        self._record_cache = None
        self._write_marker(CustodyMarker(
            user_id=material.user_id, custody=CUSTODY_VAULT,
            fingerprint=crypto.fingerprint(material.public_key),
            public_key=base64.b64encode(material.public_key).decode(),
            checked_at=self._now_iso(),
        ))

    def vault_removed(self, user_id: int, memory_key_retired: Optional[bool]) -> None:
        """A personal vault is gone: drop its key only when the service says it went.

        Otherwise, and when the answer was lost, nothing is deleted: the marker
        may name a key that still exists, so the service is asked at the next look.
        """
        if memory_key_retired:
            self.forget_vault_key(user_id)
        else:
            self.ask_again()

    def forget_vault_key(self, user_id: int) -> None:
        """Drop what this computer remembers of a key whose vault was removed."""
        self._record_cache = None
        self._missing_fingerprint = None
        if self.marker_says_vault(user_id):
            self._delete_marker()

    def clear_marker(self) -> None:
        """Delete the marker (sign-out). Writable callers only."""
        if not self._writable:
            return
        self._record_cache = None
        self._delete_marker()

    def _delete_marker(self) -> None:
        if not self._writable:
            return
        try:
            self._marker_path.unlink(missing_ok=True)
        except OSError:
            logger.warning("could not delete the custody marker", exc_info=True)

    def _now_iso(self) -> str:
        return datetime.fromtimestamp(self._clock(), tz=timezone.utc).isoformat()

    def _read_marker(self, user_id: int) -> Optional[CustodyMarker]:
        """The marker for this account, or ``None`` when absent, unreadable or another account's."""
        try:
            data = json.loads(self._marker_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        fingerprint = data.get("fingerprint")
        if (
            data.get("user_id") != user_id
            or data.get("custody") not in (CUSTODY_VAULT, CUSTODY_PASSPHRASE)
            or not isinstance(fingerprint, str) or not _FINGERPRINT_RE.match(fingerprint)
        ):
            return None
        return CustodyMarker(
            user_id=user_id, custody=data["custody"], fingerprint=fingerprint,
            public_key=str(data.get("public_key") or ""),
            checked_at=str(data.get("checked_at") or ""),
        )

    def _write_marker(self, marker: CustodyMarker) -> None:
        """Atomic 0600 write of public values; a failure only costs a later lookup."""
        if not self._writable:
            return
        data = {"v": _MARKER_FILE_VERSION, **dataclasses.asdict(marker)}
        try:
            parent = self._marker_path.parent
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd, tmp_name = tempfile.mkstemp(dir=parent, prefix=".custody_", suffix=".tmp")
            try:
                os.chmod(tmp_name, 0o600)
                with os.fdopen(fd, "w") as handle:
                    json.dump(data, handle)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_name, self._marker_path)
            except BaseException:
                Path(tmp_name).unlink(missing_ok=True)
                raise
            os.chmod(self._marker_path, 0o600)
        except OSError as exc:
            logger.warning("could not write the custody marker: %s", exc.__class__.__name__)


def _is_definite_refusal(exc: APIError) -> bool:
    """Whether the service certainly did not apply the request.

    A 4xx (but not a 408 timeout), or the 503 ``feature_disabled`` kill
    switch, which answers before anything is applied. Any other 5xx and a
    gateway timeout may have been applied, so the item must stay.
    """
    if getattr(exc, "code", None) == "feature_disabled":
        return True
    status = getattr(exc, "status", None)
    return isinstance(status, int) and 400 <= status < 500 and status != 408


def _derive_public(private_key: bytes) -> Optional[bytes]:
    try:
        import nacl.public

        return bytes(nacl.public.PrivateKey(private_key).public_key)
    except Exception:  # noqa: BLE001 — any failure means the key does not verify
        return None
