"""MemorySyncService — background sync loop for the memory subsystem.

Responsibilities:
- Bootstrap: probe server for feature gates, key enrolment, instance upsert.
- Enqueue: accept ModuleResult objects from MemoryService._persist_result.
- Drain: encrypt queued envelopes and POST /memory/sync in batches of ≤50.
- Persistence: append-only JSONL queue at ~/.servonaut/memory/sync_queue.jsonl.
- Status: observable via subscribe() for UI widgets.
- Per-rejection state machine drives halt/error/drop decisions.

Trust boundary for the persistent queue
---------------------------------------

The on-disk queue at ``~/.servonaut/memory/sync_queue.jsonl`` carries the
plaintext SyncEnvelope payloads (post-redaction) — encryption is done at
drain time so the persisted queue is readable to any process running as
the same user. The directory is created with mode ``0o700`` and the file
with mode ``0o600`` to keep other local users out, but it is NOT a
defence against malware running as the user themselves. Operators who
need at-rest secrecy from local processes should disable redaction-only
mode and rely on full-disk encryption.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import random
import re
import tempfile
import threading
from collections import deque
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple, TYPE_CHECKING

from servonaut.providers.descriptors import registered
from servonaut.services.api_client import (
    APIError,
    BatchTooLargeError,
    FeatureDisabledError,
    FeatureNotAvailableError,
    ForbiddenEntitlementError,
    NotFoundError,
    QuotaExceededError,
    RateLimitedError,
    ValidationFailedError,
)
from servonaut.services.memory.interfaces import (
    MemoryNotFound,
    RESERVED_INSTANCE_IDS,
    BackendMaintenance,
    BetaWaitlist,
    KeyMaterial,
    MemoryBackendError,
    MemorySyncStatus,
    MissingSelfWrap,
    ModuleResult,
    NoActiveKeypair,
    QuotaExceeded,
    QuotaInfo,
    RateLimited,
    ReservedInstanceIdError,
    SyncBatchResult,
    SyncEnvelope,
    SyncRejection,
    UpsellRequired,
    ValidationFailed,
    VaultCustodyLocked,
    VaultCustodyUnavailable,
)
from servonaut.services.memory.store import (
    EMPTY_NOTES_DIGEST, MemoryCorruptError, NotesFingerprint, RecordBusy,
    RecordLockTimeout, check_finding_record,
)
from servonaut.services.memory.notes import has_notes
from servonaut.services.memory.rate_limiter import RateLimitKey, RateLimiter
from servonaut.services.memory.provider import index_entry_provider, instance_provider, provider_for_sync_record
from servonaut.utils.validation import ValidationError, validate_server_id

# Import at module level so tests can patch servonaut.services.memory.sync_service.encrypt_envelope
# The actual function is in crypto.py; lazy import only if PyNaCl is available.
try:
    from servonaut.services.memory.crypto import (
        encrypt_envelope,
        unwrap_private_key,
        wrap_private_key,
        generate_keypair,
        WrappedPrivateKey,
    )

    _HAS_CRYPTO = True
except ImportError:
    _HAS_CRYPTO = False
    encrypt_envelope = None  # type: ignore[assignment]
    unwrap_private_key = None  # type: ignore[assignment]
    wrap_private_key = None  # type: ignore[assignment]
    generate_keypair = None  # type: ignore[assignment]
    WrappedPrivateKey = None  # type: ignore[assignment,misc]

if TYPE_CHECKING:
    from servonaut.services.api_client import APIClient
    from servonaut.services.memory.crypto import (
        Envelope,
        KeyPair,
    )
    from servonaut.services.memory.key_custody import RotationResult
    from servonaut.services.memory.retrieval_service import MemoryRetrievalService
    from servonaut.services.memory.service import MemoryService
    from servonaut.services.config.manager import ConfigManager
    from servonaut.services.auth_service import AuthService

logger = logging.getLogger(__name__)

# Hard limits per spec §3.3
_BATCH_SIZE = 50


@dataclass
class RemoteRead:
    """What the service holds for one module of an instance, read without storing it.

    ``status`` is ``"found"`` (``text`` or ``records`` set), ``"absent"``
    (the service answered 404: nothing is stored under that id) or
    ``"unavailable"`` (anything else: offline, locked, rate limited, a
    refusal, undecryptable or malformed data, memory off for the server).
    """

    status: str
    text: str = ""
    records: List[Dict[str, Any]] = field(default_factory=list)

# A team share's id is a UUID; an own server's id never has this shape.
_SHARE_ID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_QUEUE_CAP = 5000
# Upper bound on drain rounds after a key rotation; each round moves one batch.
_MAX_REUPLOAD_BATCHES = 200
_QUEUE_WATCHDOG_WARN = 1000

# Halt backoff multiplier for quota_exceeded (10× the normal interval)
_QUOTA_BACKOFF_FACTOR = 10

# Built-in provider slugs the memory-instance endpoint takes as they are.
_SERVER_PROVIDERS = frozenset({"aws", "ovh", "hetzner", "gcp", "azure", "custom"})

# Poison-pill envelopes (size-1 batch_too_large) get parked in this file,
# beside the queue they were drained from, for triage.
_POISON_FILENAME = "sync_poison.jsonl"

# Local passphrase-encrypted keypair cache.  Stores ONLY the wrapped
# (passphrase-encrypted) material: public_key, wrapped_private_key, fingerprint.
# The unwrapped private key and the passphrase are NEVER written here.
# Path constant; each MemorySyncService instance also stores this as
# self._key_cache_path so tests can override it.
_KEY_CACHE_PATH = Path.home() / ".servonaut" / "memory" / "keys.json"

#: ``key_source`` of a key loaded from a vault item while the service still
#: keeps it under a passphrase (a move that stopped half way).
KEY_SOURCE_VAULT_PENDING = "vault_pending"


def local_keypair_cache_exists() -> bool:
    """Whether this computer holds the passphrase-encrypted Memory Sync keypair.

    The default location only; a running :class:`MemorySyncService` answers
    for its own path with :meth:`MemorySyncService.is_enrolled_locally`.
    """
    return _KEY_CACHE_PATH.exists()


def _now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


def _sent_provider(instance: Mapping[str, Any], instance_id: str) -> str:
    """The provider the service is told: never a hand-added server's own label.

    That label is free text, often the name of a hosting company. A registered
    provider's server is known by its id, ``<family>-<native id>``.
    """
    provider = instance_provider(instance)
    if provider in _SERVER_PROVIDERS:
        return provider
    if instance_id.startswith(f"{provider}-") and any(
        descriptor.id == provider for descriptor in registered()
    ):
        return provider
    return "custom"


def _validate_reserved(instance_id: str) -> None:
    """Raise :class:`ReservedInstanceIdError` for reserved or malformed ids.

    Case-insensitive against ``RESERVED_INSTANCE_IDS`` so ``"SYNC"`` /
    ``"Keys"`` cannot bypass the gate (server may lower-case path segments).
    """
    if instance_id is None or instance_id == "":
        raise ReservedInstanceIdError("Instance ID is empty")
    if instance_id.lower() in RESERVED_INSTANCE_IDS:
        raise ReservedInstanceIdError(
            f"Instance ID {instance_id!r} is reserved by the server API"
        )
    try:
        validate_server_id(instance_id)
    except ValidationError as exc:
        raise ReservedInstanceIdError(str(exc)) from None


async def _pause(seconds: float) -> None:
    """Sleep before a retry (a seam for tests)."""
    await asyncio.sleep(seconds)


class LocalUnlock(str, Enum):
    """How :meth:`MemorySyncService.unlock_local` ended."""

    OK = "ok"
    NO_CACHE = "no_cache"
    #: The account could not be resolved (offline, signed out): try again later.
    UNAVAILABLE = "unavailable"
    #: The cache belongs to another account.
    OTHER_ACCOUNT = "other_account"
    #: The key derivation ran and the passphrase (or the cache) did not fit.
    BAD_PASSPHRASE = "bad_passphrase"


class VaultUnlock(str, Enum):
    """How :meth:`MemorySyncService.unlock_from_vault` ended."""

    OK = "ok"
    #: The key is not kept in the vault (or no custody is wired): use the passphrase path.
    NOT_VAULT = "not_vault"
    #: The key is kept in the vault and the vault cannot give it up here.
    VAULT_LOCKED = "vault_locked"
    #: Where the key is kept could not be determined (offline, service error): try later.
    UNAVAILABLE = "unavailable"


class MemorySyncService:
    """Manages background sync of memory module results to the server.

    Constructor:
        api_client: APIClient with Bearer token auth.
        crypto: crypto module reference (duck-typed; expects encrypt_envelope,
            wrap_private_key, unwrap_private_key, generate_keypair functions
            and KeyPair / WrappedPrivateKey types from services.memory.crypto).
        memory_service: MemoryService for listing managed instances.
        config_manager: ConfigManager for reading instance config.
        auth_service: AuthService for user_id resolution.
        rate_limiter: Shared RateLimiter instance.
    """

    def __init__(
        self,
        api_client: "APIClient",
        crypto: Any,
        memory_service: "MemoryService",
        config_manager: "ConfigManager",
        auth_service: "AuthService",
        rate_limiter: Optional[RateLimiter] = None,
    ) -> None:
        self._drain_lock = asyncio.Lock()
        self._api = api_client
        self._crypto = crypto
        self._memory_service = memory_service
        self._config_manager = config_manager
        self._auth_service = auth_service
        self._rate_limiter = rate_limiter or RateLimiter()

        # Queue state
        self._pending: deque[SyncEnvelope] = deque()
        self._inflight: Optional[List[SyncEnvelope]] = None

        # Halt + status
        self._halted_reason: Optional[str] = None
        self._last_sync_at: Optional[str] = None
        self._last_error: Optional[str] = None
        self._state: str = "idle"  # idle|running|halted|error|disabled
        self._quota: Optional[QuotaInfo] = None

        # Key material cached after bootstrap
        self._self_user_id: Optional[int] = None
        self._self_pubkey: Optional[bytes] = None
        self._self_privkey: Optional[bytes] = None
        # Where the adopted key came from: "vault", "vault_pending", "passphrase" or None.
        self._key_source: Optional[str] = None
        # Optional MemoryKeyCustody; None keeps the passphrase-only behaviour.
        self._key_custody: Optional[Any] = None
        #: Why the last :meth:`unlock_from_vault` did not unlock, for messages.
        self.unlock_problem: Optional[Exception] = None

        # Hook fired after key-material becomes available (or rotates).
        self._key_material_listener: Optional[Callable[[], None]] = None

        # Status listeners
        self._listeners: List[Callable[[MemorySyncStatus], None]] = []

        # Shares that fold into one of the user's own servers (see
        # ``team_fold``): their memory lives under the own row, so nothing is
        # queued or uploaded for them. ``_folded_logged`` keeps the log to one
        # line per share.
        self._folded_ids: set[str] = set()
        self._folded_logged: set[str] = set()
        # While True, envelopes keyed by a share id (UUID-shaped) stay queued:
        # which shares fold into an own server is not known yet.
        self._awaiting_folds = False

        # Persistent queue path
        self._queue_path = Path.home() / ".servonaut" / "memory" / "sync_queue.jsonl"
        # Whether queued envelopes are also written to the queue file.
        self._persist_queue = True

        # Local keypair cache path (overridable in tests via svc._key_cache_path)
        self._key_cache_path = _KEY_CACHE_PATH

        # Background loop handle
        self._loop_task: Optional[asyncio.Task] = None
        self._stopped = False

        # instance_ids we've registered (or re-registered) this session via
        # the unknown_instance recovery path. Used to skip redundant
        # /api/v1/memory/instances POSTs when several envelopes for the
        # same id are rejected in one batch.
        self._registered_instance_ids: set[str] = set()

        # The accepted batch's catch-up work, run by ``drain_now`` once the
        # drain lock is released: ``(missing_team_wraps payload, own wraps)``.
        self._team_top_up: Optional[tuple[Any, Dict[tuple[str, str], List[str]]]] = None
        self._wrap_pins: Optional[Any] = None
        # Changed member keys a catch-up skipped this session, keyed
        # (team, user, fingerprint); the listener hears each one once.
        # (team slug, user id) -> the newest changed key waiting for that member
        self._key_changes: Dict[tuple[str, int], Any] = {}
        self._key_changes_lock = threading.Lock()
        self._key_change_listener: Optional[Callable[[Any], None]] = None

        # Optional collaborator wired after construction to avoid an import
        # cycle (sync_service ← retrieval_service would be circular).
        self._retrieval_service: Optional["MemoryRetrievalService"] = None

        # Servers whose saved findings this process queued from the shared
        # outbox (see ``findings_outbox``), by id, with the outbox stamp they
        # were queued under: taken off the outbox once uploaded.
        self._outbox_picked: Dict[str, str] = {}
        # What became of each server's findings, by id: ``(outbox stamp,
        # outcome)``, the outcome ``"accepted"``, a rejection reason, or one of
        # ``"findings_sync_off"``, ``"memory_off"``.
        self._findings_results: Dict[str, Tuple[str, str]] = {}
        # (server, stamp) pairs already taken off the outbox: a later drain
        # does not try again.
        self._findings_settled: set = set()
        # A process without the app uploads findings only (see
        # ``restrict_to_findings_uploads``).
        self._findings_only = False
        # Where the memory settings are read from (``config.memory`` when None).
        self._memory_settings_provider: Optional[Callable[[], Any]] = None
        # Whether the last accepted batch left team members without a key.
        self._wraps_left_for_app = False

        # Optional entitlement predicate injected by the app after construction.
        # When set, enqueue_module is a no-op if it returns False.
        # This prevents enrolled-but-lapsed users from accumulating plaintext
        # envelopes on the on-disk JSONL queue that can never reach the server.
        # When None (default), the gate is open — preserves current behaviour
        # for headless callers (CLI, MCP) that don't wire the predicate.
        self._entitlement_check: Optional[Callable[[], bool]] = None

        # Optional callback fired when a cross-device key-rotation mismatch
        # is detected in the drain loop (missing_self_wrap rejection from the
        # server).  The app wires this to show a user-visible notify so the
        # user knows to re-unlock from the Memory Sync screen.
        self._on_key_mismatch: Optional[Callable[[], None]] = None

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    @property
    def status(self) -> MemorySyncStatus:
        return MemorySyncStatus(
            state=self._state,
            last_sync_at=self._last_sync_at,
            last_error=self._last_error,
            pending_envelopes=len(self._pending),
            quota=self._quota,
            halted_reason=self._halted_reason,
        )

    def subscribe(self, listener: Callable[[MemorySyncStatus], None]) -> None:
        """Register a status-change listener."""
        self._listeners.append(listener)

    def set_key_custody(self, custody: Optional[Any]) -> None:
        """Wire the :class:`MemoryKeyCustody` that decides where the key is kept.

        Without one, every method behaves as it did before vault custody.
        """
        self._key_custody = custody

    @property
    def key_source(self) -> Optional[str]:
        """``"vault"``, ``"vault_pending"`` or ``"passphrase"`` once a key is adopted, else ``None``."""
        return self._key_source

    def adopt_key_material(
        self, user_id: int, public_key: bytes, private_key: bytes, *, source: str = "vault",
    ) -> None:
        """Take a key that was loaded or created elsewhere (the vault, the move helper).

        Sets the three key fields and announces them, like an unlock does.
        """
        self._self_user_id = int(user_id)
        self._self_pubkey = public_key
        self._self_privkey = private_key
        self._key_source = source
        self._announce_key_material()

    async def unlock_from_vault(self, *, quiet: bool = False) -> "VaultUnlock":
        """Unlock from a vault-held key, without enrolling, uploading or cleaning up.

        For read-only processes (MCP server, relay, CLI reads). Needs a custody
        set with :meth:`set_key_custody`; without one the answer is
        ``NOT_VAULT``. ``quiet`` is passed on to the custody (no lookup at the
        service when nothing local says the account has a key).
        """
        self.unlock_problem = None
        if self.is_configured:
            return VaultUnlock.OK
        if self._key_custody is None:
            return VaultUnlock.NOT_VAULT
        from servonaut.services.memory.key_custody import NETWORK_ERRORS, ResolutionKind

        try:
            resolution = await self._key_custody.resolve(quiet=quiet)
        except (*NETWORK_ERRORS, MemoryBackendError) as exc:
            logger.debug("unlock_from_vault: resolve failed (%s)", type(exc).__name__)
            self.unlock_problem = VaultCustodyUnavailable("keys_me_unavailable")
            return VaultUnlock.UNAVAILABLE
        kind = resolution.kind
        if kind is ResolutionKind.VAULT_KEY and resolution.material is not None:
            if not self.is_configured:
                material = resolution.material
                self.adopt_key_material(
                    material.user_id, material.public_key, material.private_key,
                    source=self._source_of(resolution))
            return VaultUnlock.OK
        if kind is ResolutionKind.VAULT_LOCKED:
            self.unlock_problem = VaultCustodyLocked(resolution.reason or "vault_locked")
            return VaultUnlock.VAULT_LOCKED
        if kind is ResolutionKind.UNAVAILABLE:
            self.unlock_problem = VaultCustodyUnavailable(resolution.reason or "unavailable")
            return VaultUnlock.UNAVAILABLE
        return VaultUnlock.NOT_VAULT

    def ask_key_service_again(self) -> None:
        """For a command the person ran: do not wait for the next custody check."""
        if self._key_custody is not None:
            self._key_custody.ask_again()

    def set_key_material_listener(self, listener: Callable[[], None]) -> None:
        """Register a callback fired whenever the active keypair changes.

        Used by the app to mirror the unwrapped material onto the retrieval
        and team services without those services reaching into private attrs.
        """
        self._key_material_listener = listener

    def _announce_key_material(self) -> None:
        """Fire the key-material listener: a keypair was just unwrapped or rotated.

        Called the moment the key is in memory, not at the end of
        :meth:`bootstrap`: the steps after it (registering servers, replaying
        the queue) can take a minute or be cancelled, and sharing must not
        wait for them. A listener error is logged, never raised.
        """
        if self._key_material_listener is None:
            return
        try:
            self._key_material_listener()
        except Exception:
            logger.warning("key_material_listener raised", exc_info=True)

    def set_entitlement_check(self, fn: Callable[[], bool]) -> None:
        """Wire an entitlement predicate for the enqueue gate.

        When *fn* returns ``False``, :meth:`enqueue_module` silently skips
        enqueuing so enrolled-but-lapsed users don't accumulate plaintext
        envelopes on disk that can never reach the server.

        The predicate is called on every :meth:`enqueue_module` invocation
        (i.e. after every successful SSH probe) and should be cheap — a
        cached boolean attribute on the auth service is ideal.

        Callers that do not call this method get the previous behaviour:
        ``is_configured`` is the only gate, and any configured user can
        enqueue regardless of current plan entitlement.
        """
        self._entitlement_check = fn

    def get_key_material(self) -> Optional[KeyMaterial]:
        """Return the active :class:`KeyMaterial`, or ``None`` if unwired."""
        if (
            self._self_user_id is None
            or self._self_pubkey is None
            or self._self_privkey is None
        ):
            return None
        return KeyMaterial(
            user_id=self._self_user_id,
            public_key=self._self_pubkey,
            private_key=self._self_privkey,
        )

    def is_enrolled_locally(self) -> bool:
        """Return ``True`` when the local passphrase-encrypted keypair cache exists.

        The cache stores only ``{public_key, wrapped_private_key, fingerprint}``
        — never the unwrapped private key or the passphrase.  Its presence is
        used by the startup reactivation path to decide whether to attempt a
        bootstrap without prompting the user to go through the Memory Sync setup
        screen again.
        """
        return self._key_cache_path.exists()

    def clear_local_keypair_cache(self) -> None:
        """Delete the local passphrase-encrypted keypair cache file.

        Safe to call when the cache does not exist.  Called by the "Disable
        Memory Sync" and "Forget on this device" actions to prevent the
        startup reactivation path from re-unlocking without user intent.
        """
        try:
            self._key_cache_path.unlink(missing_ok=True)
        except Exception as exc:
            logger.warning("clear_local_keypair_cache: %s", exc)

    def lock(self) -> None:
        """Clear the in-memory private key material.

        Drops ``_self_pubkey`` and ``_self_privkey`` from RAM so
        ``is_configured`` becomes ``False``.  Used by
        ``MemorySyncSetupScreen._do_disable`` (instead of poking private
        attrs directly, per the project's memory-encapsulation convention)
        and by the cross-device-rotation recovery path.
        """
        self._self_pubkey = None
        self._self_privkey = None
        self._key_source = None
        self._notify_listeners()

    def can_unwrap_local(self, passphrase: str) -> bool:
        """Test whether *passphrase* can unwrap the locally cached keypair.

        Reads ``keys.json`` and attempts
        :func:`~servonaut.services.memory.crypto.unwrap_private_key`;
        returns ``True`` on success, ``False`` on any failure (wrong
        passphrase, no cache, corrupt data, crypto unavailable, etc.).

        **No network calls.  No mutation of ``_self_*``.**  Safe to call
        on the startup reactivation path before ``bootstrap`` so that a
        wrong/stale cached passphrase is distinguished from a transient
        backend error without triggering an erroneous keychain clear.
        """
        if not _HAS_CRYPTO:
            return False
        if not self._key_cache_path.exists():
            return False
        try:
            raw = self._key_cache_path.read_text(encoding="utf-8")
            cached = json.loads(raw)
            wrapped_json = cached.get("wrapped_private_key", "")
            if not wrapped_json:
                return False
            wrapped = WrappedPrivateKey.from_json(wrapped_json)
            unwrap_private_key(wrapped, passphrase)
            return True
        except Exception:
            return False

    async def unlock_from_local_cache(self, passphrase: str) -> bool:
        """Unlock from the local keypair cache alone; ``True`` when it worked.

        For processes that must read shared memory but may not change
        anything (the standalone MCP server): unlike :meth:`bootstrap` this
        never enrols a key, reads settings, registers servers or replays the
        upload queue, and it never deletes or rewrites the cache. On any
        failure nothing is set. See :meth:`unlock_local` for the reason.
        """
        return await self.unlock_local(passphrase) is LocalUnlock.OK

    async def unlock_local(self, passphrase: str) -> "LocalUnlock":
        """Like :meth:`unlock_from_local_cache`, but says why it failed.

        Only :attr:`LocalUnlock.BAD_PASSPHRASE` comes after the slow key
        derivation, so a caller that remembers failures can skip a repeat of
        exactly that one.
        """
        if self.is_configured:
            return LocalUnlock.OK
        cached = self._read_key_cache()
        if cached is None:
            return LocalUnlock.NO_CACHE
        try:
            user_id = await self._auth_service.fetch_user_id()
        except Exception as exc:  # noqa: BLE001 - a lookup failure is "try later"
            logger.debug("unlock_local: user id lookup failed (%s)", type(exc).__name__)
            return LocalUnlock.UNAVAILABLE
        if user_id is None:
            return LocalUnlock.UNAVAILABLE
        cached_uid = cached.get("user_id")
        # Same account binding as the bootstrap fast path, but a cache of
        # another account is left alone here (the app owns clearing it).
        if cached_uid is not None and int(cached_uid) != int(user_id):
            return LocalUnlock.OTHER_ACCOUNT
        # Argon2id takes about a second: keep it off the event loop.
        unwrapped = await asyncio.to_thread(self._unwrap_cached_key, cached, passphrase)
        if unwrapped is None:
            return LocalUnlock.BAD_PASSPHRASE
        public_key, private_key = unwrapped
        if self.is_configured:
            return LocalUnlock.OK
        self._self_user_id = int(user_id)
        self._self_pubkey = public_key
        self._self_privkey = private_key
        self._key_source = "passphrase"
        self._announce_key_material()
        return LocalUnlock.OK

    def _read_key_cache(self) -> Optional[Dict[str, Any]]:
        """The parsed local keypair cache, or ``None`` when absent or unusable."""
        if not _HAS_CRYPTO:
            return None
        try:
            cached = json.loads(self._key_cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(cached, dict):
            return None
        if not cached.get("public_key") or not cached.get("wrapped_private_key"):
            return None
        return cached

    def _unwrap_cached_key(
        self, cached: Dict[str, Any], passphrase: str
    ) -> Optional[Tuple[bytes, bytes]]:
        """``(public, private)`` from the cache, or ``None`` (bad passphrase or cache)."""
        import base64

        try:
            wrapped = WrappedPrivateKey.from_json(cached["wrapped_private_key"])
            private_key = unwrap_private_key(wrapped, passphrase)
            public_key = base64.b64decode(cached["public_key"])
        except Exception:  # noqa: BLE001 - wrong passphrase, corrupt data: same answer
            return None
        derived = self._derive_public_key(private_key)
        if derived is not None and derived != public_key:
            return None
        return public_key, private_key

    def set_key_mismatch_listener(self, fn: Callable[[], None]) -> None:
        """Register a callback fired when a cross-device key-rotation mismatch is detected.

        Called from the drain loop when the server returns ``missing_self_wrap``
        (the local keypair cache references a key the server no longer
        recognises — most likely because the keypair was rotated on another
        device).  The callback is responsible for showing a user-visible
        notification so the user knows to re-unlock from the Memory Sync screen.
        """
        self._on_key_mismatch = fn

    @property
    def is_configured(self) -> bool:
        """``True`` once the user has enrolled (or unlocked) their keypair.

        Drives the lazy-setup UX: nothing in this service touches the network
        or writes plaintext to disk until the user opts in via
        ``MemorySyncSetupScreen``.

        ``_self_user_id`` is part of the gate because every envelope's DEK
        self-wrap is keyed by ``recipient_user_id == caller``; without a
        known user_id the server rejects every envelope with
        ``missing_self_wrap``. If we treated the service as configured
        anyway, the screen's "Sync now" button would silently no-op
        because ``drain_now`` early-returns on missing user_id.
        """
        return (
            self._self_pubkey is not None
            and self._self_privkey is not None
            and self._self_user_id is not None
        )

    def enqueue_module(
        self,
        instance: Dict[str, Any],
        module: str,
        result: ModuleResult,
    ) -> None:
        """Append a ModuleResult to the pending queue.

        Called from MemoryService._persist_result after every successful probe.
        No-op if the user hasn't set up Memory Sync yet — we don't want to
        accumulate plaintext envelopes on disk for users who never opt in.
        Silently drops if the queue is at capacity (_QUEUE_CAP).
        """
        if not self.is_configured:
            return
        # Entitlement gate: if a predicate is wired and returns False (e.g.
        # plan lapsed), skip enqueuing.  We do NOT want to accumulate plaintext
        # envelopes on the JSONL queue for users whose subscription no longer
        # grants access to Memory Sync — those envelopes can never be drained.
        # When no predicate is set (None) the gate is open to preserve backward
        # compatibility for callers (CLI, MCP) that don't wire this check.
        # NOTE: backfill_from_local_store routes all module re-enqueues through
        # this method, so it inherits the entitlement gate automatically.
        if self._entitlement_check is not None and not self._entitlement_check():
            return
        if len(self._pending) >= _QUEUE_CAP:
            logger.warning(
                "sync queue at cap (%d); dropping %s/%s",
                _QUEUE_CAP,
                instance.get("id"),
                module,
            )
            return

        instance_id = instance.get("id") or instance.get("name", "")
        if self._is_folded(instance_id):
            return
        env = SyncEnvelope(
            instance_id=instance_id,
            module=module,
            probed_at=result.probed_at or _now_iso(),
            ttl_seconds=result.ttl_seconds,
            truncated=result.truncated,
            partial=result.partial,
            sudo_used=result.sudo_used,
            memory_disabled=False,
            safe_metrics=self._extract_safe_metrics(result),
            plaintext_payload={
                "observed": result.observed,
                "declared": result.declared,
                "raw_output": result.raw_output,
            },
        )
        self._pending.append(env)

        if len(self._pending) >= _QUEUE_WATCHDOG_WARN:
            logger.warning(
                "sync queue depth %d ≥ watchdog threshold %d",
                len(self._pending),
                _QUEUE_WATCHDOG_WARN,
            )

        if self._persist_queue:
            self._append_to_jsonl(env)
        self._notify_listeners()

    def set_retrieval_service(self, svc: Optional["MemoryRetrievalService"]) -> None:
        """Wire in the retrieval service after construction.

        Deferred to avoid a circular import: ``sync_service`` would otherwise
        depend on ``retrieval_service`` which depends on ``sync_service``.
        Called from ``app.py::_init_services`` (and the headless CLI sync
        wiring) once both services exist.
        """
        self._retrieval_service = svc

    def enqueue_annotations(
        self,
        instance: Dict[str, Any],
        content: str,
        *,
        probed_at: Optional[str] = None,
    ) -> bool:
        """Append an annotations envelope to the pending queue.

        Returns whether the envelope is stored: queued AND appended to the
        queue file. ``False`` means nothing was stored (and nothing is
        queued), so a caller that must not lose the upload tries again later.

        Mirrors :meth:`enqueue_module` for all guard/persistence behaviour.
        The caller is responsible for hash-dedup: call this only when the
        annotation content has actually changed (or for first-time backfill).

        No-op when:
        - Memory Sync is not configured (user has not enrolled a keypair).
        - The instance has memory disabled (opt-out by id or name).
        - The queue is at capacity.
        """
        if not self.is_configured:
            return False

        instance_id = instance.get("id") or instance.get("name", "")
        if self._is_folded(instance_id):
            return False
        if self._memory_service.is_memory_disabled(
            instance_id, instance.get("name", "")
        ):
            return False

        if len(self._pending) >= _QUEUE_CAP:
            logger.warning(
                "sync queue at cap (%d); dropping annotations for %s",
                _QUEUE_CAP,
                instance_id,
            )
            return False

        if self._redaction_on():
            # Redacted when the envelope is built, so neither the queue file
            # nor the upload holds the secret; the local notes are unchanged.
            content = _redacted_notes(content)
        env = SyncEnvelope(
            instance_id=instance_id,
            module="annotations",
            probed_at=probed_at or _now_iso(),
            ttl_seconds=86400,
            truncated=False,
            partial=False,
            sudo_used=False,
            memory_disabled=False,
            safe_metrics=None,
            plaintext_payload={"content": content},
        )
        return self._store_envelope(env)

    def _store_envelope(self, env: SyncEnvelope) -> bool:
        """Queue *env* and append it to the queue file; undo the queueing if that fails."""
        self._pending.append(env)
        if len(self._pending) >= _QUEUE_WATCHDOG_WARN:
            logger.warning(
                "sync queue depth %d ≥ watchdog threshold %d",
                len(self._pending),
                _QUEUE_WATCHDOG_WARN,
            )
        if self._persist_queue and not self._append_to_jsonl(env):
            self._pending.remove(env)
            return False
        self._notify_listeners()
        return True

    def restrict_to_findings_uploads(self) -> None:
        """Upload the user's saved findings and nothing else (a process without the app).

        The queue file is the app's (only its unlock replays it), so it is
        not written: the findings outbox keeps what is not uploaded yet. No
        setting is saved from a rejection, no server is registered, no team
        member is sealed a key and no key pin is written; those stay with the
        app, and what they hold back stays in the outbox for it.
        """
        self._persist_queue = False
        self._findings_only = True

    def use_memory_settings(self, provider: Callable[[], Any]) -> None:
        """Read the memory settings from *provider* (the settings as saved now)."""
        self._memory_settings_provider = provider

    def _memory_settings(self) -> Any:
        if self._memory_settings_provider is not None:
            try:
                return self._memory_settings_provider()
            except Exception as exc:  # noqa: BLE001 — fall back to the loaded settings
                logger.debug("Saved memory settings not read (%s)", type(exc).__name__)
        try:
            return self._config_manager.get().memory
        except Exception:  # noqa: BLE001
            return None

    def resume_for_this_run(self) -> None:
        """Start an upload afresh: a process without the app's loop has no later round.

        A quota halt and the last error belong to an earlier upload; this one
        asks the service again. A key mismatch or a missing key stays halted.
        """
        if self._halted_reason == "quota_exceeded":
            self._halted_reason = None
            self._state = "idle"
        if self._halted_reason is None:
            self._last_error = None

    def findings_result(self, instance_id: str) -> Optional[Tuple[str, str]]:
        """``(outbox stamp, outcome)`` of *instance_id*'s last findings upload here, or None."""
        return self._findings_results.get(instance_id)

    @property
    def wraps_left_for_app(self) -> bool:
        """Whether the last upload left team members for the app to seal keys for."""
        return self._wraps_left_for_app

    def _parse_iso(self, ts: Optional[str]) -> Optional[datetime]:
        """Parse an ISO-8601 timestamp string into an aware datetime.

        Returns ``None`` for falsy input or unparseable strings so callers
        can use simple ``None``-guard comparisons without try/except.
        Naive datetimes (no ``+HH:MM`` / ``Z`` suffix) are treated as UTC.
        """
        if not ts:
            return None
        try:
            dt = datetime.fromisoformat(ts.rstrip("Z"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except (ValueError, TypeError):
            return None

    async def _fetch_remote(self, instance_id: str, module: str) -> Optional[Any]:
        """The decrypted envelope for *module*, ``None`` when the service holds none.

        Raises for everything that is not a verified 404.
        """
        try:
            return await self._retrieval_service.get_module(instance_id, module)
        except MemoryNotFound:
            return None

    async def fetch_remote_notes(self, instance_id: str, instance_name: str = "") -> RemoteRead:
        """Read the service's annotations for *instance_id* without storing them.

        Unlike :meth:`pull_annotations` this never touches a local file or
        the index and applies no last-writer-wins rule: the caller decides
        what to do with the text. See :class:`RemoteRead` for the statuses.
        """
        if self._memory_service.is_memory_disabled(instance_id, instance_name):
            return RemoteRead("unavailable")
        if self._retrieval_service is None:
            return RemoteRead("unavailable")
        try:
            envelope = await self._fetch_remote(instance_id, "annotations")
        except Exception as exc:  # noqa: BLE001 — anything but a 404 is "could not read"
            logger.info("remote notes unavailable for %s: %s", instance_id, type(exc).__name__)
            return RemoteRead("unavailable")
        if envelope is None:
            return RemoteRead("absent")
        content = envelope.plaintext.get("content") if isinstance(envelope.plaintext, dict) else None
        if not isinstance(content, str):
            return RemoteRead("unavailable")
        return RemoteRead("found", text=content)

    async def fetch_remote_findings(self, instance_id: str, instance_name: str = "") -> RemoteRead:
        """Read the service's findings for *instance_id* without storing them (see :meth:`fetch_remote_notes`)."""
        if self._memory_service.is_memory_disabled(instance_id, instance_name):
            return RemoteRead("unavailable")
        if self._retrieval_service is None:
            return RemoteRead("unavailable")
        try:
            envelope = await self._fetch_remote(instance_id, "findings")
        except Exception as exc:  # noqa: BLE001
            logger.info("remote findings unavailable for %s: %s", instance_id, type(exc).__name__)
            return RemoteRead("unavailable")
        if envelope is None:
            return RemoteRead("absent")
        records = envelope.plaintext.get("findings") if isinstance(envelope.plaintext, dict) else None
        try:
            if not isinstance(records, list):
                raise MemoryCorruptError("findings are not a list")
            for record in records:
                check_finding_record(record, "remote finding")
        except MemoryCorruptError:
            return RemoteRead("unavailable")
        return RemoteRead("found", records=list(records))

    async def pull_annotations(
        self,
        instance_id: str,
        instance_name: str = "",
        provider: str = "custom",
    ) -> str:
        """Fetch and write back the annotations envelope from the server.

        Implements a last-writer-wins merge: the local copy is never
        silently clobbered when it was modified more recently than the
        server copy.

        Returns one of:
        - ``"opt_out"``    — instance has memory disabled; no network call.
        - ``"unavailable"`` — retrieval service not wired (Memory Sync not set up).
        - ``"not_found"``  — server has no annotations envelope for this instance.
        - ``"unchanged"``  — server content matches the local copy (same hash).
        - ``"local_newer"`` — local copy is newer; server copy was NOT written back.
        - ``"updated"``    — server copy was newer; local file updated.
        """
        # 1. Opt-out gate (both id and name).
        if self._memory_service.is_memory_disabled(instance_id, instance_name):
            return "opt_out"

        # 2. Retrieval service must be wired.
        if self._retrieval_service is None:
            return "unavailable"

        # 3. Fetch and decrypt the envelope from the server.
        try:
            decrypted = await self._retrieval_service.get_module(
                instance_id, "annotations"
            )
        except (MemoryBackendError, UpsellRequired):
            return "not_found"
        except Exception:
            logger.warning(
                "pull_annotations: unexpected error fetching %s/annotations",
                instance_id,
                exc_info=True,
            )
            return "not_found"

        # 4. Extract content and server timestamp.
        content: str = decrypted.plaintext.get("content", "")
        server_ts: Optional[str] = decrypted.probed_at or decrypted.created_at

        # 5-8. Compare and write as one locked step, so a local edit landing
        # between the two is never overwritten. A record that is busy right
        # now keeps its local text; the next pull decides again.
        try:
            with self._memory_service.annotation_lock(instance_id, wait=False):
                provider = provider_for_sync_record(instance_id, provider)
                return self._apply_remote_annotations(instance_id, provider, content, server_ts)
        except RecordBusy:
            return "local_newer"

    def _apply_remote_annotations(
        self, instance_id: str, provider: str, content: str, server_ts: Optional[str]
    ) -> str:
        """Last-writer-wins between the service's notes and the local ones (record lock held)."""
        meta = self._memory_service.get_annotations_meta(instance_id)
        local_hash: str = meta.get("annotations_hash", "")
        local_modified: Optional[str] = meta.get("annotations_modified_at") or None
        adopted = False

        try:
            on_disk = self._memory_service.annotations_fingerprint(instance_id, provider)
        except (OSError, MemoryCorruptError):
            # Unreadable notes (a link, a permission): keep them untouched.
            return "local_newer"
        if self._nothing_to_protect(on_disk, local_hash) or self._only_unrecorded_template(
            instance_id, provider, on_disk, local_hash
        ):
            # No notes, notes emptied by hand, or the template the app seeded
            # and nobody filled in: whatever the bookkeeping says, there is no
            # local text to lose, so the service's notes win.
            local_hash, local_modified = "", None
        elif on_disk.digest != local_hash:
            # Edited after the bookkeeping was written (an editor, a copy), or
            # written by a release that kept no hash: adopt the file as a local
            # edit, dated by its modified time, and let the timestamps decide.
            local_hash, local_modified, adopted = on_disk.digest, on_disk.modified_at, True
            self._memory_service.set_annotations_meta(
                instance_id,
                annotations_hash=local_hash,
                annotations_modified_at=local_modified,
            )

        # Unchanged short-circuit: same content already on disk.
        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        if content_hash == local_hash:
            return "unchanged"
        if self._is_redacted_copy_of_local_notes(instance_id, provider, content):
            # What this device uploaded comes back redacted: it is not a newer
            # edit, and the user's own text must not be replaced by it.
            return "unchanged"

        local_dt = self._parse_iso(local_modified)
        server_dt = self._parse_iso(server_ts)

        if local_dt is not None and server_dt is not None and local_dt > server_dt:
            return "local_newer"
        if server_dt is None and local_dt is not None:
            # Undatable server copy — keep known-good local.
            return "local_newer"

        # Server wins. An adopted edit is the user's text: keep it as a draft
        # first, and keep it in place when that cannot be done.
        if adopted and not self._keep_displaced_notes(instance_id, provider):
            return "local_newer"
        self._memory_service.write_annotations(instance_id, content, provider)
        self._memory_service.set_annotations_meta(
            instance_id,
            annotations_hash=content_hash,
            annotations_synced_at=server_ts,
            annotations_modified_at=server_ts,
        )
        return "updated"

    def _is_redacted_copy_of_local_notes(self, instance_id: str, provider: str, content: str) -> bool:
        """Whether *content* is the redacted form of the notes on disk (record lock held).

        Checked whatever the redaction setting says now: a copy uploaded while
        it was on must not replace the user's text after it was turned off.
        """
        try:
            local_text = self._memory_service.read_annotations_strict(instance_id, provider)
        except (OSError, ValueError):
            return False
        return content == _redacted_notes(local_text)

    @staticmethod
    def _nothing_to_protect(on_disk: Optional[NotesFingerprint], recorded_hash: str) -> bool:
        """Whether the local notes hold no text worth keeping over the service's.

        Missing, or empty; except notes cleared on purpose in the app (their
        recorded hash is the empty one), which are judged by their age.
        """
        if on_disk is None:
            return True
        return on_disk.size == 0 and recorded_hash != EMPTY_NOTES_DIGEST

    def _only_unrecorded_template(
        self,
        instance_id: str,
        provider: str,
        on_disk: Optional[NotesFingerprint],
        recorded_hash: str,
    ) -> bool:
        """Whether the file holds no notes (only the seeded template) and was never recorded.

        A template recorded on purpose (notes cleared back to it in the app)
        has its hash recorded and is judged by its age like any other edit.
        """
        if on_disk is None or on_disk.digest == recorded_hash:
            return False
        try:
            text = self._memory_service.read_annotations_strict(instance_id, provider)
        except (OSError, ValueError):
            return False
        return not has_notes(text)

    def _keep_displaced_notes(self, instance_id: str, provider: str) -> bool:
        """Save the local notes as a draft before they are replaced; whether it worked."""
        try:
            text = self._memory_service.read_annotations_strict(instance_id, provider)
            self._memory_service.write_annotation_draft(instance_id, text, provider)
        except (OSError, ValueError):
            logger.warning("pull_annotations: could not keep the local notes as a draft")
            return False
        return True

    # ------------------------------------------------------------------
    # Findings sync methods
    # ------------------------------------------------------------------

    def _findings_sync_enabled(self) -> bool:
        """Return ``True`` when the findings-sync feature gate is on.

        Reads ``config.memory.findings_sync_enabled`` via the config manager.
        Uses a strict equality check (``== True``) so that test stubs backed
        by ``MagicMock`` — which have no explicit ``findings_sync_enabled``
        attribute and thus return a truthy auto-mock — do not accidentally
        open the gate.  Returns ``False`` if anything in the chain is
        missing or raises.
        """
        try:
            return getattr(self._memory_settings(), "findings_sync_enabled", False) == True  # noqa: E712
        except Exception:
            return False

    def enqueue_findings(
        self,
        instance: Dict[str, Any],
        records: List[Dict[str, Any]],
        *,
        probed_at: Optional[str] = None,
        outbox_stamp: Optional[str] = None,
    ) -> bool:
        """Append a findings envelope to the pending queue.

        Returns whether the envelope is stored (see :meth:`enqueue_annotations`).
        ``True`` is also returned when nothing is due: the findings sync gate
        is closed, or *records* is empty.

        Mirrors :meth:`enqueue_annotations` for all guard / persistence behaviour
        with an additional feature gate check.

        No-op when:
        - Memory Sync is not configured (user has not enrolled a keypair).
        - ``findings_sync_enabled`` is ``False`` (gate: hold the push until
          the backend enum is in production).
        - The instance has memory disabled (opt-out by id or name).
        - The queue is at capacity.
        - *records* is empty.

        Args:
            instance: Instance dict with at least an ``"id"`` key.
            records: List of finding dicts to bundle into a single envelope.
            probed_at: ISO-8601 timestamp to stamp the envelope; defaults to now.
            outbox_stamp: The findings-outbox stamp the records were read
                under; an older queued findings envelope of the server is
                replaced, and the server comes off the outbox once the
                service accepts this one.

        With ``memory.redaction_enabled`` on, each finding's title and body
        are redacted, whole, in the uploaded copy; the local copy is unchanged.
        """
        if not self.is_configured:
            return False
        if not self._findings_sync_enabled() or not records:
            return True

        instance_id = instance.get("id") or instance.get("name", "")
        if self._is_folded(instance_id):
            return False
        if self._memory_service.is_memory_disabled(
            instance_id, instance.get("name", "")
        ):
            return False

        if len(self._pending) >= _QUEUE_CAP:
            logger.warning(
                "sync queue at cap (%d); dropping findings for %s",
                _QUEUE_CAP,
                instance_id,
            )
            return False

        if self._redaction_on():
            records = [_redacted_finding(record) for record in records]
        if outbox_stamp is not None:
            # The newer read replaces an older one still waiting (never one in flight).
            self._pending = deque(
                e for e in self._pending
                if not (e.module == "findings" and e.instance_id == instance_id)
            )
        env = SyncEnvelope(
            instance_id=instance_id,
            module="findings",
            probed_at=probed_at or _now_iso(),
            ttl_seconds=86400,
            truncated=False,
            partial=False,
            sudo_used=False,
            memory_disabled=False,
            safe_metrics=None,
            plaintext_payload={"findings": records},
            outbox_stamp=outbox_stamp,
        )
        stored = self._store_envelope(env)
        if stored and outbox_stamp is not None:
            self._outbox_picked[instance_id] = outbox_stamp
            self._findings_results.pop(instance_id, None)
        return stored

    def _redaction_on(self) -> bool:
        return getattr(self._memory_settings(), "redaction_enabled", True) is not False

    async def pull_findings(
        self,
        instance_id: str,
        instance_name: str = "",
        provider: str = "custom",
    ) -> str:
        """Fetch and merge the findings envelope from the server.

        Pulling is NOT gated by ``findings_sync_enabled`` — pulling existing
        data back from the server is safe regardless of whether the push gate
        is open.

        Returns one of:
        - ``"opt_out"``    — instance has memory disabled; no network call.
        - ``"unavailable"`` — retrieval service not wired.
        - ``"not_found"``  — server has no findings envelope for this instance.
        - ``"unchanged"``  — server returned no findings to merge.
        - ``"updated"``    — at least one finding was created or updated locally.
        - ``"busy"``       — another process held this server's record; nothing
          was merged, try again.
        """
        # 1. Opt-out gate (both id and name).
        if self._memory_service.is_memory_disabled(instance_id, instance_name):
            return "opt_out"

        # 2. Retrieval service must be wired.
        if self._retrieval_service is None:
            return "unavailable"

        # 3. Fetch and decrypt the envelope from the server.
        try:
            decrypted = await self._retrieval_service.get_module(
                instance_id, "findings"
            )
        except (MemoryBackendError, UpsellRequired):
            return "not_found"
        except Exception:
            logger.warning(
                "pull_findings: unexpected error fetching %s/findings",
                instance_id,
                exc_info=True,
            )
            return "not_found"

        # 4. Extract findings list from the decrypted envelope.
        incoming = decrypted.plaintext.get("findings", [])
        if not isinstance(incoming, list):
            return "not_found"

        # 5-6. Merge into the local store and update the bookkeeping. The
        # merge waits for the record lock, so it runs off the event loop; a
        # record another process holds is reported, not waited out in the UI.
        server_ts: Optional[str] = decrypted.probed_at or decrypted.created_at
        provider = provider_for_sync_record(instance_id, provider)
        try:
            stats = await asyncio.to_thread(
                self._merge_pulled_findings, instance_id, incoming, provider, server_ts
            )
        except RecordLockTimeout:
            return "busy"

        return (
            "updated" if (stats.get("created") or stats.get("updated")) else "unchanged"
        )

    def _merge_pulled_findings(
        self, instance_id: str, incoming: List[Dict[str, Any]], provider: str,
        server_ts: Optional[str],
    ) -> Dict[str, int]:
        """Blocking: merge *incoming* findings and record the sync bookkeeping."""
        stats = self._memory_service.merge_findings(instance_id, incoming, provider)
        self._memory_service.set_findings_meta(
            instance_id,
            findings_synced_at=server_ts,
            findings_count=stats.get("active_after", 0),
        )
        return stats

    # Modules the CLI must NOT push: server-generated only.
    _BACKFILL_SKIP_MODULES: frozenset = frozenset({"ai_summary"})

    def backfill_from_local_store(self, instance_id: Optional[str] = None) -> int:
        """Enqueue cached modules on disk that aren't already pending.

        Bridges the gap users hit when they probed servers BEFORE enrolling
        a Memory Sync keypair: enqueue_module was a no-op then, so the
        existing local memory cache has never been pushed.

        Walks ``MemoryService.list_all()`` (the on-disk index), optionally
        restricted to ``instance_id``, reconstructs a ModuleResult per cached
        module, and routes through enqueue_module so the JSONL persistence +
        watchdog + safe_metrics paths run exactly once per envelope. Returns
        the count of newly queued envelopes.

        Idempotent within a session: skips (instance_id, module) pairs
        already in the pending queue. The server still de-duplicates by
        ciphertext_hash, so re-runs across sessions are safe too.
        """
        if not self.is_configured:
            logger.debug("backfill skipped: sync not configured")
            return 0
        # Avoid double-enqueuing what's already pending this session.
        already_queued = {(env.instance_id, env.module) for env in self._pending}
        if self._inflight:
            already_queued.update(
                (env.instance_id, env.module) for env in self._inflight
            )

        enqueued = 0
        for entry in self._memory_service.list_all():
            entry_instance_id = entry.get("instance_id")
            if not entry_instance_id:
                continue
            if instance_id is not None and entry_instance_id != instance_id:
                continue
            if self._memory_service.is_memory_disabled(
                entry_instance_id, entry.get("name", "")
            ):
                continue
            provider = index_entry_provider(entry)
            instance_dict = {
                "id": entry_instance_id,
                "name": entry.get("name", entry_instance_id),
                "provider": provider,
            }
            modules = self._memory_service.get_all_modules(entry_instance_id, provider)
            for module_name, data in modules.items():
                if module_name in self._BACKFILL_SKIP_MODULES:
                    continue
                if (entry_instance_id, module_name) in already_queued:
                    continue
                result = ModuleResult(
                    module=module_name,
                    instance_id=entry_instance_id,
                    observed=data.get("observed", {}) or {},
                    declared=data.get("declared", {}) or {},
                    sudo_used=bool(data.get("sudo_used", False)),
                    truncated=bool(data.get("truncated", False)),
                    partial=bool(data.get("partial", False)),
                    probed_at=data.get("probed_at", "") or "",
                    ttl_seconds=int(data.get("ttl_seconds", 86400)),
                    raw_output=data.get("raw_output", "") or "",
                )
                before = len(self._pending)
                self.enqueue_module(instance_dict, module_name, result)
                if len(self._pending) > before:
                    enqueued += 1
                    already_queued.add((entry_instance_id, module_name))
            # Annotations: enqueue the .md content once if present and not already pending.
            if (entry_instance_id, "annotations") not in already_queued:
                try:
                    content = self._memory_service.read_annotations(
                        entry_instance_id, provider
                    )
                except Exception:
                    content = ""
                if has_notes(content):
                    meta = self._memory_service.get_annotations_meta(entry_instance_id)
                    before = len(self._pending)
                    self.enqueue_annotations(
                        instance_dict,
                        content,
                        probed_at=meta.get("annotations_synced_at") or None,
                    )
                    if len(self._pending) > before:
                        enqueued += 1
                        already_queued.add((entry_instance_id, "annotations"))
            # Findings: enqueue all local findings once if any exist and not already pending.
            if (entry_instance_id, "findings") not in already_queued:
                try:
                    recs = self._memory_service.list_findings(
                        entry_instance_id, provider, include_superseded=True
                    )
                except Exception:
                    recs = []
                if recs:
                    before = len(self._pending)
                    self.enqueue_findings(
                        instance_dict, recs
                    )  # gate-guarded internally → no-op while gate off
                    if len(self._pending) > before:
                        enqueued += 1
                        already_queued.add((entry_instance_id, "findings"))
        if enqueued:
            logger.info("backfill_from_local_store: enqueued %d envelopes", enqueued)
        return enqueued

    async def bootstrap(
        self,
        passphrase_provider: Callable[[], "asyncio.Coroutine[Any, Any, str]"],
        *,
        quiet_custody: bool = False,
    ) -> None:
        """Run the CLI bootstrap sequence (spec §5).

        1. GET /memory/settings — implicit gate probe.
        2. GET /memory/keys/me — enrol if 404.
        3. POST /memory/instances — upsert managed instances.

        ``quiet_custody`` is for start-up: the custody makes no lookup at the
        service and never enrols a key (see ``MemoryKeyCustody.resolve``).

        Raises:
            BackendMaintenance: on 503 feature_disabled.
            BetaWaitlist: on 403 feature_not_available.
            UpsellRequired: on 403 forbidden_entitlement.

        M7: idempotent — if a concurrent bootstrap call (e.g. manual setup
        worker racing the startup autostart worker) has already loaded the
        keypair, return immediately to avoid a redundant network round-trip
        or a second passphrase prompt.
        """
        # M7: already configured — no-op so concurrent bootstrap calls
        # don't double-prompt the user.
        if self.is_configured:
            return

        # Guarantee user_id before any crypto. Without it we cannot build
        # the DEK self-wrap (recipient_user_id == caller) and the server
        # would reject every envelope with `missing_self_wrap`.
        self._self_user_id = await self._auth_service.fetch_user_id()
        if self._self_user_id is None:
            raise MemoryBackendError(
                "Could not resolve your user_id from /api/v1/me — sign out "
                "and back in to refresh your session, then retry setup."
            )

        # Step 1: settings gate probe
        try:
            await self._rate_limiter.acquire(RateLimitKey.GENERAL)
            await self._api.get("/api/v1/memory/settings")
        except FeatureDisabledError as exc:
            raise BackendMaintenance("Server feature_disabled") from exc
        except FeatureNotAvailableError as exc:
            raise BetaWaitlist("feature_not_available") from exc
        except ForbiddenEntitlementError as exc:
            plan = (
                "teams"
                if (exc.details or {}).get("required_plan") == "teams"
                else "solo"
            )
            raise UpsellRequired(plan) from exc

        # Step 2: key enrolment
        await self._ensure_keypair(passphrase_provider, quiet=quiet_custody)

        # Step 3: upsert managed instances
        await self.upsert_all_instances()

        # Replay persisted queue
        self._replay_jsonl()

        self._state = "idle"
        # Successful bootstrap clears any prior halt-reason so the next loop
        # iteration drains normally instead of skipping forever.
        self._halted_reason = None
        self._notify_listeners()

    async def upsert_instance(self, instance: Dict[str, Any]) -> Dict[str, Any]:
        """Register or update one instance with the server.

        Validates instance_id against RESERVED_INSTANCE_IDS and INSTANCE_ID_RE.

        Raises:
            ReservedInstanceIdError: If instance_id is a reserved path segment.
            QuotaExceeded: On 429 quota_exceeded from the server.
            ValidationFailed: On 422 from the server.
        """
        instance_id = instance.get("id") or instance.get("name", "")
        self._validate_instance_id(instance_id)

        display_name = instance.get("name", instance_id)
        provider = _sent_provider(instance, instance_id)

        payload = {
            "instance_id": instance_id,
            "display_name": display_name,
            "provider": provider,
            "memory_disabled": self._memory_service.is_memory_disabled(
                instance_id, display_name
            ),
        }
        try:
            await self._rate_limiter.acquire(RateLimitKey.GENERAL)
            return await self._api.post("/api/v1/memory/instances", json=payload)
        except QuotaExceededError as exc:
            raise QuotaExceeded("memory_instances_max reached") from exc
        except ValidationFailedError as exc:
            errors = (exc.details or {}).get("errors", [])
            raise ValidationFailed(errors) from exc
        except ForbiddenEntitlementError as exc:
            plan = (
                "teams"
                if (exc.details or {}).get("required_plan") == "teams"
                else "solo"
            )
            raise UpsellRequired(plan) from exc

    async def upsert_all_instances(self) -> Dict[str, str]:
        """Upsert all managed instances from the local memory index.

        Returns a dict of {instance_id: status} where status is
        "ok", "quota_exceeded", "reserved", or "validation_failed".
        """
        results: Dict[str, str] = {}
        try:
            stored = self._memory_service.list_all()
        except Exception:
            stored = []

        # Build a unified list of instance dicts to upsert
        instance_dicts: List[Dict[str, Any]] = []
        for entry in stored:
            iid = entry.get("instance_id", "")
            if iid:
                instance_dicts.append(
                    {
                        "id": iid,
                        "name": entry.get("name", iid),
                        "provider": index_entry_provider(entry),
                    }
                )

        for inst in instance_dicts:
            iid = inst.get("id", "")
            try:
                await self.upsert_instance(inst)
                results[iid] = "ok"
            except ReservedInstanceIdError:
                results[iid] = "reserved"
            except QuotaExceeded:
                results[iid] = "quota_exceeded"
                logger.warning(
                    "Instance quota exceeded at %s — stopping upsert loop", iid
                )
                break
            except (ValidationFailed, Exception) as exc:
                logger.warning("upsert_instance failed for %s: %s", iid, exc)
                results[iid] = "validation_failed"

        return results

    def set_folded_instance_ids(self, instance_ids: Iterable[str]) -> int:
        """Name the shares that fold into one of the user's own servers.

        Nothing is queued or uploaded for them again. What is already queued
        for them stays in the queue, unsent, until their memory has been
        merged into the own row and :meth:`drop_pending_for` is called: a
        merge that fails must not lose a queued note.
        """
        self._folded_ids = set(instance_ids)

    def hold_unfolded_shares(self) -> None:
        """Keep share-keyed envelopes queued until the folded shares are known.

        An app that lists a team's shared servers calls this at start-up: a
        drain that ran before the list arrived would upload an envelope for a
        share that then turns out to fold into an own server. The hold ends
        in :meth:`release_share_hold`, which the app calls once every inventory load of the run has settled (a share's twin can arrive from any of them).
        """
        self._awaiting_folds = True

    def release_share_hold(self) -> None:
        """End the hold without folding anything (no shares, or they could not be listed)."""
        self._awaiting_folds = False

    def _is_held(self, instance_id: str) -> bool:
        """Whether an envelope of *instance_id* must not be sent now."""
        if instance_id in self._folded_ids:
            return True
        return self._awaiting_folds and bool(_SHARE_ID_RE.match(instance_id))

    def _is_folded(self, instance_id: str) -> bool:
        """Whether *instance_id* is a folded share; logs the first time it is seen."""
        if instance_id not in self._folded_ids:
            return False
        if instance_id not in self._folded_logged:
            self._folded_logged.add(instance_id)
            logger.info(
                "memory sync: nothing is uploaded for a team copy of one of your servers (%s)",
                instance_id,
            )
        return True

    def drop_pending_for(self, instance_ids: Iterable[str]) -> int:
        """Drop the queued envelopes of *instance_ids*, in memory and in the queue file.

        Returns how many were dropped. Envelopes of a batch being sent are
        left to that batch.
        """
        ids = set(instance_ids)
        if not ids:
            return 0
        kept = [env for env in self._pending if env.instance_id not in ids]
        dropped = len(self._pending) - len(kept)
        if dropped:
            self._pending.clear()
            self._pending.extend(kept)
            for instance_id in ids & self._folded_ids:
                self._is_folded(instance_id)
            self._notify_listeners()
        self._rewrite_queue_without(ids)
        return dropped

    def _rewrite_queue_without(self, ids: set[str]) -> None:
        """Rewrite the persisted queue without the lines of *ids* (mode 0o600)."""
        path = self._queue_path
        if not path.exists():
            return
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
            kept: List[str] = []
            for line in lines:
                try:
                    owner = json.loads(line).get("instance_id")
                except (ValueError, AttributeError):
                    owner = None
                if owner not in ids:
                    kept.append(line)
            if len(kept) == len(lines):
                return
            tmp = path.with_suffix(path.suffix + ".tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("".join(f"{line}\n" for line in kept))
            os.replace(tmp, path)
        except OSError as exc:
            logger.warning("Could not rewrite the sync queue file: %s", exc)

    def pending_count(self, instance_id: Optional[str] = None) -> int:
        """Return pending envelope count, optionally for one instance."""
        if instance_id is None:
            return len(self._pending)
        return sum(envelope.instance_id == instance_id for envelope in self._pending)

    def _take_pending_batch(
        self, instance_id: Optional[str] = None
    ) -> List[SyncEnvelope]:
        """Remove one ordered batch, optionally scoped to one instance."""
        batch: List[SyncEnvelope] = []
        deferred: deque[SyncEnvelope] = deque()
        # One snapshot per (instance, module) per batch: the service names an
        # envelope in its answer, and with two of the same module we could not
        # tell which data key it means. The later one goes in the next batch.
        taken: set[tuple[str, str]] = set()
        while self._pending and len(batch) < _BATCH_SIZE:
            envelope = self._pending.popleft()
            wanted = instance_id is None or envelope.instance_id == instance_id
            slot = (envelope.instance_id, envelope.module)
            if wanted and not self._is_held(envelope.instance_id) and slot not in taken:
                taken.add(slot)
                batch.append(envelope)
            else:
                deferred.append(envelope)
        self._pending.extendleft(reversed(deferred))
        return batch

    def _dispatch_batch(self, batch: List[SyncEnvelope]) -> List[SyncEnvelope]:
        """Return the envelopes of *batch* that may be sent now.

        The others (a share folded, or held, since the batch was taken) go
        back to the front of the queue; this is the only place that happens.
        """
        held = [env for env in batch if self._is_held(env.instance_id)]
        if not held:
            return batch
        self._pending.extendleft(reversed(held))
        return [env for env in batch if not self._is_held(env.instance_id)]

    def set_memory_service(self, memory_service: Any) -> None:
        """Wire the local memory store reader (a headless process builds it later)."""
        self._memory_service = memory_service

    def _findings_outbox(self) -> Optional[Any]:
        getter = getattr(self._memory_service, "findings_outbox", None)
        try:
            return getter() if callable(getter) else None
        except Exception:  # noqa: BLE001 — no outbox, nothing to pick up
            return None

    def pick_up_saved_findings(
        self, instance_id: Optional[str] = None, *, entries: Optional[List[Dict[str, str]]] = None,
    ) -> int:
        """Queue the findings saved on this computer that are not uploaded yet.

        Any process may have saved them (the app, the MCP server, the CLI)
        while Memory Sync was locked there; see ``findings_outbox``. Each
        server's findings are read from the local store under its outbox
        stamp. A server is skipped while its findings are in flight, or when
        this run already holds the outcome for that stamp (a rejection is
        retried by a later run or after the next save). A server whose memory
        is off is taken off the outbox (its findings stay on this computer).
        Returns how many servers were queued. Never raises.
        """
        outbox = self._findings_outbox()
        if outbox is None or not self.is_configured:
            return 0
        from servonaut.services.memory.findings_outbox import outbox_instances

        settings = self._memory_settings()
        inflight = {e.instance_id for e in (self._inflight or ()) if e.module == "findings"}
        queued = 0
        for entry in entries if entries is not None else outbox_instances(outbox):
            iid, stamp, name = entry["id"], entry["stamp"], entry["name"]
            if instance_id is not None and iid != instance_id:
                continue
            if iid in inflight or self._outbox_picked.get(iid) == stamp:
                continue
            if not self._findings_sync_enabled():
                self._findings_results[iid] = (stamp, "findings_sync_off")
                continue
            if self._memory_off(settings, iid, name):
                outbox.remove(iid, stamp)
                self._findings_results[iid] = (stamp, "memory_off")
                continue
            try:
                records = self._memory_service.list_findings(
                    iid, entry["provider"] or "custom", include_superseded=True,
                )
                if not records:
                    outbox.remove(iid, stamp)  # nothing left to upload
                    continue
                stored = self.enqueue_findings(
                    {"id": iid, "name": name, "provider": entry["provider"]}, records,
                    outbox_stamp=stamp,
                )
            except Exception as exc:  # noqa: BLE001 — one server must not stop the rest
                logger.warning("Saved findings of %s not queued (%s)", iid, type(exc).__name__)
                continue
            if stored:
                queued += 1
        return queued

    def _memory_off(self, settings: Any, instance_id: str, name: str) -> bool:
        """Whether memory is off for the server, by the settings as saved now."""
        try:
            if getattr(settings, "enabled", True) is False:
                return True
            check = getattr(settings, "is_instance_disabled", None)
            if callable(check) and check(instance_id, name) is True:
                return True
            return bool(self._memory_service.is_memory_disabled(instance_id, name))
        except Exception:  # noqa: BLE001 — unsure: not uploaded
            return True

    def _record_findings_results(
        self, batch: List[SyncEnvelope], rejected: List[SyncRejection],
    ) -> None:
        """Note what the service did with each findings envelope of *batch*."""
        reasons = {r.index: r.reason for r in rejected}
        for index, env in enumerate(batch):
            if env.module != "findings" or env.outbox_stamp is None:
                continue
            reason = reasons.get(index)
            if reason is None or reason == "duplicate_hash":
                self._findings_results[env.instance_id] = (env.outbox_stamp, "accepted")
            elif any(e is env for e in self._pending):
                continue  # queued again (a registered server): the next drain says
            else:
                self._findings_results[env.instance_id] = (env.outbox_stamp, reason)

    def _drop_superseded_findings(self) -> int:
        """Drop queued findings envelopes the outbox no longer stands behind.

        An envelope that went back to the queue after an error is older than
        the outbox entry once another process uploaded a newer list (the entry
        is gone) or saved again (the stamp differs); posting it would put the
        old list over the newer one. Envelopes in flight and envelopes
        without a stamp are left alone. Returns how many were dropped.
        """
        outbox = self._findings_outbox()
        if outbox is None:
            return 0
        stamped = [e for e in self._pending if e.module == "findings" and e.outbox_stamp is not None]
        if not stamped:
            return 0
        try:
            held_now = outbox.entries_or_none()
        except Exception:  # noqa: BLE001 — no readable outbox: leave the queue as it is
            return 0
        if held_now is None:  # cannot tell: nothing is dropped
            return 0
        current = {iid: held.get("stamp") for iid, held in held_now.items()}
        stale = [e for e in stamped if current.get(e.instance_id) != e.outbox_stamp]
        for env in stale:
            self._pending.remove(env)
            if self._outbox_picked.get(env.instance_id) == env.outbox_stamp:
                del self._outbox_picked[env.instance_id]
        if stale:
            self._notify_listeners()
        return len(stale)

    def _settle_saved_findings(self) -> None:
        """Take the servers whose findings the service accepted off the outbox."""
        outbox = self._findings_outbox()
        if outbox is None:
            return
        for iid, (stamp, outcome) in list(self._findings_results.items()):
            if (
                outcome == "accepted"
                and self._outbox_picked.get(iid) == stamp
                and (iid, stamp) not in self._findings_settled
            ):
                if outbox.remove(iid, stamp):
                    self._findings_settled.add((iid, stamp))
                    continue
                # Not removed: settled only when the file shows the entry gone
                # or newer; an unreadable file settles nothing.
                held_now = outbox.entries_or_none()
                if held_now is not None and held_now.get(iid, {}).get("stamp") != stamp:
                    self._findings_settled.add((iid, stamp))

    async def drain_now(self, *, instance_id: Optional[str] = None) -> SyncBatchResult:
        """Serialize one manual or background queue drain.

        Findings saved on this computer and not uploaded yet (by this or
        another process) are queued first, and taken off the outbox once the
        service accepted them. In a process restricted to findings uploads
        (see :meth:`restrict_to_findings_uploads`) the team key top-up is left
        to the app.
        """
        self.pick_up_saved_findings(instance_id)
        async with self._drain_lock:
            self._drop_superseded_findings()
            self._team_top_up = None
            result = await self._drain_now_unlocked(instance_id=instance_id)
            self._settle_saved_findings()
            top_up, self._team_top_up = self._team_top_up, None
        if self._findings_only:
            self._wraps_left_for_app = bool(top_up and top_up[0])
            return result
        # Outside the lock and after the batch is final: a cancellation or a
        # slow wait here can no longer requeue an upload the service accepted.
        if top_up is not None:
            await self._top_up_team_wraps(*top_up)
        return result

    async def _drain_now_unlocked(
        self, *, instance_id: Optional[str] = None
    ) -> SyncBatchResult:
        """Encrypt and POST one batch of pending envelopes.

        When ``instance_id`` is supplied, unrelated queued envelopes remain in
        place for the background loop. Returns the SyncBatchResult; raises
        MemoryBackendError on fatal conditions.
        """
        if self._halted_reason:
            return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)

        if not self._pending:
            return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)

        if self._self_pubkey is None:
            logger.warning("drain_now: no active keypair; cannot encrypt")
            self._last_error = (
                "no active keypair — open Memory Sync and re-enrol the keypair"
            )
            self._notify_listeners()
            return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)
        # user_id may be stale (e.g. user logged in before we started
        # fetching it from /api/v1/me). One re-fetch attempt before
        # giving up so the user doesn't have to sign out/in.
        if self._self_user_id is None:
            try:
                self._self_user_id = await self._auth_service.fetch_user_id()
            except Exception as exc:
                logger.warning("drain_now: fetch_user_id retry failed: %s", exc)
            if self._self_user_id is None:
                logger.warning("drain_now: user_id unresolved; cannot self-wrap")
                self._last_error = (
                    "could not resolve user_id — sign out and back in, then retry"
                )
                self._notify_listeners()
                return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)

        batch = self._take_pending_batch(instance_id)
        if not batch:
            return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)

        self._inflight = batch
        self._state = "running"
        self._notify_listeners()

        try:
            await self._rate_limiter.acquire(RateLimitKey.SYNC)
            # A share may have been folded while the batch waited for the rate
            # limit: its envelopes go back to the queue once, and every path
            # below (post, retry, split, cancel) works on what is dispatched.
            batch = self._dispatch_batch(batch)
            self._inflight = batch
            if not batch:
                self._inflight = None
                self._state = "idle"
                self._notify_listeners()
                return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)
            result = await self._post_batch(batch)
            self._inflight = None
            # Only reset to idle if a rejection handler didn't already halt/error us
            if self._state == "running":
                self._last_sync_at = _now_iso()
                self._last_error = None
                self._state = "idle"
            if result.quota:
                self._quota = result.quota
            self._notify_listeners()
            return result

        except asyncio.CancelledError:
            # Cancelled mid-flight (shutdown, a restart of the loop): the
            # envelopes were never sent, so each goes back to the queue once.
            self._pending.extendleft(reversed(self._inflight or batch))
            self._inflight = None
            self._state = "idle"
            raise

        except MissingSelfWrap:
            # Our crypto bug — re-raise so the caller (and tests) can see it
            self._inflight = None
            self._notify_listeners()
            raise

        except BatchTooLargeError:
            # 413 only fires for "too many envelopes per batch" or "single
            # envelope exceeds the listener cap". For a size-1 batch, splitting
            # makes no progress — park the envelope as a poison pill instead.
            if len(batch) == 1 and self._findings_only:
                # Nothing of this process's queue is written to disk.
                self._record_findings_results(
                    batch, [SyncRejection(index=0, reason="too_large", message="")],
                )
                self._inflight = None
                self._state = "idle"
                self._notify_listeners()
                return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)
            if len(batch) == 1:
                self._handle_poison_envelope(batch[0])
                self._inflight = None
                self._state = "idle"
                self._notify_listeners()
                return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)
            logger.warning("drain_now: batch_too_large; splitting and re-queuing")
            mid = len(batch) // 2
            self._pending.extendleft(reversed(batch[mid:]))
            self._pending.extendleft(reversed(batch[:mid]))
            self._inflight = None
            self._state = "idle"
            self._notify_listeners()
            return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)

        except RateLimitedError as exc:
            logger.warning("drain_now: 429 rate_limited; re-queuing batch")
            self._rate_limiter.record_429(RateLimitKey.SYNC)
            self._pending.extendleft(reversed(batch))
            self._inflight = None
            self._state = "idle"
            self._last_error = "rate_limited"
            self._notify_listeners()
            return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)

        except APIError as exc:
            if getattr(exc, "code", None) == "conflict_retry" or exc.status == 409:
                # Transient (instance, module, snapshot_version) contention from a
                # concurrent drain (e.g. two devices on one account). The server
                # rolled the batch back atomically, so a plain retry succeeds —
                # re-queue and let the next drain pick it up. NOT a user-visible
                # error (don't set state=error / last_error for a self-healing case).
                logger.info(
                    "drain_now: conflict_retry (409) — re-queueing batch for retry"
                )
                self._pending.extendleft(reversed(batch))
                self._inflight = None
                self._notify_listeners()
                return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)
            logger.error("drain_now: API error %s: %s", exc.code, exc)
            self._pending.extendleft(reversed(batch))
            self._inflight = None
            self._state = "error"
            self._last_error = str(exc)
            self._notify_listeners()
            return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)

        except Exception as exc:
            logger.exception("drain_now: unexpected error")
            self._pending.extendleft(reversed(batch))
            self._inflight = None
            self._state = "error"
            self._last_error = str(exc)
            self._notify_listeners()
            return SyncBatchResult(accepted=[], rejected=[], quota=self._quota)

    async def start_background_loop(self, interval_s: int = 60) -> None:
        """Start the async drain loop coroutine.

        This is a long-running coroutine that should be awaited in a Textual
        worker or asyncio task. It drains the queue every interval_s seconds.
        """
        self._stopped = False
        quota_halt_count = 0

        while not self._stopped:
            try:
                await asyncio.sleep(interval_s)
            except asyncio.CancelledError:
                logger.info("sync background loop cancelled")
                break

            if self._stopped:
                break

            if self._halted_reason == "no_active_keypair":
                logger.debug("sync loop: halted (no_active_keypair); skipping drain")
                continue

            if self._halted_reason == "key_mismatch":
                logger.debug("sync loop: halted (key_mismatch); exiting loop")
                break

            if self._halted_reason == "quota_exceeded":
                quota_halt_count += 1
                if quota_halt_count < _QUOTA_BACKOFF_FACTOR:
                    logger.debug(
                        "sync loop: halted (quota_exceeded) — backoff %d/%d",
                        quota_halt_count,
                        _QUOTA_BACKOFF_FACTOR,
                    )
                    continue
                # Reset after 10 cycles
                quota_halt_count = 0
                self._halted_reason = None

            # Findings another process saved while Memory Sync was locked
            # there are picked up here, without "Sync now".
            self.pick_up_saved_findings()
            if not self._pending:
                continue

            try:
                await self.drain_now()
            except MissingSelfWrap:
                # S-1: cross-device key-rotation recovery.
                # The server rejected our envelope with missing_self_wrap,
                # meaning the public key we have cached locally is no longer
                # the one registered on the server (another device rotated the
                # keypair after we bootstrapped).
                #
                # Action: clear the local keypair cache + lock in-memory key +
                # clear the OS keychain passphrase + reset the remember flag so
                # the startup reactivation path re-prompts the user on the next
                # launch.  Halt the loop so we don't keep burning rate-limit
                # budget with envelopes that will always be rejected.
                logger.error(
                    "sync loop: missing_self_wrap — clearing local keypair cache "
                    "(cross-device rotation?); halting drain until re-enrolment"
                )
                self.clear_local_keypair_cache()
                self.lock()
                try:
                    from servonaut.services.memory import passphrase_store as _ps

                    _ps.clear_passphrase()
                except Exception:
                    pass
                try:
                    import dataclasses as _dc

                    cfg = self._config_manager.get()
                    _updated = _dc.replace(cfg.memory, sync_remember_device=False)
                    self._config_manager.update(memory=_updated)
                except Exception:
                    pass
                self._halted_reason = "key_mismatch"
                self._state = "halted"
                self._last_error = "Memory Sync key changed — re-unlock to resume sync"
                self._notify_listeners()
                if self._on_key_mismatch is not None:
                    try:
                        self._on_key_mismatch()
                    except Exception:
                        pass
                break  # exit the loop; user must re-enrol
            except Exception as exc:
                logger.exception("sync loop: drain_now crashed: %s", exc)

    def stop(self) -> None:
        """Signal the background loop to stop after the current cycle."""
        self._stopped = True
        if self._loop_task and not self._loop_task.done():
            self._loop_task.cancel()

    async def rotate_keypair(self, old_passphrase: str, new_passphrase: str) -> None:
        """Rotate the user's X25519 keypair (POST /memory/keys/rotate).

        Decrypts the existing private key with *old_passphrase*, generates a
        fresh keypair, wraps it with *new_passphrase*, then POSTs to the
        rotate endpoint. Updates the in-process key material and fires the
        key-material listener so retrieval/team services pick up the change.

        Args:
            old_passphrase: Existing passphrase that unwraps the current key.
            new_passphrase: New passphrase used to wrap the freshly generated key.

        Raises:
            RuntimeError: If crypto is unavailable, or unwrap fails.
        """
        if not _HAS_CRYPTO:
            raise RuntimeError("Memory crypto unavailable — cannot rotate keypair")

        # Acquire the old key locally first to surface bad-passphrase errors before
        # we burn rate-limit budget on the rotate POST.
        await self._rate_limiter.acquire(RateLimitKey.KEYS_ME)
        data = await self._api.get("/api/v1/memory/keys/me", retry_on_401=False)
        self._refuse_vault_record(data)
        wrapped_old = WrappedPrivateKey.from_json(data.get("wrapped_private_key", ""))
        try:
            unwrap_private_key(wrapped_old, old_passphrase)
        except Exception as exc:
            raise RuntimeError(
                "Old passphrase did not unwrap the existing keypair"
            ) from exc

        new_kp = generate_keypair()
        new_wrapped = wrap_private_key(new_kp.private_key, new_passphrase)

        import base64

        payload = {
            "public_key": base64.b64encode(new_kp.public_key).decode(),
            "wrapped_private_key": new_wrapped.to_json(),
            "fingerprint": new_kp.fingerprint,
        }

        await self._rate_limiter.acquire(RateLimitKey.KEYS_ROTATE)
        try:
            await self._api.post(
                "/api/v1/memory/keys/rotate", json=payload, retry_on_401=False
            )
        except RateLimitedError as exc:
            self._rate_limiter.record_429(RateLimitKey.KEYS_ROTATE)
            raise RateLimited(
                endpoint="/api/v1/memory/keys/rotate", retry_after_s=86400.0
            ) from exc
        except APIError as exc:
            self._raise_mapped_key_write_error(exc)
            raise

        self._self_pubkey = new_kp.public_key
        self._self_privkey = new_kp.private_key
        self._key_source = "passphrase"
        # Overwrite the local cache with the new wrapped keypair so that
        # the next startup can skip the /keys/me network call.  The old
        # cached passphrase (if any) in the OS keychain is now invalid;
        # the caller (_do_rotate in the screen) is responsible for clearing
        # it and optionally storing the new one.  Include user_id so the
        # cache remains bound to this account after rotation (MAJOR-2).
        import base64 as _b64

        self._persist_key_cache(
            _b64.b64encode(new_kp.public_key).decode(),
            new_wrapped.to_json(),
            new_kp.fingerprint,
            user_id=self._self_user_id,
        )
        self._announce_key_material()
        logger.info("Rotated memory keypair fingerprint=%s", new_kp.fingerprint)

    async def rotate_keypair_in_vault(self) -> "RotationResult":
        """Rotate a vault-held key and upload local memory again under the new one.

        The key work (next item, signed rotate call, old item delete) lives in
        :meth:`MemoryKeyCustody.rotate_in_vault`; this adopts the new key and
        runs the upload in between.  Errors are mapped like other key writes:
        ``UpsellRequired``, ``VaultCustodyLocked``, ``RateLimited``; a refusal
        carrying ``item_type_exists`` is raised unchanged for
        ``custody_error_message(exc, "rotation")``.
        """
        if self._key_custody is None:
            raise VaultCustodyUnavailable("Memory Sync is not wired to a vault.")
        try:
            return await self._key_custody.rotate_in_vault(self._adopt_and_reupload)
        except RateLimitedError as exc:
            raise RateLimited(
                endpoint="/api/v1/memory/keys/rotate", retry_after_s=86400.0) from exc
        except APIError as exc:
            self._raise_mapped_key_write_error(exc)
            raise

    async def retry_pending_item_cleanup(self) -> bool:
        """Retry the delete of a previous key's vault item; call it after a vault unlock."""
        if self._key_custody is None:
            return True
        return await self._key_custody.retry_pending_item_cleanup()

    async def _adopt_and_reupload(self, material: Any) -> Optional[str]:
        """Adopt the rotated key, queue all local memory and drain; the error reason or ``None``.

        ``drain_now`` re-queues on API errors and returns an empty batch, so
        the status is read after the loop to tell a drained queue from a stuck one.
        """
        self.adopt_key_material(material.user_id, material.public_key, material.private_key)
        self.backfill_from_local_store()
        for _ in range(_MAX_REUPLOAD_BATCHES):
            result = await self.drain_now()
            if not result.accepted and not result.rejected:
                break
        status = self.status
        if status.pending_envelopes <= 0:
            return None
        return status.halted_reason or status.last_error or "upload_incomplete"

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _refuse_vault_record(data: Any) -> None:
        """Raise :class:`VaultCustodyLocked` when the service's key record is vault custody."""
        from servonaut.services.memory.key_custody import CUSTODY_VAULT, parse_key_record

        if parse_key_record(data).custody == CUSTODY_VAULT:
            raise VaultCustodyLocked("vault_locked")

    @staticmethod
    def _raise_mapped_key_write_error(exc: APIError) -> None:
        """Translate the key-write refusals this client has a meaning for; else return."""
        if isinstance(exc, ForbiddenEntitlementError):
            plan = "teams" if (exc.details or {}).get("required_plan") == "teams" else "solo"
            raise UpsellRequired(plan) from exc
        code = getattr(exc, "code", None)
        if code in ("device_signature_required", "memory_key_custody_vault"):
            raise VaultCustodyLocked(code) from exc

    def _derive_public_key(self, private_key_bytes: bytes) -> Optional[bytes]:
        """Derive the X25519 public key from raw *private_key_bytes*.

        Returns the 32-byte public key on success, or ``None`` when PyNaCl
        is unavailable or derivation fails.  Used by ``_ensure_keypair`` to
        verify that the cached public key is consistent with the unwrapped
        private key (M5 pubkey-integrity check).
        """
        try:
            import nacl.public as _nacl_pub

            return bytes(_nacl_pub.PrivateKey(private_key_bytes).public_key)
        except Exception:
            return None

    def _persist_key_cache(
        self,
        public_key_b64: str,
        wrapped_private_key_json: str,
        fingerprint: str,
        *,
        user_id: Optional[int] = None,
    ) -> None:
        """Write passphrase-encrypted keypair material to the local cache.

        Uses an atomic 0600 write (mirrors ``auth_service._save_token``) so
        a crash mid-write cannot leave a partial file.

        Security contract:
        - Only encrypted material is written here.
        - The unwrapped private key and the passphrase are NEVER stored.
        - Parent directory is created with mode 0700.
        - ``user_id`` is stored so the reactivation path can detect a
          different account on the same OS user and ignore the stale cache.

        Failures are logged as warnings but never re-raised — a missing cache
        is safe; it just means the next bootstrap must hit the network.
        """
        data: Dict[str, Any] = {
            "public_key": public_key_b64,
            "wrapped_private_key": wrapped_private_key_json,
            "fingerprint": fingerprint,
        }
        # MAJOR-2: bind cache to the authenticated user_id so a different
        # account on the same OS user does not silently reuse this cached
        # keypair on the next launch.
        if user_id is not None:
            data["user_id"] = user_id
        try:
            parent = self._key_cache_path.parent
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            # M9: mode arg to mkdir is umask-masked and a no-op on existing
            # dirs, so chmod explicitly to guarantee 0o700 regardless of umask.
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
            # M8: use a unique temp filename (mkstemp) so concurrent writes
            # from two app instances don't overwrite each other's temp file.
            fd, tmp_path_str = tempfile.mkstemp(
                dir=parent, prefix=".keys_", suffix=".tmp"
            )
            tmp_path = Path(tmp_path_str)
            try:
                # Restrict to owner-readable immediately after creation
                # (mkstemp uses mode 0o600 on most platforms; chmod is
                # belt-and-suspenders in case the platform differs).
                os.chmod(tmp_path, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump(data, f)
                    f.flush()
                    os.fsync(f.fileno())
            except Exception:
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
                raise
            os.replace(tmp_path, self._key_cache_path)
            # Belt-and-suspenders: ensure the final file is 0o600 after replace.
            try:
                os.chmod(self._key_cache_path, 0o600)
            except OSError:
                pass
            logger.debug("_persist_key_cache: wrote cache fingerprint=%s", fingerprint)
        except Exception as exc:
            logger.warning("_persist_key_cache: failed to write cache: %s", exc)

    def _notify_listeners(self) -> None:
        status = self.status
        for listener in self._listeners:
            try:
                listener(status)
            except Exception as exc:
                logger.warning("sync status listener raised: %s", exc)

    def _validate_instance_id(self, instance_id: str) -> None:
        _validate_reserved(instance_id)

    def _extract_safe_metrics(self, result: ModuleResult) -> Optional[Dict[str, Any]]:
        """Extract only allowlisted numeric keys from result.observed.

        spec §3.3 declares safe_metrics is "string→number only" — we drop
        any value that cannot be coerced to a float so a misbehaving
        prober cannot ship strings into the metrics field.
        """
        _GLOBAL_ALLOWLIST = frozenset(
            {
                "cpu_count",
                "ram_gb",
                "disk_total_gb",
                "disk_used_gb",
                "load_avg_1m",
            }
        )
        observed = result.observed or {}
        metrics: Dict[str, Any] = {}
        for key in _GLOBAL_ALLOWLIST:
            val = observed.get(key)
            if val is None:
                continue
            if isinstance(val, bool):
                # bool is a subclass of int — exclude explicitly to keep semantics clean.
                continue
            if isinstance(val, (int, float)):
                metrics[key] = float(val)
        return metrics or None

    @staticmethod
    def _source_of(resolution: Any) -> str:
        """The key source for a key loaded from a vault item.

        ``vault`` only when the service confirmed vault custody. An item the
        service still calls passphrase custody is the unfinished end of a move:
        ``vault_pending`` keeps the passphrase leftovers in place.
        """
        from servonaut.services.memory.key_custody import CUSTODY_PASSPHRASE

        if resolution.custody == CUSTODY_PASSPHRASE:
            return KEY_SOURCE_VAULT_PENDING
        return "vault"

    async def _ensure_keypair(
        self, passphrase_provider: Callable[[], Any], *, quiet: bool = False,
    ) -> None:
        """Load the caller's key from the vault, or fall back to the passphrase paths.

        With no custody set this is exactly :meth:`_ensure_keypair_passphrase`.
        With one, the vault is asked first: a vault key is adopted without any
        passphrase call, a locked vault raises :class:`VaultCustodyLocked`
        before the provider is ever touched, and only a passphrase account (or
        one with no vault identity at all) reaches the passphrase code.
        """
        if self._key_custody is None:
            await self._ensure_keypair_passphrase(passphrase_provider)
            return
        from servonaut.services.memory.key_custody import (
            MODE_NEEDS_VAULT_DEVICE,
            MODE_VAULT,
            ResolutionKind,
        )

        resolution = await self._key_custody.resolve(quiet=quiet)
        kind = resolution.kind
        if kind is ResolutionKind.VAULT_KEY and resolution.material is not None:
            material = resolution.material
            self.adopt_key_material(
                material.user_id, material.public_key, material.private_key,
                source=self._source_of(resolution))
            logger.info("Bootstrap: loaded keypair from the vault fingerprint=%s", resolution.fingerprint)
            return
        if kind is ResolutionKind.VAULT_LOCKED:
            raise VaultCustodyLocked(resolution.reason or "vault_locked")
        if kind is ResolutionKind.UNAVAILABLE:
            self._raise_unavailable(resolution)
        if kind is ResolutionKind.PASSPHRASE:
            await self._ensure_keypair_passphrase(passphrase_provider, record=resolution.record)
            return
        if quiet:
            # Start-up never enrols and never asks the service for the key.
            raise VaultCustodyUnavailable("keys_me_unavailable")
        mode = await self._key_custody.enrolment_mode()
        if mode == MODE_NEEDS_VAULT_DEVICE:
            raise VaultCustodyLocked(MODE_NEEDS_VAULT_DEVICE)
        if mode != MODE_VAULT:
            await self._ensure_keypair_passphrase(passphrase_provider, skip_lookup=True)
            return
        await self._enrol_in_vault()

    @staticmethod
    def _raise_unavailable(resolution: Any) -> None:
        error = resolution.error
        if isinstance(error, RateLimitedError) or (
            isinstance(error, VaultCustodyUnavailable) and str(error) == "keys_me_limited"
        ):
            raise RateLimited(endpoint="/api/v1/memory/keys/me", retry_after_s=1200.0) from error
        if isinstance(error, (APIError, MemoryBackendError)):
            raise error
        raise VaultCustodyUnavailable(resolution.reason or "unavailable") from error

    async def _enrol_in_vault(self) -> None:
        try:
            material = await self._key_custody.enrol_in_vault()
        except APIError as exc:
            self._raise_mapped_key_write_error(exc)
            if getattr(exc, "code", None) == "feature_disabled":
                # Only here is the 503 about the vault switch: say so by type.
                raise VaultCustodyUnavailable("feature_disabled") from exc
            raise
        self.adopt_key_material(material.user_id, material.public_key, material.private_key)
        logger.info("Bootstrap: enrolled a new keypair in the vault")

    async def _ensure_keypair_passphrase(
        self,
        passphrase_provider: Callable[[], Any],
        *,
        record: Optional[Any] = None,
        skip_lookup: bool = False,
    ) -> None:
        """Fetch or enrol the caller's X25519 keypair under a passphrase.

        ``record`` is the key record the custody already fetched (no second
        ``GET``); ``skip_lookup`` means the service is known to hold no key.

        Fast path (local cache):
            If ``keys.json`` is present, unwrap the private key from it using
            the passphrase and return — **no network call is made**.  This
            avoids consuming one of the server's 3/hour ``/keys/me`` rate-limit
            slots on every app restart.

            A bad passphrase re-raises the unwrap exception immediately; we do
            NOT silently fall back to the network, because that would mask the
            wrong-passphrase error with a misleading "rate-limit" or
            "key-not-found" message.

        Network path (cache absent):
            Fetches the wrapped key from ``GET /api/v1/memory/keys/me``,
            unwraps it, and persists the encrypted material to the cache.

        Enrol path (404 on keys/me):
            Generates a fresh keypair, wraps it, POSTs to
            ``POST /api/v1/memory/keys``, and persists to the cache.
        """
        import base64

        # ------------------------------------------------------------------
        # Fast path: local passphrase-encrypted cache
        # ------------------------------------------------------------------
        if record is None and not skip_lookup and self._key_cache_path.exists():
            cached: Optional[Dict[str, Any]] = None
            try:
                raw = self._key_cache_path.read_text(encoding="utf-8")
                cached = json.loads(raw)
            except Exception as exc:
                logger.warning(
                    "_ensure_keypair: cache read/parse failed (%s); "
                    "falling back to server",
                    exc,
                )
            if cached is not None:
                pub_b64 = cached.get("public_key", "")
                wrapped_json = cached.get("wrapped_private_key", "")
                fingerprint = cached.get("fingerprint", "")
                if pub_b64 and wrapped_json:
                    # MAJOR-2: user_id binding — reject cache if it was written
                    # by a different account on this OS user (e.g. two engineers
                    # share a laptop with different servonaut.dev accounts).
                    cached_uid = cached.get("user_id")
                    if (
                        cached_uid is not None
                        and self._self_user_id is not None
                        and int(cached_uid) != int(self._self_user_id)
                    ):
                        logger.warning(
                            "_ensure_keypair: cached user_id %s != current user_id %s — "
                            "ignoring cache (different account on same OS user); "
                            "clearing and falling back to server",
                            cached_uid,
                            self._self_user_id,
                        )
                        self.clear_local_keypair_cache()
                        # Fall through to network path
                    else:
                        # Ask for the passphrase BEFORE touching _self_pubkey so
                        # that if the provider raises (user cancel) the service
                        # stays unconfigured and in a clean state.
                        passphrase = await passphrase_provider("unlock")
                        wrapped = WrappedPrivateKey.from_json(wrapped_json)
                        # Bad passphrase raises here — do NOT silently refetch from
                        # the server, and do NOT swallow the exception.
                        privkey = unwrap_private_key(wrapped, passphrase)
                        # M5: derive the public key from the unwrapped private key
                        # and verify it matches the cached public_key.  A mismatch
                        # means the cache was corrupted — clear it and fall back to
                        # the network path so the server's authoritative copy is used.
                        derived_pub = self._derive_public_key(privkey)
                        if derived_pub is not None and derived_pub != base64.b64decode(
                            pub_b64
                        ):
                            logger.error(
                                "_ensure_keypair: derived pubkey does not match cached "
                                "pubkey — cache is corrupt; clearing and falling back to "
                                "network path"
                            )
                            self.clear_local_keypair_cache()
                            # Fall through to network path; passphrase_provider
                            # will be called again from the network/enrol path.
                        else:
                            # Only update state AFTER successful unwrap + pubkey check.
                            self._self_pubkey = base64.b64decode(pub_b64)
                            self._self_privkey = privkey
                            self._key_source = "passphrase"
                            logger.info(
                                "Bootstrap: loaded keypair from local cache fingerprint=%s",
                                fingerprint,
                            )
                            self._announce_key_material()
                            return

        # ------------------------------------------------------------------
        # Network path: GET /api/v1/memory/keys/me
        # ------------------------------------------------------------------
        try:
            if skip_lookup:
                raise NotFoundError(code="not_found", message="no active key", status=404)
            if record is not None:
                data = {
                    "public_key": record.public_key,
                    "wrapped_private_key": record.wrapped_private_key,
                    "fingerprint": record.fingerprint,
                }
            else:
                await self._rate_limiter.acquire(RateLimitKey.KEYS_ME)
                data = await self._api.get("/api/v1/memory/keys/me", retry_on_401=False)
                # Vault custody means there is no passphrase to ask for.
                self._refuse_vault_record(data)
            pub_b64 = data.get("public_key", "")
            wrapped_json = data.get("wrapped_private_key", "")
            fingerprint = data.get("fingerprint", "")

            passphrase = await passphrase_provider("unlock")
            wrapped = WrappedPrivateKey.from_json(wrapped_json)
            privkey = unwrap_private_key(wrapped, passphrase)
            # Update state AFTER successful unwrap.
            self._self_pubkey = base64.b64decode(pub_b64)
            self._self_privkey = privkey
            self._key_source = "passphrase"
            # Persist encrypted material so the next bootstrap skips the
            # /keys/me rate-limit slot.  Include user_id so the cache is
            # bound to this account (MAJOR-2).
            self._persist_key_cache(
                pub_b64, wrapped_json, fingerprint, user_id=self._self_user_id
            )
            logger.info(
                "Bootstrap: loaded existing keypair fingerprint=%s",
                fingerprint,
            )
            self._announce_key_material()
            return

        except RateLimitedError as exc:
            # Server-side 3/hour cap on /keys/me — ratchet the local limiter
            # so the next click sleeps locally instead of round-tripping.
            self._rate_limiter.record_429(RateLimitKey.KEYS_ME)
            raise RateLimited(
                endpoint="/api/v1/memory/keys/me", retry_after_s=1200.0
            ) from exc
        except NotFoundError:
            # No active key — enrol a new one (fall through below).
            logger.info("Bootstrap: no active keypair; enrolling new key")

        # ------------------------------------------------------------------
        # Enrol path: generate fresh keypair + POST /api/v1/memory/keys
        # ------------------------------------------------------------------
        passphrase = await passphrase_provider("enrol")
        kp = generate_keypair()
        wrapped = wrap_private_key(kp.private_key, passphrase)
        pub_b64 = base64.b64encode(kp.public_key).decode()
        payload = {
            "public_key": pub_b64,
            "wrapped_private_key": wrapped.to_json(),
            "fingerprint": kp.fingerprint,
        }
        try:
            await self._api.post("/api/v1/memory/keys", json=payload, retry_on_401=False)
        except APIError as exc:
            self._raise_mapped_key_write_error(exc)
            raise
        self._self_pubkey = kp.public_key
        self._self_privkey = kp.private_key
        self._key_source = "passphrase"
        # Persist encrypted material after successful enrolment.  Include
        # user_id so the cache is bound to this account (MAJOR-2).
        self._persist_key_cache(
            pub_b64, wrapped.to_json(), kp.fingerprint, user_id=self._self_user_id
        )
        logger.info("Bootstrap: enrolled new keypair fingerprint=%s", kp.fingerprint)
        self._announce_key_material()

    async def _post_batch(self, batch: List[SyncEnvelope]) -> SyncBatchResult:
        """Encrypt and POST a batch of SyncEnvelopes. Returns SyncBatchResult."""
        import json as json_mod

        envelopes_payload: List[Dict[str, Any]] = []
        # Our own sealed wrap of each envelope's data key, by (instance, module):
        # what a later catch-up for team members opens. Never the raw key.
        self_wraps: Dict[tuple[str, str], List[str]] = {}
        for env in batch:
            plaintext_bytes = json_mod.dumps(
                env.plaintext_payload, separators=(",", ":")
            ).encode()
            enc = encrypt_envelope(
                plaintext_bytes,
                self_public_key=self._self_pubkey,
                self_user_id=self._self_user_id,
            )
            wire = enc.to_dict()
            self._remember_self_wrap(self_wraps, env, wire)
            wire.update(
                {
                    "instance_id": env.instance_id,
                    "module": env.module,
                    "probed_at": env.probed_at,
                    "ttl_seconds": env.ttl_seconds,
                    "truncated": env.truncated,
                    "partial": env.partial,
                    "sudo_used": env.sudo_used,
                    "memory_disabled": env.memory_disabled,
                }
            )
            if env.safe_metrics:
                wire["safe_metrics"] = env.safe_metrics
            envelopes_payload.append(wire)

        response = await self._api.post(
            "/api/v1/memory/sync",
            json={"envelopes": envelopes_payload},
        )

        # Parse response
        accepted = response.get("accepted", [])
        raw_rejected = response.get("rejected", [])
        quota_raw = response.get("quota")

        rejected: List[SyncRejection] = []
        for r in raw_rejected:
            idx = r.get("index", 0)
            reason = r.get("reason", "unknown")
            message = r.get("message", "")
            rejection = SyncRejection(index=idx, reason=reason, message=message)
            rejected.append(rejection)
            # Apply per-rejection state machine
            await self._handle_rejection(rejection, batch)

        quota: Optional[QuotaInfo] = None
        if quota_raw:
            quota = QuotaInfo(
                envelopes_used=quota_raw.get("envelopes_used", 0),
                envelopes_soft_cap=quota_raw.get("envelopes_soft_cap", 0),
                envelopes_hard_cap=quota_raw.get("envelopes_hard_cap", 0),
                retention_days=quota_raw.get("retention_days", 30),
            )
            self._quota = quota

        self._team_top_up = (response.get("missing_team_wraps"), self_wraps)
        self._record_findings_results(batch, rejected)

        return SyncBatchResult(accepted=accepted, rejected=rejected, quota=quota)

    def _remember_self_wrap(
        self,
        self_wraps: Dict[tuple[str, str], List[str]],
        env: SyncEnvelope,
        wire: Dict[str, Any],
    ) -> None:
        """Note the wrap of *wire* addressed to this user, if it has one."""
        wraps = wire.get("dek_wraps")
        if not isinstance(wraps, list):
            return
        for wrap in wraps:
            if isinstance(wrap, dict) and wrap.get("recipient_user_id") == self._self_user_id:
                self_wraps.setdefault((env.instance_id, env.module), []).append(
                    wrap.get("wrapped_dek")
                )
                return

    def _team_wrap_setting(self, name: str) -> float:
        """A numeric ``MemoryConfig`` field; its default when the config is a stand-in."""
        value = getattr(getattr(self._config_manager.get(), "memory", None), name, None)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        from servonaut.config.schema import MemoryConfig  # noqa: PLC0415

        return float(getattr(MemoryConfig(), name))

    async def _top_up_team_wraps(
        self, payload: Any, self_wraps: Dict[tuple[str, str], List[str]]
    ) -> None:
        """Seal this batch's data keys for the members the service named.

        Runs after the upload is accepted and can never change its outcome:
        every failure is logged and dropped. The next sync asks again.
        """
        try:
            await self._send_team_wraps(payload, self_wraps)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("team wrap top-up skipped: %s", type(exc).__name__)

    async def _send_team_wraps(
        self, payload: Any, self_wraps: Dict[tuple[str, str], List[str]]
    ) -> None:
        from servonaut.services.memory.crypto import CryptoError  # noqa: PLC0415
        from servonaut.services.memory.team_wraps import (  # noqa: PLC0415
            parse_missing_team_wraps,
            seal_for_recipients,
            merge_seen,
            split_by_trust,
            stored_wraps,
        )

        pins = self._pin_store()
        entries = parse_missing_team_wraps(payload)
        by_grant: Dict[tuple[str, str], List[Dict[str, Any]]] = {}
        seen_by_grant: Dict[tuple[str, str], Dict[Any, Optional[str]]] = {}
        changed_by_grant: Dict[tuple[str, str], int] = {}
        for entry in entries:
            grant = (entry.team_slug, entry.grant_id)
            split = split_by_trust(pins, entry)
            merge_seen(seen_by_grant.setdefault(grant, {}), split.seen)
            entry = replace(entry, recipients=split.sealable)
            if split.changed:
                changed_by_grant[grant] = changed_by_grant.get(grant, 0) + len(split.changed)
                self._record_key_changes(entry.instance_id, split.changed)
            candidates = self_wraps.get((entry.instance_id, entry.module), [])
            if len(candidates) != 1 or self._self_privkey is None:
                # Not in this batch, or two snapshots of one module and no way
                # to tell which one the service means: wrapping the wrong key
                # would store a wrap that opens nothing.
                logger.debug("team wrap top-up: no unambiguous envelope for an entry")
                continue
            try:
                wraps = seal_for_recipients(
                    entry, self_wrapped_dek=candidates[0], private_key=self._self_privkey
                )
            except (CryptoError, ValueError, TypeError) as exc:
                logger.debug("team wrap top-up: could not seal (%s)", type(exc).__name__)
                continue
            by_grant.setdefault(grant, []).extend(wraps)

        for grant, count in changed_by_grant.items():
            logger.info(
                "team wrap top-up: %d member key changed for a share; "
                "not wrapped until the change is confirmed",
                count,
            )
        for (team_slug, grant_id), wraps in by_grant.items():
            if not wraps:
                continue
            response = await self._post_team_wraps(team_slug, grant_id, wraps)
            stored = stored_wraps(wraps, response) if response is not None else []
            if stored:
                await self._pin_sealed(
                    pins, team_slug, stored, seen_by_grant[(team_slug, grant_id)]
                )

    def set_key_change_listener(self, listener: Optional[Callable[[Any], None]]) -> None:
        """Call *listener* once for each changed key a catch-up newly skips."""
        self._key_change_listener = listener

    def pending_key_changes(self) -> List[Any]:
        """The skipped keys this session that still wait for the user's confirmation.

        A key that has been pinned since (confirmed, or sealed for) is no longer
        waiting and is dropped from the registry here.
        """
        pins = self._pin_store()
        with self._key_changes_lock:
            for key, pending in list(self._key_changes.items()):
                change = pending.change
                if pins.get(change.team_slug, change.user_id) == change.fingerprint:
                    del self._key_changes[key]
            return list(self._key_changes.values())

    def _record_key_changes(self, instance_id: str, changes: Iterable[Any]) -> None:
        """Remember each changed key once; a newer key for a member replaces the older.

        Only what can still be acted on is kept, so the registry stays one entry
        per member. The listener runs outside the lock.
        """
        from servonaut.services.memory.team_wraps import PendingKeyChange  # noqa: PLC0415

        announce = []
        with self._key_changes_lock:
            for change in changes:
                key = (change.team_slug, change.user_id)
                known = self._key_changes.get(key)
                if known is not None and known.change.fingerprint == change.fingerprint:
                    continue
                pending = PendingKeyChange(change=change, instance_id=instance_id)
                self._key_changes[key] = pending
                announce.append(pending)
        listener = self._key_change_listener
        if listener is None:
            return
        for pending in announce:
            try:
                listener(pending)
            except Exception as exc:  # a toast must never cost the upload
                logger.warning("key change listener failed: %s", type(exc).__name__)

    def _pin_store(self) -> Any:
        from servonaut.services.memory.team_wraps import WrapPinStore  # noqa: PLC0415

        path = self._queue_path.parent / "team_wrap_pins.json"
        if self._wrap_pins is None or self._wrap_pins._path != path:
            self._wrap_pins = WrapPinStore(path, lock_wait=self._record_lock_wait)
        return self._wrap_pins

    def _record_lock_wait(self) -> Tuple[float, float]:
        """``(timeout, poll)`` seconds from the memory settings, the defaults when unusable."""
        from servonaut.config.schema import MemoryConfig  # noqa: PLC0415

        memory = getattr(self._config_manager.get(), "memory", None)
        wait = getattr(memory, "record_lock_wait", None)
        result = wait() if callable(wait) else None
        if isinstance(result, tuple) and len(result) == 2:
            return result
        return MemoryConfig().record_lock_wait()

    @staticmethod
    async def _pin_sealed(
        pins: Any,
        team_slug: str,
        wraps: List[Dict[str, Any]],
        seen: Dict[Any, Optional[str]],
    ) -> None:
        """Remember the keys a delivered batch of wraps was sealed for.

        A pin the user confirmed (or anything else changed) while the batch
        was on its way is left as it is. The write runs in a thread: another
        process may hold the pin file's lock.
        """
        from servonaut.services.memory.team_wraps import pins_of  # noqa: PLC0415

        try:
            await asyncio.to_thread(pins.set_if_seen, pins_of(team_slug, wraps), seen)
        except OSError as exc:
            logger.warning("team wrap pins not saved: %s", type(exc).__name__)

    async def _post_team_wraps(
        self, team_slug: str, grant_id: str, wraps: List[Dict[str, Any]]
    ) -> Optional[Dict[str, Any]]:
        """POST one grant's wraps; the response when accepted, else None. Waits once for a 429."""
        from servonaut.services.memory.team_service import post_grant_wraps  # noqa: PLC0415
        from servonaut.services.retry_after import is_rate_limited, retry_after_seconds  # noqa: PLC0415

        for attempt in (1, 2):
            try:
                return await post_grant_wraps(self._api, team_slug, grant_id, wraps)
            except APIError as exc:
                if exc.status in (404, 409):
                    logger.info("team wrap top-up: a share is no longer live; skipped")
                    return None
                if not is_rate_limited(exc) or attempt == 2:
                    logger.info("team wrap top-up: gave up (status %s)", exc.status)
                    return None
                wait = retry_after_seconds(exc)
                if wait is None:
                    wait = self._team_wrap_setting("team_wrap_retry_seconds")
                if wait > self._team_wrap_setting("team_wrap_max_wait_seconds"):
                    logger.info("team wrap top-up: asked to wait too long; skipped")
                    return None
                await _pause(wait)
        return None

    async def _handle_rejection(
        self, rejection: SyncRejection, batch: List[SyncEnvelope]
    ) -> None:
        """Apply the per-rejection state machine."""
        reason = rejection.reason

        if reason == "duplicate_hash":
            logger.debug(
                "sync rejection[%d]: duplicate_hash — dropping", rejection.index
            )

        elif reason == "bad_crypto":
            logger.error(
                "sync rejection[%d]: bad_crypto — dropping (crypto library issue?)",
                rejection.index,
            )

        elif reason == "missing_self_wrap":
            # Our bug — raise immediately (spec: don't drop silently)
            logger.critical(
                "sync rejection[%d]: missing_self_wrap — halting", rejection.index
            )
            self._state = "error"
            self._last_error = "missing_self_wrap"
            raise MissingSelfWrap(
                f"Server rejected envelope at index {rejection.index}: missing_self_wrap. "
                "This is a local crypto bug."
            )

        elif reason == "no_active_keypair":
            logger.error("sync rejection: no_active_keypair — halting loop")
            self._halted_reason = "no_active_keypair"
            self._state = "halted"
            self._last_error = "no_active_keypair"
            self._notify_listeners()

        elif reason == "memory_disabled":
            # Server says this instance is opted-out — persist that to local config
            logger.info(
                "sync rejection[%d]: memory_disabled — recording opt-out locally",
                rejection.index,
            )
            if self._findings_only:
                # This process never writes the config: the app records the
                # opt-out; the finding stays in the outbox, reported.
                pass
            elif rejection.index < len(batch):
                env = batch[rejection.index]
                try:
                    cfg = self._config_manager.get()
                    if hasattr(cfg, "memory") and hasattr(
                        cfg.memory, "per_server_overrides"
                    ):
                        # Match the shape consumed by MemoryConfig.is_module_enabled
                        # (config/schema.py:297) — `memory_disabled: True`, NOT `enabled: False`.
                        cfg.memory.per_server_overrides[env.instance_id] = {
                            "memory_disabled": True
                        }
                        self._config_manager.save(cfg)
                except Exception as exc:  # noqa: BLE001 — must not crash the sync run
                    logger.warning("Could not persist memory_disabled opt-out: %s", exc)

        elif reason == "quota_exceeded":
            logger.warning(
                "sync rejection: quota_exceeded — halting for %d× interval",
                _QUOTA_BACKOFF_FACTOR,
            )
            self._halted_reason = "quota_exceeded"
            self._state = "halted"
            self._last_error = "quota_exceeded"
            self._notify_listeners()

        elif reason == "unknown_instance":
            await self._handle_unknown_instance(rejection, batch)

        elif reason == "validation_failed":
            # Server rejected on a malformed payload — log with the server's
            # message + the offending instance_id for triage and drop.
            instance_id = (
                batch[rejection.index].instance_id
                if 0 <= rejection.index < len(batch)
                else "—"
            )
            logger.warning(
                "sync rejection[%d]: validation_failed message=%s instance_id=%s",
                rejection.index,
                rejection.message or "",
                instance_id,
            )

        else:
            # Truly unknown reason — log VERBATIM with structured fields so a
            # new server-side code never surfaces as opaque "unknown reason".
            instance_id = (
                batch[rejection.index].instance_id
                if 0 <= rejection.index < len(batch)
                else "—"
            )
            logger.warning(
                "sync rejection[%d]: reason=%s message=%s instance_id=%s",
                rejection.index,
                reason,
                rejection.message or "",
                instance_id,
            )

    async def _handle_unknown_instance(
        self, rejection: SyncRejection, batch: List[SyncEnvelope]
    ) -> None:
        """Auto-register the instance with the server and re-queue the envelope.

        The backend rejects envelopes whose ``instance_id`` has no
        ``memory_instances`` row for this user (or whose row was
        soft-deleted). Recover by calling ``POST /api/v1/memory/instances``
        with local metadata, then re-queue the rejected envelope so the
        next drain cycle picks it up against the now-existing row.

        No inline retry: re-attempting the sync in the same call would
        tight-loop if the registration itself fails (e.g.
        ``quota_exceeded`` on the instances endpoint).
        """
        if not (0 <= rejection.index < len(batch)):
            logger.warning(
                "sync rejection: unknown_instance with out-of-range index %d "
                "(batch size %d) — cannot recover",
                rejection.index,
                len(batch),
            )
            return
        env = batch[rejection.index]
        instance_id = env.instance_id
        if self._findings_only:
            # Registering a server is the app's; the finding waits for it.
            logger.info("unknown_instance for %s: left for the app to register", instance_id)
            return

        # Skip the round-trip when this id was already (re-)registered this
        # session — a second envelope for the same id will succeed without
        # another /memory/instances POST.
        if instance_id in self._registered_instance_ids:
            logger.debug(
                "sync rejection[%d]: unknown_instance for already-registered "
                "%s — re-queuing without POST",
                rejection.index,
                instance_id,
            )
        else:
            display_name, provider = self._lookup_local_metadata(instance_id)
            instance_dict = {
                "id": instance_id,
                "name": display_name,
                "provider": provider,
            }
            try:
                await self.upsert_instance(instance_dict)
            except (
                QuotaExceeded,
                ValidationFailed,
                ReservedInstanceIdError,
                UpsellRequired,
            ) as exc:
                logger.warning(
                    "auto-register failed for %s after unknown_instance "
                    "rejection: %s — dropping envelope",
                    instance_id,
                    exc,
                )
                return
            except APIError as exc:
                logger.warning(
                    "auto-register POST failed for %s (%s) — dropping envelope",
                    instance_id,
                    exc,
                )
                return
            except Exception as exc:  # noqa: BLE001 — must not crash the sync run
                logger.warning(
                    "unexpected error auto-registering %s: %s — dropping envelope",
                    instance_id,
                    exc,
                )
                return
            self._registered_instance_ids.add(instance_id)
            logger.info(
                "auto-registered instance %s after unknown_instance rejection",
                instance_id,
            )

        # Re-queue for the next drain cycle. Append to the right so the
        # envelope doesn't jump ahead of work we haven't tried yet — order
        # doesn't matter for correctness now that the row exists.
        if len(self._pending) >= _QUEUE_CAP:
            logger.warning(
                "sync queue at cap (%d); cannot re-queue %s/%s",
                _QUEUE_CAP,
                instance_id,
                env.module,
            )
            return
        self._pending.append(env)

    def _lookup_local_metadata(self, instance_id: str) -> tuple[str, str]:
        """Return ``(display_name, provider)`` for *instance_id*.

        Looks the instance up in the local memory store; with no cached
        entry the provider is derived from the id alone (``"custom"`` unless
        it is EC2-shaped), so both paths report the same provider.
        """
        try:
            for entry in self._memory_service.list_all():
                if entry.get("instance_id") == instance_id:
                    return (
                        entry.get("name") or instance_id,
                        index_entry_provider(entry),
                    )
        except Exception as exc:  # noqa: BLE001 — fallback to defaults
            logger.debug("local metadata lookup failed for %s: %s", instance_id, exc)
        return (
            instance_id,
            index_entry_provider({"instance_id": instance_id, "provider": "custom"}),
        )

    def _append_to_jsonl(self, env: SyncEnvelope) -> bool:
        """Append a SyncEnvelope to the persistent JSONL queue.

        Creates the parent directory with mode ``0o700`` and the file with
        mode ``0o600`` so other local users cannot read the plaintext queue.
        """
        try:
            parent = self._queue_path.parent
            parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass

            line = json.dumps(
                {
                    "instance_id": env.instance_id,
                    "module": env.module,
                    "probed_at": env.probed_at,
                    "ttl_seconds": env.ttl_seconds,
                    "truncated": env.truncated,
                    "partial": env.partial,
                    "sudo_used": env.sudo_used,
                    "memory_disabled": env.memory_disabled,
                    "safe_metrics": env.safe_metrics,
                    "plaintext_payload": env.plaintext_payload,
                    "outbox_stamp": env.outbox_stamp,
                }
            )

            existed = self._queue_path.exists()
            # Append-only, owner-readable only.
            fd = os.open(
                str(self._queue_path),
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                0o600,
            )
            try:
                with os.fdopen(fd, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                # Make sure fd doesn't leak when fdopen wrap fails
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            # Belt-and-suspenders mode fix in case umask widened the bits
            # at create time.
            try:
                os.chmod(self._queue_path, 0o600)
            except OSError:
                pass
            return True
        except Exception as exc:
            logger.warning("Could not persist envelope to JSONL queue: %s", exc)
            return False

    @property
    def _poison_path(self) -> Path:
        """Poison-pill file beside this instance's persistent queue."""
        return self._queue_path.with_name(_POISON_FILENAME)

    def _handle_poison_envelope(self, env: SyncEnvelope) -> None:
        """Park an envelope the server keeps refusing as too-large.

        Logs an error, persists the offending envelope to a poison-pill
        JSONL for operator triage, and notifies status listeners. This
        replaces the previous infinite-split loop on size-1 batches.
        """
        logger.error(
            "drain_now: dropping poison envelope (single-envelope 413) "
            "instance=%s module=%s",
            env.instance_id,
            env.module,
        )
        try:
            poison_path = self._poison_path
            poison_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(poison_path.parent, 0o700)
            except OSError:
                pass
            line = json.dumps(
                {
                    "instance_id": env.instance_id,
                    "module": env.module,
                    "probed_at": env.probed_at,
                    "ttl_seconds": env.ttl_seconds,
                    "truncated": env.truncated,
                    "partial": env.partial,
                    "sudo_used": env.sudo_used,
                    "memory_disabled": env.memory_disabled,
                    "safe_metrics": env.safe_metrics,
                    "plaintext_payload": env.plaintext_payload,
                    "dropped_at": _now_iso(),
                    "reason": "batch_too_large_size_1",
                }
            )
            fd = os.open(
                str(poison_path),
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                0o600,
            )
            try:
                with os.fdopen(fd, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            try:
                os.chmod(poison_path, 0o600)
            except OSError:
                pass
        except Exception as exc:
            logger.warning("Could not write poison-pill envelope: %s", exc)
        self._last_error = "envelope_too_large"
        self._notify_listeners()

    def _replay_jsonl(self) -> None:
        """Replay the persisted JSONL queue into _pending on bootstrap.

        Always unlinks the queue file after a replay attempt so a single
        malformed line cannot cause unbounded plaintext accumulation.
        """
        if not self._queue_path.exists():
            return
        replayed = 0
        try:
            try:
                with open(self._queue_path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            data = json.loads(line)
                            env = SyncEnvelope(
                                instance_id=data["instance_id"],
                                module=data["module"],
                                probed_at=data["probed_at"],
                                ttl_seconds=data.get("ttl_seconds", 86400),
                                truncated=data.get("truncated", False),
                                partial=data.get("partial", False),
                                sudo_used=data.get("sudo_used", False),
                                memory_disabled=data.get("memory_disabled", False),
                                safe_metrics=data.get("safe_metrics"),
                                plaintext_payload=data.get("plaintext_payload", {}),
                                outbox_stamp=(
                                    data["outbox_stamp"]
                                    if isinstance(data.get("outbox_stamp"), str) else None
                                ),
                            )
                            if len(self._pending) < _QUEUE_CAP:
                                self._pending.append(env)
                                replayed += 1
                        except Exception as exc:
                            logger.warning(
                                "JSONL replay: skipping malformed line: %s", exc
                            )
            finally:
                # Always unlink the persisted queue — leaving it around after a
                # malformed read keeps plaintext on disk indefinitely.
                try:
                    self._queue_path.unlink(missing_ok=True)
                except OSError as exc:
                    logger.warning("JSONL replay: could not unlink queue: %s", exc)
            if replayed:
                logger.info("Replayed %d envelopes from JSONL queue", replayed)
        except Exception as exc:
            logger.warning("JSONL replay failed: %s", exc)


def _redacted_notes(text: str) -> str:
    """*text* with secrets redacted (a copy; the notes on disk are unchanged)."""
    from servonaut.services.memory.redaction import default_redactor

    return default_redactor(text) if isinstance(text, str) else text


def _redacted_finding(record: Any) -> Any:
    """*record* with its title and body redacted, whole (a copy; the record is unchanged)."""
    if not isinstance(record, dict):
        return record
    from servonaut.services.memory.redaction import default_redactor

    shown = dict(record)
    for key in ("title", "body"):
        if isinstance(shown.get(key), str):
            shown[key] = default_redactor(shown[key])
    if isinstance(shown.get("tags"), list):
        shown["tags"] = [default_redactor(t) if isinstance(t, str) else t for t in shown["tags"]]
    return shown
