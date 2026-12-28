"""Shared team memory for processes that have no app to unlock Memory Sync.

The standalone MCP server (and the relay's tool executor) can read the memory
a team shares only with an unlocked Memory Sync key, and nothing here may
change state the way the app's unlock does: no key is enrolled, no setting,
config value, keychain entry or cache is written. The one upload is the
user's own findings, saved through the MCP tool
(:meth:`HeadlessSharedMemory.upload_saved_findings`); nothing else is. That
upload never registers a server, never seals keys for team members and never
writes a key pin: those stay with the app, and a finding that needs them
waits in the findings outbox for it.

So the only unlocks offered are the ones the user already granted. A key
kept in the vault is read through a read-only
:class:`~servonaut.services.memory.key_custody.MemoryKeyCustody` once the
vault is unlocked on this device. Otherwise the app unlocked Memory Sync with
"Keep unlocked for 30 days" (the ``sync_remember_device`` setting, "Remember
on this device" in code), which keeps the passphrase in the OS keychain for a
limited time; this module reads that passphrase and opens the local keypair
cache with it, and otherwise leaves Memory Sync locked.

Building the services does no network call and no key derivation; the unlock
runs on the first read that needs it.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import threading
import time
from enum import Enum
from typing import Any, Callable, Optional, Tuple

from servonaut.services.memory import passphrase_store
from servonaut.services.memory import sync_service as _sync_module
from servonaut.services.memory.remembered_passphrase import remember_passphrase_expired
from servonaut.services.vault import platform_support
from servonaut.services.memory.sync_service import (
    LocalUnlock, MemorySyncService, VaultUnlock,
)

logger = logging.getLogger(__name__)

_FEATURE = "memory_sync"

_LABEL = "\u201cKeep unlocked for 30 days\u201d"


class FindingsUpload(str, Enum):
    """What became of findings saved in a process without an app."""

    #: Uploaded to Memory Sync.
    UPLOADED = "uploaded"
    #: Memory Sync is locked here: kept on this computer, uploaded later.
    LOCKED = "locked"
    #: The upload did not go through: kept, retried at the next drain.
    FAILED = "failed"
    #: Not uploaded here (the service needs the app first, or refused it):
    #: kept on this computer for the app.
    KEPT = "kept"
    #: Not uploaded at all: findings sync is off, or memory is off for the server.
    OFF = "off"


#: Why a finding was not uploaded, by outcome: fixed texts, never the service's.
_NOT_UPLOADED = {
    "findings_sync_off": (FindingsUpload.OFF, "findings sync is off (memory.findings_sync_enabled)"),
    "memory_off": (FindingsUpload.OFF, "memory is off for this server"),
    "unknown_instance": (FindingsUpload.KEPT, "the server is not registered with Memory Sync yet"),
    "memory_disabled": (FindingsUpload.KEPT, "memory is off for this server at the service"),
    "too_large": (FindingsUpload.KEPT, "the findings are too large to upload"),
    "quota_exceeded": (FindingsUpload.FAILED, "the Memory Sync quota is used up"),
    "no_active_keypair": (FindingsUpload.KEPT, "the service holds no Memory Sync key for you"),
}
_NOT_QUEUED = "it could not be queued for upload"
_REFUSED = (FindingsUpload.KEPT, "the service did not accept it")
_ERROR_TEXT = {
    "rate_limited": "the service asked to slow down",
}
_GENERIC_ERROR = "the service could not be reached or answered with an error"


def _error_text(code: Optional[str]) -> str:
    """A fixed reason for the sync service's error *code* (never its message)."""
    if code in _ERROR_TEXT:
        return _ERROR_TEXT[code]
    if code in _NOT_UPLOADED:
        return _NOT_UPLOADED[code][1]
    return _GENERIC_ERROR


#: Where findings saved while Memory Sync is locked go (one line per reason).
_UPLOAD_LOCKED = {
    "not_set_up": "Memory Sync is not set up on this computer.",
    "not_kept": (
        f"Memory Sync is locked here: unlock it in the Servonaut app and choose {_LABEL}, "
        "or keep the Memory Sync key in your vault."
    ),
    "no_keychain": "Memory Sync cannot be unlocked here: no OS keychain is available.",
    "unlock_failed": "Memory Sync could not be unlocked here; unlock it again in the Servonaut app.",
    "vault_locked": "The Memory Sync key is in your vault, which is locked on this computer.",
    "vault_key_missing": "The Memory Sync key is not in your vault.",
    "vault_unopenable": "Your personal vault cannot be opened with your vault identity.",
    "vault_needs_update": (
        "Your personal vault uses the new vault format, so Memory Sync cannot read its key "
        "on this computer. Update Servonaut."
    ),
    "locked_in_app": "Memory Sync is locked.",
}


def upload_locked_text(reason: "LockReason") -> str:
    """Why findings stayed on this computer, and that they are uploaded later."""
    key = getattr(reason, "value", str(reason))
    why = _UPLOAD_LOCKED.get(key, "Memory Sync is locked here.")
    if platform_support.vault_unsupported():
        why = {
            "vault_locked": platform_support.VAULT_UNSUPPORTED_MESSAGE,
            "not_kept": f"Memory Sync is locked here: unlock it in the Servonaut app and choose {_LABEL}.",
        }.get(key, why)
    return (
        f"Saved on this computer only for now. {why} The finding is uploaded the "
        "next time Memory Sync is unlocked, here or in the Servonaut app."
    )


class LockReason(str, Enum):
    """Why Memory Sync is locked in this process."""

    NOT_SET_UP = "not_set_up"
    NOT_KEPT = "not_kept"
    NO_KEYCHAIN = "no_keychain"
    UNLOCK_FAILED = "unlock_failed"
    VAULT_LOCKED = "vault_locked"
    #: The vault is open here but holds no Memory Sync key.
    VAULT_KEY_MISSING = "vault_key_missing"
    #: The key is in a personal vault this computer's identity cannot open.
    VAULT_UNOPENABLE = "vault_unopenable"
    #: The key is in a personal vault of a format this version does not open.
    VAULT_NEEDS_UPDATE = "vault_needs_update"
    #: The app holds the key and is locked; this process cannot unlock it.
    LOCKED_IN_APP = "locked_in_app"


#: What the hints call the process that reads, unless the caller names another.
DEFAULT_SURFACE = "Servonaut's MCP server"

# ``{surface}`` stands mid-sentence, ``{Surface}`` at the start of one and
# ``{again}`` is the short second mention.
_HINTS = {
    LockReason.NOT_SET_UP: (
        "This server is shared through a team. To read the memory the team "
        f"shares, set up Memory Sync in the Servonaut app and choose {_LABEL}. "
        "{Surface} then reads it without a restart."
    ),
    LockReason.NOT_KEPT: (
        "This server is shared through a team, and Memory Sync is locked for "
        "{surface}. Unlock Memory Sync in the Servonaut app and "
        f"choose {_LABEL}; {{again}} then reads it without a restart."
    ),
    LockReason.NO_KEYCHAIN: (
        "This server is shared through a team, but {surface} "
        "cannot unlock Memory Sync on this computer because no OS keychain is "
        "available. Read the shared memory in the Servonaut app."
    ),
    LockReason.UNLOCK_FAILED: (
        "This server is shared through a team, and {surface} "
        "could not unlock Memory Sync. Unlock it again in the Servonaut app "
        f"and choose {_LABEL}."
    ),
    LockReason.VAULT_LOCKED: (
        "This server is shared through a team, and the Memory Sync key is "
        "kept in your vault. Unlock your vault or add this device to it so "
        "{surface} can read the shared memory, or set "
        "SERVONAUT_VAULT_DEVICE_KEY on a computer without a keychain."
    ),
    LockReason.VAULT_KEY_MISSING: (
        "This server is shared through a team, but the Memory Sync key is not in "
        "your vault, so {surface} cannot read the shared memory. Open Memory Sync "
        "in the Servonaut app and choose Try again."
    ),
    LockReason.VAULT_UNOPENABLE: (
        "This server is shared through a team, but your personal vault, which "
        "holds the Memory Sync key, cannot be opened with your vault identity, "
        "so {surface} cannot read the shared memory. Open the Vault screen "
        "in the Servonaut app to see what you can do."
    ),
    LockReason.VAULT_NEEDS_UPDATE: (
        "This server is shared through a team, but your personal vault, which "
        "holds the Memory Sync key, uses the new vault format, so {surface} "
        "cannot read the shared memory. Update Servonaut."
    ),
    LockReason.LOCKED_IN_APP: (
        "Memory Sync is locked. Unlock it under Memory Sync to include what "
        "your team shares."
    ),
}

#: Reader not wired: signed out, or a plan without Memory Sync.
NOT_WIRED_HINT = (
    "This server is shared through a team. Reading the memory a team shares "
    "needs you signed in to Servonaut on a plan that includes Memory Sync."
)


def locked_hint(reason: LockReason, surface: str = DEFAULT_SURFACE) -> str:
    """The hint for a shared server whose memory cannot be read.

    Args:
        reason: Why Memory Sync is locked.
        surface: What is reading, named in the hint (the MCP server unless
            the caller is the CLI or another process).
    """
    if reason is LockReason.VAULT_LOCKED and platform_support.vault_unsupported():
        return f"This server is shared through a team. {platform_support.VAULT_UNSUPPORTED_MESSAGE}"
    capitalised = surface[:1].upper() + surface[1:]
    again = "the MCP server" if surface == DEFAULT_SURFACE else surface
    return _HINTS[reason].format(surface=surface, Surface=capitalised, again=again)


class HeadlessSharedMemory:
    """A shared-memory reader plus the read-only unlock it needs.

    Attributes:
        reader: The :class:`SharedMemoryReader` to bind to the tools.
    """

    def __init__(
        self,
        reader: Any,
        sync_service: Any,
        config_manager: Any,
        clock: Callable[[], float] = time.monotonic,
        vault_is_unlocked: Optional[Callable[[], bool]] = None,
    ) -> None:
        self.reader = reader
        # Whether the vault that holds the key is still open (None: not known).
        self._vault_is_unlocked = vault_is_unlocked
        self._sync = sync_service
        self._config_manager = config_manager
        self._clock = clock
        # A vault attempt that did not unlock is not repeated until then, so a
        # tool that asks on every read does not hit the service each time.
        self._vault_retry_at: float = 0.0
        self._vault_outcome: Optional[VaultUnlock] = None
        # A digest, never the passphrase: it only recognises one that already
        # failed, so the slow key derivation is not repeated for it.
        self._failed_digest: Optional[str] = None
        self._lock: Optional[asyncio.Lock] = None

    @property
    def is_unlocked(self) -> bool:
        return bool(self._sync.is_configured)

    async def ensure_unlocked(self) -> bool:
        """``True`` when Memory Sync is unlocked in this process."""
        return await self.check_lock() is None

    async def check_lock(self) -> Optional[LockReason]:
        """``None`` when unlocked, else why it is locked. Never raises.

        Cheap while locked and not kept unlocked, so the tools may call it on
        every read: unlocking in the app is then picked up without a restart.
        The reason is returned, not stored, so concurrent calls cannot mix
        their answers up.
        """
        if self.is_unlocked:
            return None
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            if self.is_unlocked:
                return None
            try:
                reason = await self._unlock_from_vault()
                if reason is not _NO_VAULT_ANSWER:
                    return reason
                return await self._unlock_from_remembered_passphrase()
            except Exception as exc:  # noqa: BLE001 - a fallback must never fail a tool
                logger.debug("Shared memory unlock skipped (%s)", type(exc).__name__)
                return LockReason.UNLOCK_FAILED

    async def _unlock_from_vault(self) -> Any:
        """``None`` when unlocked, ``VAULT_LOCKED`` when the vault holds the key
        but cannot give it up, else ``_NO_VAULT_ANSWER`` (try the passphrase path).
        """
        if self._clock() < self._vault_retry_at:
            outcome = self._vault_outcome
        else:
            outcome = await self._sync.unlock_from_vault()
            self._vault_outcome = outcome
            if outcome is not VaultUnlock.OK:
                wait = self._config_manager.get().memory.vault_key_recheck_wait()
                self._vault_retry_at = self._clock() + wait
        if outcome is VaultUnlock.OK:
            return None if self.is_unlocked else _NO_VAULT_ANSWER
        problem = getattr(self._sync, "unlock_problem", None)
        if outcome is VaultUnlock.VAULT_LOCKED:
            # The vault is open: asking to unlock it would lead nowhere.
            if getattr(problem, "reason", None) in ("vault_key_missing", "vault_key_unchecked"):
                return LockReason.VAULT_KEY_MISSING
            return LockReason.VAULT_LOCKED
        if outcome is VaultUnlock.UNAVAILABLE and str(problem) == "personal_vault_unopenable":
            return LockReason.VAULT_UNOPENABLE
        if outcome is VaultUnlock.UNAVAILABLE and str(problem) == "personal_vault_needs_update":
            return LockReason.VAULT_NEEDS_UPDATE
        return _NO_VAULT_ANSWER

    async def _unlock_from_remembered_passphrase(self) -> Optional[LockReason]:
        if not self._sync.is_enrolled_locally():
            return LockReason.NOT_SET_UP
        # The file, not the copy loaded at start: the app may have saved the
        # setting since this process began.
        remembered, expires_at = self._config_manager.read_saved_memory_remember()
        if not remembered or remember_passphrase_expired(expires_at):
            return LockReason.NOT_KEPT
        if not await _in_daemon_thread(passphrase_store.keyring_available):
            return LockReason.NO_KEYCHAIN
        passphrase = await _in_daemon_thread(self._stored_passphrase)
        if passphrase is None:
            return LockReason.NOT_KEPT
        digest = hashlib.sha256(passphrase.encode("utf-8")).hexdigest()
        if digest == self._failed_digest:
            return LockReason.UNLOCK_FAILED
        outcome = await self._sync.unlock_local(passphrase)
        if outcome is LocalUnlock.NO_CACHE:
            return LockReason.NOT_SET_UP
        if outcome is LocalUnlock.BAD_PASSPHRASE:
            self._failed_digest = digest
        return None if self._sync.is_configured else LockReason.UNLOCK_FAILED

    async def upload_saved_findings(
        self, memory_service: Any, instance_id: str, *, timeout: float,
        stamp: Optional[str] = None,
    ) -> Tuple[FindingsUpload, str]:
        """Upload the findings saved on this computer, *instance_id*'s included.

        Uses only the unlock the user already granted (see :meth:`check_lock`):
        never prompts, never enrols. The unlock and the upload together wait
        at most *timeout* seconds. Returns ``(outcome, detail)``; ``detail``
        is a fixed plain-text reason, never the service's own words.
        ``UPLOADED`` only when the service accepted *instance_id*'s findings;
        whatever is not uploaded stays in the findings outbox. *stamp* is the
        outbox stamp the save was noted under; without one the save was not
        queued, and nothing is reported as uploaded.
        """
        if stamp is None:
            return FindingsUpload.KEPT, _NOT_QUEUED
        if timeout <= 0:
            return FindingsUpload.KEPT, "uploads here are switched off (the upload timeout is 0)"
        try:
            return await asyncio.wait_for(
                self._upload(memory_service, instance_id, stamp), timeout,
            )
        except asyncio.TimeoutError:
            return FindingsUpload.FAILED, "it did not finish in time"
        except Exception as exc:  # noqa: BLE001 - a saved finding must never fail the tool
            logger.warning("Saved findings not uploaded (%s)", type(exc).__name__)
            return FindingsUpload.FAILED, _GENERIC_ERROR

    def _grant_lapsed(self) -> bool:
        """Whether the user's permission for the unlock this process holds is gone.

        A key opened with the remembered passphrase needs the setting still
        saved and unexpired; a key from the vault needs the vault still open.
        """
        try:
            if self._sync.key_source == "passphrase":
                remembered, expires_at = self._config_manager.read_saved_memory_remember()
                return not remembered or remember_passphrase_expired(expires_at)
            if self._vault_is_unlocked is not None:
                # This process's own view of the vault: a vault locked by
                # another process is not noticed until the key is asked for.
                return not self._vault_is_unlocked()
        except Exception as exc:  # noqa: BLE001 - unsure: not granted
            logger.debug("Unlock grant not re-checked (%s)", type(exc).__name__)
            return True
        return False

    async def _upload(
        self, memory_service: Any, instance_id: str, own_stamp: str,
    ) -> Tuple[FindingsUpload, str]:
        # A long-running process holds the key in memory: upload only while the
        # grant it was unlocked with still stands.
        if self.is_unlocked and self._grant_lapsed():
            self._sync.lock()
        reason = await self.check_lock()
        if reason is not None:
            return FindingsUpload.LOCKED, upload_locked_text(reason)
        self._sync.set_memory_service(memory_service)
        self._sync.resume_for_this_run()
        outbox = memory_service.findings_outbox()
        for _ in range(_MAX_DRAINS):
            held = await asyncio.to_thread(outbox.entries_or_none)
            if held is None:
                return FindingsUpload.FAILED, "it is still waiting to be uploaded"
            stamp = held.get(instance_id, {}).get("stamp")
            await self._sync.drain_now()
            result = self._sync.findings_result(instance_id)
            if result is not None and stamp is not None and result[0] == stamp:
                if result[1] == "accepted":
                    return FindingsUpload.UPLOADED, (
                        "teammates can read it once the Servonaut app has synced"
                        if self._sync.wraps_left_for_app else ""
                    )
                return _NOT_UPLOADED.get(result[1], _REFUSED)
            status = self._sync.status
            if status.last_error or status.halted_reason:
                return FindingsUpload.FAILED, _error_text(status.halted_reason or status.last_error)
            if stamp is None:
                if self._sync._memory_off(self._sync._memory_settings(), instance_id, ""):
                    return FindingsUpload.OFF, "memory is off for this server"
                # This save was noted under *own_stamp*, so the entry was there:
                # another process took it off, which happens only when the
                # service accepted a read made after this save.
                return FindingsUpload.UPLOADED, "by another Servonaut process on this computer"
        return FindingsUpload.FAILED, "it is still waiting to be uploaded"

    @staticmethod
    def _stored_passphrase() -> Optional[str]:
        if not passphrase_store.keyring_available():
            return None
        return passphrase_store.get_passphrase() or None


#: Sentinel: the vault gave no answer, so the passphrase path decides.
_NO_VAULT_ANSWER = object()

#: Batches one upload of saved findings may send (each holds many envelopes).
_MAX_DRAINS = 5


async def _in_daemon_thread(func: Callable[[], Any]) -> Any:
    """Run the blocking *func* in a daemon thread and await its result.

    A keychain call can hang (a locked or unresponsive secret service). A
    worker of ``asyncio.to_thread`` is joined when ``asyncio.run`` ends, so
    a caller that stopped waiting (a timeout) would still be held up at exit
    by the hung call; a daemon thread is simply left behind.
    """
    loop = asyncio.get_running_loop()
    future: "asyncio.Future[Any]" = loop.create_future()

    def deliver(setter: Callable[[Any], None], value: Any) -> None:
        if not future.done():
            setter(value)

    def run() -> None:
        try:
            result = func()
            args: Tuple[Callable[[Any], None], Any] = (future.set_result, result)
        except Exception as failure:  # noqa: BLE001 - handed to the awaiting caller
            # ``failure`` is unbound when this block ends, so it travels as an
            # argument, not as a variable of a callback that runs later.
            args = (future.set_exception, failure)
        try:
            loop.call_soon_threadsafe(deliver, *args)
        except RuntimeError:
            pass  # the loop has ended: nobody is waiting any more

    threading.Thread(target=run, name="memory-keychain-read", daemon=True).start()
    return await future


async def _no_passphrase(mode: str = "unlock") -> str:
    """The retrieval service's passphrase source: this process never asks."""
    raise RuntimeError(
        "Memory Sync is locked here; unlock it in the Servonaut app."
    )


def build_read_only_key_custody(
    api_client: Any,
    auth_service: Any,
    rate_limiter: Any,
    config_manager: Any,
    vault_runtime: Any = None,
) -> Any:
    """A ``MemoryKeyCustody(writable=False)`` for a process that must not write.

    It reads the key from *vault_runtime* once that is unlocked (the vault is
    asked lazily, so a vault that unlocks later is picked up) and never
    writes the marker, enrols or cleans up.
    """
    from servonaut.services.memory.key_custody import DEFAULT_MARKER_PATH, MemoryKeyCustody
    from servonaut.services.vault.errors import NO_LOCAL_IDENTITY, VaultUserError

    def app_keys() -> Any:
        if vault_runtime is None or not vault_runtime.is_unlocked:
            return None
        return vault_runtime.app_keys

    def signer() -> Any:
        if vault_runtime is None:
            raise VaultUserError(NO_LOCAL_IDENTITY)
        return vault_runtime.device_signer()

    return MemoryKeyCustody(
        api_client,
        auth_service,
        rate_limiter,
        app_keys,
        signer,
        DEFAULT_MARKER_PATH,
        False,
        memory_config_provider=lambda: config_manager.get().memory,
        key_cache_path=_sync_module._KEY_CACHE_PATH,
    )


def memory_sync_available(auth_service: Any) -> bool:
    """Whether the user is signed in on a plan that includes Memory Sync.

    The gate every shared-memory reader passes before anything is built.
    """
    return bool(
        auth_service is not None
        and auth_service.is_authenticated
        and auth_service.has_feature(_FEATURE)
    )


def build_headless_shared_memory(
    config_manager: Any, auth_service: Any, api_client: Any, vault_runtime: Any = None,
) -> Optional[HeadlessSharedMemory]:
    """The shared-memory reader for a process without an app, or ``None``.

    ``None`` when the user is not signed in or the plan has no Memory Sync,
    the same gate the app puts on its own unlock. Does no network call and
    no key derivation; ``memory_service`` is deliberately not given a sync
    service, so probes are never uploaded from this process: only findings
    saved through the MCP tool are (:meth:`HeadlessSharedMemory.upload_saved_findings`).
    """
    if api_client is None or not memory_sync_available(auth_service):
        return None

    import servonaut.services.memory.crypto as memory_crypto
    from servonaut.services.memory.rate_limiter import RateLimiter
    from servonaut.services.memory.retrieval_service import MemoryRetrievalService
    from servonaut.services.memory.shared_view import SharedMemoryReader
    from servonaut.services.memory.team_service import TeamMemoryService
    from servonaut.services.memory.team_wraps import default_pin_store

    def memory_settings() -> Any:
        return config_manager.get().memory

    rate_limiter = RateLimiter(keys_me_per_hour=memory_settings().keys_me_wait())
    sync = MemorySyncService(
        api_client=api_client,
        crypto=memory_crypto,
        memory_service=None,
        config_manager=config_manager,
        auth_service=auth_service,
        rate_limiter=rate_limiter,
    )
    # Its only uploads are the user's saved findings, which wait in the
    # findings outbox: the app's queue file is not written.
    sync.restrict_to_findings_uploads()
    # The opt-outs, the findings gate and the redaction switch as saved now:
    # the app may have changed them since this process started.
    sync.use_memory_settings(config_manager.read_saved_memory)
    sync.set_key_custody(build_read_only_key_custody(
        api_client, auth_service, rate_limiter, config_manager, vault_runtime,
    ))
    retrieval = MemoryRetrievalService(
        api_client=api_client,
        crypto=memory_crypto,
        passphrase_provider=_no_passphrase,
        rate_limiter=rate_limiter,
        key_material_provider=sync.get_key_material,
        user_id_provider=auth_service.fetch_user_id,
    )

    def _hand_key_to_retrieval() -> None:
        material = sync.get_key_material()
        if material is None:
            return
        retrieval.set_key_material(material)
        retrieval.clear_cache()

    sync.set_key_material_listener(_hand_key_to_retrieval)
    team_service = TeamMemoryService(
        api_client=api_client,
        auth_service=auth_service,
        crypto=memory_crypto,
        key_store_provider=sync.get_key_material,
        retrieval_service=retrieval,
        cache_ttl_provider=lambda: memory_settings().team_memory_cache_seconds,
        pin_store_provider=lambda: default_pin_store(
            lock_wait=memory_settings().record_lock_wait
        ),
        future_skew_provider=lambda: memory_settings().team_memory_future_skew_seconds,
    )
    reader = SharedMemoryReader(
        team_service,
        lambda: memory_settings().team_memory_cache_seconds,
        teams_provider=auth_service.list_teams_or_none,
    )
    return HeadlessSharedMemory(
        reader, sync, config_manager,
        vault_is_unlocked=(
            (lambda: bool(vault_runtime.is_unlocked)) if vault_runtime is not None else None
        ),
    )
