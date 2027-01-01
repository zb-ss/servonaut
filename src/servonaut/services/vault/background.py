"""Verified polling for headless and interactive vault sessions."""
from __future__ import annotations

import asyncio
import inspect
import logging
import uuid
from collections.abc import Callable
from typing import Any, Optional

from .crypto import VaultCryptoError
from .identity_store import IdentityStoreError
from .team_vault_client import VaultNoAccessError, VaultRotationBlockedError

logger = logging.getLogger(__name__)

# Vault ids already reported, so a poll loop reports a blocked rotation once.
_LOGGED_BLOCKED_ROTATIONS: set[str | None] = set()


def log_blocked_rotation(vault_id: str | None) -> None:
    """Log a refused key rotation once per vault; nobody is at a prompt to read it.

    The message is fixed: the refusal text can name a teammate and a vault item.
    """
    if vault_id in _LOGGED_BLOCKED_ROTATIONS:
        return
    _LOGGED_BLOCKED_ROTATIONS.add(vault_id)
    command = "" if vault_id is None else f"; run `servonaut vault rotate --vault {vault_id}`"
    logger.warning(
        "Key rotation did not run for vault %s: it needs somebody to answer a question or to fix something first%s.",
        vault_id, command)


# Vault ids already reported as waiting for an identity approval (T9: ids only).
_LOGGED_BLOCKED_VAULTS: set[str] = set()
_LOGGED_CLOSED_VAULTS: set[str] = set()
_LOGGED_NO_ACCESS: set[str] = set()


def _is_canonical_uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def log_blocked_vault(vault_id: Any, *, unfinished: bool = False) -> None:
    """Log once per vault that it needs an identity approval; the text names no member, item or number."""
    # The id comes from an unverified response: only a canonical UUID is logged or remembered
    # by itself; anything else shares one fixed placeholder, so the set stays small.
    label = vault_id if _is_canonical_uuid(vault_id) else "a vault"
    if label in _LOGGED_BLOCKED_VAULTS:
        return
    _LOGGED_BLOCKED_VAULTS.add(label)
    if unfinished:
        logger.warning("Vault %s is not finished recovering.", label)
        return
    logger.warning("Vault %s cannot be opened on this computer until a vault identity is approved.", label)


def log_no_access(vault_id: Any) -> None:
    """Log once per vault that this computer can't open it; the text names no member or vault name."""
    label = vault_id if _is_canonical_uuid(vault_id) else "a vault"
    if label in _LOGGED_NO_ACCESS:
        return
    _LOGGED_NO_ACCESS.add(label)
    logger.warning(
        "Vault %s can't be opened on this computer: it holds no key for it. "
        "`servonaut vault status` says how to get access.", label)


def log_closed_vault(vault_id: str, reason: str) -> None:
    """Say once per personal vault why it cannot be opened; *reason* is fixed text."""
    if vault_id in _LOGGED_CLOSED_VAULTS or not _is_canonical_uuid(vault_id):
        return
    _LOGGED_CLOSED_VAULTS.add(vault_id)
    logger.warning("%s", reason)


def log_blocked_vaults(results: Any) -> None:
    """Log the closed vaults a ``process_grants`` result list reports."""
    if not isinstance(results, list):
        return
    for run in results:
        if isinstance(run, dict) and run.get("vault_blocked") is True:
            vault = run.get("vault")
            vault_id = vault.get("vault_id") if isinstance(vault, dict) else None
            log_blocked_vault(None if vault_id is None else str(vault_id))


# (vault id, kind) already reported, so a poll loop reports one failure once.
_LOGGED_FAILED_VAULTS: set[tuple[str, str]] = set()


def log_failed_vaults(results: Any) -> None:
    """Log the vaults a run could not process; a vault that succeeds again is reported anew."""
    if not isinstance(results, list):
        return
    for run in results:
        if not isinstance(run, dict):
            continue
        vault = run.get("vault")
        vault_id = vault.get("vault_id") if isinstance(vault, dict) else None
        label = str(vault_id) if _is_canonical_uuid(vault_id) else "a vault"
        failure = run.get("vault_failed")
        if not isinstance(failure, dict):
            _LOGGED_FAILED_VAULTS.difference_update({seen for seen in _LOGGED_FAILED_VAULTS if seen[0] == label})
            continue
        if failure.get("kind") == VaultNoAccessError.__name__:
            log_no_access(vault_id)
            continue
        key = (label, str(failure.get("kind")))
        if key not in _LOGGED_FAILED_VAULTS:
            _LOGGED_FAILED_VAULTS.add(key)
            logger.warning("Vault %s was not processed (%s); the next run tries it again.", *key)


def log_blocked_rotations(results: Any) -> None:
    """Log the blocked rotations a ``process_grants`` result list reports."""
    if not isinstance(results, list):
        return
    for run in results:
        if isinstance(run, dict) and run.get("rotation_blocked"):
            vault = run.get("vault")
            vault_id = vault.get("vault_id") if isinstance(vault, dict) else None
            log_blocked_rotation(None if vault_id is None else str(vault_id))


def unlock_vault_for_startup(service) -> bool:
    """Keep unrelated services available while custody remains fail closed."""
    try:
        return service.unlock_existing_identity()
    except (IdentityStoreError, VaultCryptoError) as exc:
        logger.warning("Vault startup needs attention: %s", type(exc).__name__)
        return False


async def poll_vault(
    service, *, discovered: bool = False, on_results: Optional[Callable[[list[Any]], Any]] = None,
) -> None:
    """Refresh access without treating event hints as authorization.

    *on_results* receives each run's grant results, so an app can say who
    was given access.
    """
    if not discovered and not await service.discover():
        return
    while True:
        try:
            if service.unlock_existing_identity():
                results = await service.process_grants(interactive=False)
                log_blocked_rotations(results)
                log_blocked_vaults(results)
                log_failed_vaults(results)
                if on_results is not None:
                    reported = on_results(results)
                    if inspect.isawaitable(reported):
                        await reported
        except VaultRotationBlockedError as exc:
            log_blocked_rotation(exc.vault_id)
        except Exception as exc:
            # Never auto-grant from a failed custody or integrity check. Keep
            # listening so signed REST can recover from a transient refusal.
            logger.warning("Vault polling needs attention: %s", type(exc).__name__)
        await asyncio.sleep(service.poll_interval_seconds)


async def check_own_keys(service: Any, *, after_command: bool = False) -> Any:
    """The optional comparison of our published keys at a start; ``None`` if it could not run."""
    check = getattr(service, "check_own_keys", None)
    if check is None:
        return None
    try:
        return await (check(after_command=True) if after_command else check())
    except Exception as exc:  # never a reason for a start or a command to fail
        logger.debug("Own vault keys were not checked: %s", type(exc).__name__)
        return None


async def run_relay_with_vault(listener, service=None) -> None:
    """Own polling cancellation and all agent leases for a relay lifetime."""
    polling = asyncio.create_task(poll_vault(service)) if service is not None else None
    checking = asyncio.create_task(check_own_keys(service))
    try:
        await listener.run()
    finally:
        checking.cancel()
        await asyncio.gather(checking, return_exceptions=True)
        if polling is not None:
            polling.cancel()
            await asyncio.gather(polling, return_exceptions=True)
        if service is not None:
            service.close()
