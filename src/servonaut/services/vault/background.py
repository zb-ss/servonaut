"""Verified polling for headless and interactive vault sessions."""
from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import Callable
from typing import Any, Optional

from .crypto import VaultCryptoError
from .identity_store import IdentityStoreError
from .team_vault_client import VaultRotationBlockedError

logger = logging.getLogger(__name__)

# Vault ids already reported, so a poll loop reports a blocked rotation once.
_LOGGED_BLOCKED_ROTATIONS: set[str | None] = set()


def log_blocked_rotation(vault_id: str | None) -> None:
    """Log a refused key rotation once per vault; nobody is at a prompt to read it.

    The message is fixed: the refusal text names a teammate and a vault item.
    """
    if vault_id in _LOGGED_BLOCKED_ROTATIONS:
        return
    _LOGGED_BLOCKED_ROTATIONS.add(vault_id)
    logger.warning("Key rotation did not run for vault %s: an item signer's changed identity is not approved.", vault_id)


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


async def run_relay_with_vault(listener, service=None) -> None:
    """Own polling cancellation and all agent leases for a relay lifetime."""
    polling = asyncio.create_task(poll_vault(service)) if service is not None else None
    try:
        await listener.run()
    finally:
        if polling is not None:
            polling.cancel()
            await asyncio.gather(polling, return_exceptions=True)
        if service is not None:
            service.close()
