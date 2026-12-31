"""Our own keys first: what is settled before a new vault is made."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from . import newer_grants
from .chain import VaultRefused
from .own_keys import OwnKeysState

if TYPE_CHECKING:
    from .team_vault_client import TeamVaultClient

logger = logging.getLogger(__name__)


async def keys_first(client: TeamVaultClient, identity: Any) -> bool:
    """Publish and check our keys once; whether the new vault may be made in the newer format.

    With the newer format switched off nothing is asked.  Keys that could not be
    published leave the vault to the first format; an identity that is itself
    wrong stops the creation.

    Raises:
        VaultRefused: the service shows other keys or another identity than the
            one here, or this identity is exposed.
    """
    own_keys = client.own_keys
    if own_keys is None or not client._switch.ready:
        return True
    result = await own_keys.check()
    if result.state is OwnKeysState.ALARM:
        raise result.alarm
    if result.state is OwnKeysState.NOT_THIS_IDENTITY:
        raise VaultRefused("not_this_identity")
    if newer_grants.is_exposed(client, identity):
        raise VaultRefused("identity_exposed")
    if result.state in {OwnKeysState.NOT_PUBLISHED, OwnKeysState.UNAVAILABLE}:
        logger.info("Own vault keys are not published; the new vault is made in the first format")
    return result.state is OwnKeysState.PUBLISHED
