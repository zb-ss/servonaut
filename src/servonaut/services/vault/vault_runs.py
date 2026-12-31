"""What a run over several vaults does when one of them fails."""
from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any

from servonaut.services.api_client import APIError, DeviceSignatureExpiredError, SignInEndedError
from servonaut.services.retry_after import is_rate_limited
from servonaut.utils.endpoints import EndpointOverrideError

from .display import RECOVERY_KEY_ONLY
from .errors import (
    NO_ANSWER, VaultUserError, is_transport_failure, is_unverified_data, loggable_failure, vault_failure_reason,
)
from .grant_processor import describe_run
from .identity_client import IdentityProtocolError
from .identity_store import IdentityStoreError
from .local_state import LocalStateError
from .onboarding import escrow_recover_command
from .start_over import ESCROW, team_state, vault_state
from .state_lock import StateLockError
from .team_vault_client import VaultIdentityMissingError, VaultNoAccessError

# Failures of this sign-in, this computer or its settings: no vault could succeed.
_EVERY_VAULT_ERRORS = (
    SignInEndedError, DeviceSignatureExpiredError, IdentityStoreError, IdentityProtocolError,
    VaultIdentityMissingError, LocalStateError, StateLockError, EndpointOverrideError,
)
_EVERY_VAULT_CODES = frozenset({"device_not_active", "identity_compromised"})


def stops_every_vault(exc: Exception) -> bool:
    """Whether *exc* ends the whole run rather than one vault's part of it."""
    if isinstance(exc, _EVERY_VAULT_ERRORS):
        return True
    return isinstance(exc, APIError) and (exc.status == 401 or exc.code in _EVERY_VAULT_CODES)


def _got_no_answer(exc: Exception) -> bool:
    return (
        isinstance(exc, (ConnectionError, asyncio.TimeoutError)) or type(exc) is TimeoutError
        or is_transport_failure(exc)
    )


def ends_the_requests(exc: Exception) -> bool:
    """Whether the vaults after this one are left for the next run.

    Asking them too would only wait out the same time limit or read limit.
    """
    return is_rate_limited(exc) or _got_no_answer(exc)


def failed_run(vault: Mapping[str, Any], exc: Exception) -> dict[str, Any]:
    """The run entry of a vault that failed and is tried again in the next run.

    ``reason`` is filled only with text written for users, and ``retry_helps``
    is False when only something else than another run can clear it.
    """
    run = describe_run({"accepted": [], "skipped": [], "pending_confirmation": []}, vault)
    # The roster was not worked through, so nothing is said about where members stand.
    run["access_counts"] = {}
    run["vault_blocked"] = False
    run["grants_processed"] = False
    not_verified = is_unverified_data(exc)
    if isinstance(exc, (APIError, VaultUserError)) or not_verified:
        reason = vault_failure_reason(exc)
    else:
        reason = NO_ANSWER if _got_no_answer(exc) else ""
    run["vault_failed"] = {"kind": loggable_failure(exc), "reason": reason, "retry_helps": not not_verified}
    if isinstance(exc, VaultNoAccessError):  # the reason says what helps; another run does not
        run["vault_failed"]["retry_helps"] = False
    if isinstance(exc, APIError) and (exc.status == 429 or exc.status >= 500):
        # The reason already says when to try again.
        run["vault_failed"]["says_when"] = True
    if vault_state(vault) == "recovery_key":
        # The command that opens it for this person, or "" where only somebody else has one.
        run[RECOVERY_KEY_ONLY] = escrow_recover_command(vault) if team_state(vault) == ESCROW else ""
    return run
