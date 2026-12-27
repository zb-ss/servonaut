"""What is said when a change was made at the service and could not be noted here."""
from __future__ import annotations

from .display import terminal_safe
from .errors import vault_failure_reason
from .local_state import LocalStateError

_NOT_NOTED = "The key was changed; this computer could not note it ({reason})."
_REMOVAL_NOT_NOTED = (
    "The vault recovery key was removed; this computer could not note it ({reason}). Free the space or repair "
    "the file, then run `servonaut vault escrow list --vault {vault}` so that this computer sees that it is gone."
)


def not_noted(exc: Exception) -> str:
    return _NOT_NOTED.format(reason=vault_failure_reason(exc).rstrip("."))


def removal_not_noted(exc: Exception, vault_id: str) -> str:
    return _REMOVAL_NOT_NOTED.format(
        reason=vault_failure_reason(exc).rstrip("."), vault=terminal_safe(vault_id))


def disk_failed(exc: Exception) -> bool:
    """Whether the state file, not the service, is what failed."""
    return isinstance(exc, (OSError, LocalStateError))
