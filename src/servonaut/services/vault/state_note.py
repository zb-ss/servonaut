"""What is said when a change was made at the service and could not be noted here."""
from __future__ import annotations

from .errors import vault_failure_reason
from .local_state import LocalStateError

_NOT_NOTED = "The key was changed; this computer could not note it ({reason})."


def not_noted(exc: Exception) -> str:
    return _NOT_NOTED.format(reason=vault_failure_reason(exc).rstrip("."))


def disk_failed(exc: Exception) -> bool:
    """Whether the state file, not the service, is what failed."""
    return isinstance(exc, (OSError, LocalStateError))
