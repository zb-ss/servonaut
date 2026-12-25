"""The errors of the helper."""

from __future__ import annotations

import math

CODES = (
    "auth_failed", "permission_denied", "rate_limited", "not_found", "conflict",
    "invalid_settings", "unsupported", "provider_unavailable", "internal",
)
# These concern the whole account, so they are never the problem of one part.
ACCOUNT_CODES = frozenset(("auth_failed", "rate_limited", "invalid_settings"))


class ProviderError(Exception):
    """A provider call that failed, in words for people.

    ``raise ProviderError("not_found", "There is no such server.")``

    ``status`` is the HTTP status when the helper's client raised the error,
    so that a connector can tell one refusal from another; else ``None``.
    """

    def __init__(
        self, code: str, message: str, retry_after_seconds: float | None = None,
        *, status: int | None = None,
    ) -> None:
        if code not in CODES:
            raise SetupError(f"ProviderError: the code must be one of {', '.join(CODES)}.")
        super().__init__(message)
        self.code = code
        self.message = message
        self.retry_after_seconds = _seconds(retry_after_seconds)
        self.status = status


def _seconds(value: float | None) -> float | None:
    if value is None or not math.isfinite(value) or value <= 0:
        return None
    return float(value)


class SetupError(Exception):
    """A mistake in the connector or its manifest.

    Its message is written by the helper and holds no value of a setting, so it
    may be logged.
    """
