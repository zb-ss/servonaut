"""Client-side validators for wire-format fields shared with servonaut.dev.

These mirror server-side route requirements so that obviously-malformed input
fails locally with a friendly message instead of round-tripping to the API
and coming back as a 404 (provider whitelist) or 400 (instance id regex).

Server-side regexes (locked contract — do not loosen without coordinating):
- provider: ``aws|ovh|hetzner|gcp|azure``
- instance_id: ``[A-Za-z0-9_\\-]{1,64}``
"""

from __future__ import annotations

import re

ALLOWED_PROVIDERS: frozenset[str] = frozenset({"aws", "ovh", "hetzner", "gcp", "azure"})

_INSTANCE_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
# A server's id in the fleet may be longer and dotted; the routes above take less.
_SERVER_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]{0,127}")


class ValidationError(ValueError):
    """Raised when a wire-format field fails client-side validation."""


def validate_provider(provider: str) -> str:
    if not isinstance(provider, str):
        raise ValidationError(
            f"Provider must be a string, got {type(provider).__name__}."
        )
    normalized = provider.strip().lower()
    if normalized not in ALLOWED_PROVIDERS:
        allowed = ", ".join(sorted(ALLOWED_PROVIDERS))
        raise ValidationError(
            f"Unknown provider {provider!r}. Allowed: {allowed}."
        )
    return normalized


def validate_instance_id(instance_id: str) -> str:
    if not isinstance(instance_id, str):
        raise ValidationError(
            f"Instance id must be a string, got {type(instance_id).__name__}."
        )
    if not _INSTANCE_ID_RE.match(instance_id):
        raise ValidationError(
            f"Instance id {instance_id!r} must match "
            "[A-Za-z0-9_-] (1-64 chars)."
        )
    return instance_id


def validate_server_id(value: str) -> str:
    """Check the id a provider gives a server it lists."""
    if not isinstance(value, str):
        raise ValidationError(
            f"Server id must be a string, got {type(value).__name__}."
        )
    if not _SERVER_ID_RE.fullmatch(value) or ".." in value:
        raise ValidationError(
            f"Server id {value!r} must start with a letter or digit, use only "
            "[A-Za-z0-9._-] without '..', and be at most 128 characters."
        )
    return value
