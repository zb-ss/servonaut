"""Client-side validators for wire-format fields shared with servonaut.dev.

These mirror server-side route requirements so that obviously-malformed input
fails locally with a friendly message instead of round-tripping to the API
and coming back as a 404 or 400.

The service's rule for a server:
- provider: the family of a built-in or a registered provider
- server id: ``[A-Za-z0-9][A-Za-z0-9._-]{0,127}`` without ``..``

Both allow only characters that stand in an address as they are, so callers
put them into a path without quoting.
"""

from __future__ import annotations

import re

from servonaut.providers.descriptors import registered

BUILTIN_PROVIDERS: frozenset[str] = frozenset(
    {"aws", "ovh", "hetzner", "hetzner-robot", "gcp", "azure"}
)

_SERVER_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]{0,127}")
# A Bitwarden item id (a UUID) is not a server id and stays narrower. It is an
# argument of the ``bw`` program, which reads a leading dash as an option.
_ITEM_ID_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_\-]{0,63}")


class ValidationError(ValueError):
    """Raised when a wire-format field fails client-side validation."""


def validate_provider(provider: str) -> str:
    if not isinstance(provider, str):
        raise ValidationError(
            f"Provider must be a string, got {type(provider).__name__}."
        )
    normalized = provider.strip().lower()
    known = BUILTIN_PROVIDERS | {descriptor.id for descriptor in registered()}
    if normalized not in known:
        allowed = ", ".join(sorted(known))
        raise ValidationError(
            f"Unknown provider {provider!r}. Allowed: {allowed}."
        )
    return normalized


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


def validate_item_id(value: str) -> str:
    """Check a Bitwarden item id before it is handed to the ``bw`` program."""
    if not isinstance(value, str):
        raise ValidationError(
            f"Item id must be a string, got {type(value).__name__}."
        )
    if not _ITEM_ID_RE.fullmatch(value):
        raise ValidationError(
            f"Item id {value!r} must match [A-Za-z0-9_-] (1-64 chars) and not start with a dash."
        )
    return value
