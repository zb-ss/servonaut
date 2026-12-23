"""Takes credentials out of every message a provider's code had a hand in."""

from __future__ import annotations

from typing import Any, Set, Tuple

from servonaut.providers.contract import clean_text

_REDACTED = "<redacted>"
_MESSAGE_MAX_LENGTH = 500
# A shorter line of a multi-line secret (a brace, a closing marker) would
# also match ordinary text.
_SECRET_LINE_MIN_LENGTH = 8


def secret_values(secrets: Any) -> Tuple[str, ...]:
    """The text entries of *secrets*; anything else is ignored.

    A single string counts as one secret, never as its characters.
    """
    if isinstance(secrets, str):
        return (secrets,)
    try:
        return tuple(value for value in secrets if isinstance(value, str))
    except Exception:  # noqa: BLE001 - None, or whatever else was supplied
        return ()


def _one_line(text: str) -> str:
    return clean_text(" ".join(text.splitlines()))


def scrub(text: str, secrets: Any = ()) -> str:
    """*text* on one line, without control characters or *secrets*, cut to length."""
    needles: Set[str] = set()
    for secret in secret_values(secrets):
        # Normalised like the text, or the two would not match.
        needles.add(_one_line(secret).strip())
        lines = secret.splitlines()
        if len(lines) > 1:
            # A message may quote a single line of a key.
            needles.update(
                line for line in (clean_text(raw).strip() for raw in lines)
                if len(line) >= _SECRET_LINE_MIN_LENGTH
            )
    needles.discard("")
    text = _one_line(text)
    # Longest first, so a secret holding another one is removed whole.
    for needle in sorted(needles, key=len, reverse=True):
        text = text.replace(needle, _REDACTED)
    return text[:_MESSAGE_MAX_LENGTH]
