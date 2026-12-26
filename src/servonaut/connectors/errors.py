"""What a connector call fails with, and how a connector's words are shown.

No ``mcp`` here, so that the backend can be built without loading the client.
"""

from __future__ import annotations

from typing import Optional, Sequence, Set, Tuple

from servonaut.connectors.text import outside_lines, outside_text
from servonaut.providers.contract import ErrorCode, ProviderError
from servonaut.providers.scrub import REDACTED, scrub

# How much of a connector's text is read at all; far more than is shown.
_SHOWN_RAW_MAX = 4000
# A shorter line of a multi-line secret would match ordinary text.
_SECRET_LINE_MIN = 8
_CODES = {code.value: code for code in ErrorCode}


class NoAnswer(ProviderError):
    """A request was sent and no answer to rely on came back.

    Whether it was carried out is not known, so it is never sent again by
    itself.

    Attributes:
        stop_process: The process can't be used any more.
    """

    def __init__(
        self, code: ErrorCode, message: str, *, stop_process: bool = False,
        retry_after_seconds: Optional[float] = None,
    ) -> None:
        super().__init__(code, message, retry_after_seconds=retry_after_seconds)
        self.stop_process = stop_process


class NoAnswerInTime(NoAnswer):
    """No answer within the time the call had."""


class ChangeStillRunning(ProviderError):
    """An earlier change of the account has not ended; nothing was sent."""


class ConnectorRefused(Exception):
    """A connector that is not used until its record or settings change.

    Attributes:
        reason: ``protocol``, ``tools``, ``contract`` or ``family``.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def error_code(value: object) -> ErrorCode:
    """The code a connector names; ``internal`` for anything else."""
    # Looked up: the enum would put the whole value in the error it raises.
    return _CODES.get(value, ErrorCode.INTERNAL) if isinstance(value, str) else ErrorCode.INTERNAL


def _needles(secrets: Sequence[str]) -> Set[str]:
    """Each secret and each longer line of one, as cleaning leaves them."""
    found = set()
    for secret in secrets:
        lines = [line for line in secret.splitlines() if len(line) >= _SECRET_LINE_MIN]
        found.update(outside_text(item, len(item)) for item in (secret, *lines))
    found.discard("")
    return found


def _before_half_a_secret(text: str, needles: Sequence[str]) -> str:
    """*text*, which was cut, without what may be the start of a secret at its end."""
    end = len(text)
    for needle in needles:
        for length in range(min(len(needle) - 1, len(text)), 0, -1):
            if text.endswith(needle[:length]):
                end = min(end, len(text) - length)
                break
    # A whole secret across the new end goes too, or half of it would stay.
    moved = True
    while moved:
        moved = False
        for needle in needles:
            start = text.find(needle, max(end - len(needle) + 1, 0))
            if 0 <= start < end:
                end, moved = start, True
    return text[:end]


def shown(value: object, secrets: Sequence[str]) -> str:
    """A connector's text as one line that can be shown and logged.

    Only its start is looked at, so that a huge text costs no time.
    """
    if not isinstance(value, str):
        return ""
    # Cleaned first, so that nothing removed later can put a secret back
    # together; a secret is looked for as it is and as cleaning leaves it.
    text = outside_text(value[:_SHOWN_RAW_MAX], _SHOWN_RAW_MAX)
    needles = _needles(secrets)
    if len(value) > _SHOWN_RAW_MAX:
        text = _before_half_a_secret(text, needles)
    return scrub(text, [*secrets, *needles])


def scrubbed_lines(value: str, secrets: Sequence[str]) -> str:
    """All of a connector's text, its lines kept, cleaned and without secrets.

    Nothing is cut here: a secret is then never left half. (``scrub`` is for
    a message: it folds its text to one line and cuts it.)
    """
    text = outside_lines(value, len(value), len(value) + 1)
    needles = _needles(secrets)
    needles.update(outside_lines(item, len(item), len(item) + 1) for item in secrets)
    needles.discard("")
    # Longest first, so a secret holding another one is removed whole.
    for needle in sorted(needles, key=len, reverse=True):
        text = text.replace(needle, REDACTED)
    return text


def hiding(secrets: Sequence[str]) -> Tuple[str, ...]:
    """What :func:`without` looks for, the longest first; made once per listing."""
    return tuple(sorted(_needles(secrets), key=len, reverse=True))


def without(value: str, needles: Sequence[str], limit: int, raw_max: int) -> str:
    """A field of a connector as one line of at most *limit*, without secrets.

    Only its first *raw_max* characters are read. Unlike :func:`shown` this is
    not cut to the length of a message.
    """
    text = outside_text(value[:raw_max], raw_max)
    if len(value) > raw_max:
        text = _before_half_a_secret(text, needles)
    # Before the cut, which could otherwise leave half of one.
    for needle in needles:
        text = text.replace(needle, REDACTED)
    return text[:limit].rstrip(" ")
