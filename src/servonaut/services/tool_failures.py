"""Decides what an agent and the audit trail may learn about a tool's error.

An error that a tool knows (a provider's refusal, a validation message of our
own) keeps its text, because the agent can act on it. Any other error is a
fault whose text may hold paths, internal names or parts of a remote answer:
the agent gets one plain sentence and the details go to the app's log.
"""

from __future__ import annotations

import logging
import traceback
from dataclasses import dataclass

from servonaut.services.memory.redaction import default_redactor
from servonaut.services.vault.display import strip_terminal_controls

logger = logging.getLogger(__name__)

# Named rather than imported: these libraries are optional.
_LIBRARY_ERRORS = frozenset({
    ("botocore", "ClientError"),
    ("botocore", "BotoCoreError"),
    ("hcloud", "APIException"),
    ("ovh", "APIError"),
})
_CONNECT_ERRORS = frozenset({
    ("builtins", "ConnectionError"),
    ("socket", "gaierror"),
    ("httpx", "ConnectError"),
    ("httpx", "ConnectTimeout"),
    ("requests", "ConnectionError"),
})
_TIMEOUTS = frozenset({
    ("builtins", "TimeoutError"),
    ("asyncio", "TimeoutError"),
    ("httpx", "TimeoutException"),
    ("requests", "Timeout"),
})


class KnownToolError(RuntimeError):
    """A failure whose message was written for the person who reads it."""


class MissingLibraryError(ImportError):
    """An optional library is not installed; the message says how to add it."""


@dataclass(frozen=True)
class ToolFailure:
    """One error, as the answer (*text*) and the audit reason (*detail*) say it."""

    text: str
    detail: str
    is_known: bool

    def after(self, code: str) -> str:
        """*code*, which already names the error's type, plus a known error's text."""
        return f"{code}: {self.detail}" if self.is_known else code


def _is_one_of(exc: BaseException, kinds: frozenset) -> bool:
    return any(
        (cls.__module__.partition(".")[0], cls.__name__) in kinds
        for cls in type(exc).__mro__
    )


def _is_known(exc: BaseException) -> bool:
    # A plain ValueError is how the services reject input; its subclasses from
    # elsewhere (a broken JSON or text decode) are faults.
    if type(exc) is ValueError:
        return True
    ours = any(cls.__module__.partition(".")[0] == "servonaut" for cls in type(exc).__mro__)
    return ours or _is_one_of(exc, _LIBRARY_ERRORS)


def _clean(text: str) -> str:
    return default_redactor(strip_terminal_controls(text))


def _sentence(exc: BaseException, tool: str) -> str:
    kind = type(exc).__name__
    if _is_one_of(exc, _CONNECT_ERRORS):
        return (
            f"{tool} failed: could not reach the provider or server ({kind}). "
            "The app's log has the details."
        )
    if _is_one_of(exc, _TIMEOUTS):
        return f"{tool} took too long ({kind}). The app's log has the details."
    return f"{tool} failed with an unexpected {kind}. The app's log has the details."


def known_text(exc: BaseException) -> str:
    """The scrubbed text of a known error, or ``""`` for any other one."""
    return _clean(str(exc)) if _is_known(exc) else ""


def audit_detail(exc: BaseException) -> str:
    """What the audit row says after its reason code."""
    return known_text(exc) or type(exc).__name__


def tool_failure(exc: BaseException, tool: str) -> ToolFailure:
    """Describe *exc*, and log it in full (scrubbed) when nobody expected it."""
    text = known_text(exc)
    if text:
        return ToolFailure(text, text, True)
    trace = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    logger.error("Agent tool %r raised %s\n%s", tool, type(exc).__name__, _clean(trace))
    return ToolFailure(_sentence(exc, tool), type(exc).__name__, False)
