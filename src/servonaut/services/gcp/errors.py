"""What can go wrong with Google Cloud, as the provider contract's errors.

Every error carries a :class:`GcpReason`, so a screen can word it for itself;
the message is the English sentence for everything else. No message ever
holds a token, a key or a file path.
"""

from __future__ import annotations

import math
import os
import re
import ssl
from enum import Enum
from typing import Any, Iterator, List, Mapping, Optional, Set

from servonaut.providers.contract import ErrorCode, ProviderError, clean_text

# What kind of call an answer belongs to; it decides what 404 and 409 mean.
CALL_PROJECT = "project"
CALL_INSTANCE = "instance"
CALL_POWER = "power"

# Used when Google limits requests without saying for how long.
DEFAULT_RETRY_AFTER_SECONDS = 60.0

_CREDENTIALS_ENV = "GOOGLE_APPLICATION_CREDENTIALS"
_GOOGLE_MESSAGE_MAX_LENGTH = 300
_PERMISSION_RE = re.compile(r"Required '([A-Za-z0-9_.]+)' permission")
_POWER_REFUSALS = (400, 409, 412)
_RATE_LIMIT_REASONS = frozenset(("rateLimitExceeded", "RATE_LIMIT_EXCEEDED"))


class GcpReason(str, Enum):
    SIGN_IN_PACKAGE_MISSING = "sign_in_package_missing"
    KEY_FILE_MISSING = "key_file_missing"
    KEY_FILE_UNREADABLE = "key_file_unreadable"
    KEY_FILE_INVALID = "key_file_invalid"
    KEY_FILE_TYPE = "key_file_type"
    OTHER_UNIVERSE = "other_universe"
    NO_LOGIN = "no_login"
    LOGIN_EXPIRED = "login_expired"
    KEY_REFUSED = "key_refused"
    CLOCK_SKEW = "clock_skew"
    NO_PROJECTS = "no_projects"
    API_DISABLED = "api_disabled"
    BILLING_DISABLED = "billing_disabled"
    PERMISSION_MISSING = "permission_missing"
    PROJECT_NOT_FOUND = "project_not_found"
    SERVER_NOT_FOUND = "server_not_found"
    RATE_LIMITED = "rate_limited"
    UNREACHABLE = "unreachable"
    TLS = "tls"
    REFUSED = "refused"
    OTHER = "other"


class GcpError(ProviderError):
    """A Google Cloud failure.

    Attributes:
        reason: Which failure it is.
        detail: What the message names, under ``project``, ``permission`` or
            ``kind``.
    """

    def __init__(
        self, code: ErrorCode, message: str, *, reason: GcpReason,
        detail: Optional[Mapping[str, str]] = None,
        retry_after_seconds: Optional[float] = None,
    ) -> None:
        super().__init__(code, message, retry_after_seconds=retry_after_seconds)
        self.reason = reason
        self.detail: Mapping[str, str] = dict(detail or {})


def machine_login_message(reason: GcpReason) -> str:
    """The sentence for a machine login that is missing or no longer valid.

    A login named by the environment is not repaired by signing in with
    gcloud, so that case says where the login comes from, without its path.
    """
    if os.environ.get(_CREDENTIALS_ENV):
        return f"The Google login named by {_CREDENTIALS_ENV} cannot be used."
    lead = (
        "No Google login was found on this machine."
        if reason is GcpReason.NO_LOGIN
        else "The Google login on this machine has expired or was withdrawn."
    )
    return f"{lead} Sign in with: gcloud auth application-default login"


def from_response(
    status: int, body: Any, headers: Mapping[str, str], *, project: str,
    call: str = CALL_PROJECT,
) -> GcpError:
    """The error for an answer of the Compute Engine API.

    Args:
        status: The HTTP status.
        body: The decoded body; anything is accepted.
        headers: The response headers.
        project: The project the call was about.
        call: ``CALL_PROJECT``, ``CALL_INSTANCE`` or ``CALL_POWER``.
    """
    reasons = _reasons(body)
    detail = {"project": project}
    if status == 401:
        return GcpError(
            ErrorCode.AUTH_FAILED, _not_accepted_message(),
            reason=GcpReason.LOGIN_EXPIRED, detail=detail,
        )
    if status == 429 or (status == 403 and reasons & _RATE_LIMIT_REASONS):
        return _rate_limited(headers, detail)
    if status == 403:
        return _forbidden(body, reasons, project)
    if status == 404:
        return _not_found(project, call)
    if status in _POWER_REFUSALS and call == CALL_POWER:
        return GcpError(
            ErrorCode.CONFLICT, f"Google Cloud refused: {_google_message(body)}",
            reason=GcpReason.REFUSED, detail=detail,
        )
    if status >= 500:
        return GcpError(
            ErrorCode.PROVIDER_UNAVAILABLE, "Google Cloud is not available right now.",
            reason=GcpReason.UNREACHABLE, detail=detail,
        )
    return GcpError(
        ErrorCode.INTERNAL, f"Google Cloud answered with an unexpected error (HTTP {status}).",
        reason=GcpReason.OTHER, detail=detail,
    )


def from_transport(exc: BaseException) -> GcpError:
    """The error for a request that got no answer."""
    import httpx

    if isinstance(exc, httpx.ProxyError) or tls_failure(exc):
        return tls_error()
    if isinstance(exc, (httpx.TransportError, httpx.TimeoutException)):
        return GcpError(
            ErrorCode.PROVIDER_UNAVAILABLE, "Google Cloud could not be reached.",
            reason=GcpReason.UNREACHABLE,
        )
    return GcpError(
        ErrorCode.INTERNAL, f"Talking to Google Cloud failed ({type(exc).__name__}).",
        reason=GcpReason.OTHER,
    )


def tls_error() -> GcpError:
    return GcpError(
        ErrorCode.INTERNAL,
        "A secure connection to Google could not be made. Check the proxy and the "
        "certificates of this computer.",
        reason=GcpReason.TLS,
    )


def tls_failure(exc: BaseException) -> bool:
    """Whether a TLS or proxy problem is anywhere behind *exc*."""
    return any(
        isinstance(cause, ssl.SSLError)
        or type(cause).__name__ == "ProxyError"
        # requests reports a missing CA bundle as a plain OSError.
        or (isinstance(cause, OSError) and "TLS CA certificate bundle" in str(cause))
        for cause in _causes(exc)
    )


def _causes(exc: BaseException) -> Iterator[BaseException]:
    """*exc* and every exception it wraps.

    Libraries wrap in different ways: chaining, an argument, or ``reason``.
    """
    seen: Set[int] = set()
    pending: List[Any] = [exc]
    while pending:
        cause = pending.pop()
        if not isinstance(cause, BaseException) or id(cause) in seen:
            continue
        seen.add(id(cause))
        yield cause
        pending += [cause.__cause__, cause.__context__, getattr(cause, "reason", None)]
        pending += list(cause.args)


def _not_accepted_message() -> str:
    if os.environ.get(_CREDENTIALS_ENV):
        return machine_login_message(GcpReason.LOGIN_EXPIRED)
    return (
        "Google Cloud did not accept the sign-in. "
        "Test the connection of this account in Settings."
    )


def _rate_limited(headers: Mapping[str, str], detail: Mapping[str, str]) -> GcpError:
    return GcpError(
        ErrorCode.RATE_LIMITED, "Google Cloud is limiting requests. Try again in a moment.",
        reason=GcpReason.RATE_LIMITED, detail=detail,
        retry_after_seconds=_retry_after(headers),
    )


def _retry_after(headers: Mapping[str, str]) -> float:
    for name, value in headers.items():
        text = value.strip()
        # isdigit() alone also accepts digits that float() refuses.
        if name.lower() == "retry-after" and text.isascii() and text.isdigit():
            seconds = float(text)
            return seconds if math.isfinite(seconds) else DEFAULT_RETRY_AFTER_SECONDS
    return DEFAULT_RETRY_AFTER_SECONDS


def _forbidden(body: Any, reasons: Set[str], project: str) -> GcpError:
    """A 403. For what is switched off, Google's text carries numbers and links."""
    detail = {"project": project}
    if "BILLING_DISABLED" in reasons:
        return GcpError(
            ErrorCode.INVALID_SETTINGS, f"Billing is not enabled for project {project}.",
            reason=GcpReason.BILLING_DISABLED, detail=detail,
        )
    if reasons & {"accessNotConfigured", "SERVICE_DISABLED"}:
        return GcpError(
            ErrorCode.INVALID_SETTINGS,
            f"The Compute Engine API is not enabled in project {project}.",
            reason=GcpReason.API_DISABLED, detail=detail,
        )
    found = _PERMISSION_RE.search(_google_message(body))
    if found:
        detail["permission"] = found.group(1)
        message = f"This sign-in lacks the permission {found.group(1)} in project {project}."
    else:
        message = f"This sign-in is not allowed to do this in project {project}."
    return GcpError(
        ErrorCode.PERMISSION_DENIED, message,
        reason=GcpReason.PERMISSION_MISSING, detail=detail,
    )


def _not_found(project: str, call: str) -> GcpError:
    if call == CALL_PROJECT:
        message = f"Google Cloud has no project {project}, or this sign-in cannot see it."
        reason = GcpReason.PROJECT_NOT_FOUND
    else:
        message = "This server no longer exists at Google Cloud."
        reason = GcpReason.SERVER_NOT_FOUND
    return GcpError(ErrorCode.NOT_FOUND, message, reason=reason, detail={"project": project})


def _error_of(body: Any) -> Mapping[str, Any]:
    error = body.get("error") if isinstance(body, Mapping) else None
    return error if isinstance(error, Mapping) else {}


def _reasons(body: Any) -> Set[str]:
    """Every ``reason`` of ``errors[]`` and ``details[]``."""
    error = _error_of(body)
    found: Set[str] = set()
    for key in ("errors", "details"):
        entries = error.get(key)
        for entry in entries if isinstance(entries, list) else []:
            reason = entry.get("reason") if isinstance(entry, Mapping) else None
            if isinstance(reason, str):
                found.add(reason)
    return found


def _google_message(body: Any) -> str:
    """Google's own message, as one line."""
    message = _error_of(body).get("message")
    lines = message.strip().splitlines() if isinstance(message, str) else []
    first = clean_text(lines[0])[:_GOOGLE_MESSAGE_MAX_LENGTH] if lines else ""
    return first or "no reason given"
