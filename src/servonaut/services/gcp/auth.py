"""Signing in to Google Cloud: key files, the machine's login and tokens.

``google-auth`` does the work. It is an optional package and slow to import,
so it is imported inside the functions that need it. It is also synchronous,
so each :class:`TokenSource` runs it on a thread of its own.

An access token lives in memory only. A key file is opened for reading and
never copied or changed.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import stat
import threading
import warnings
from concurrent.futures import Future
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, NamedTuple, Optional, Tuple

from servonaut.config.gcp_accounts import SIGN_IN_KEY_FILE, SIGN_IN_MACHINE
from servonaut.providers.contract import ErrorCode, clean_text
from servonaut.runtime import (
    DistributionKind,
    RuntimeCapabilityError,
    RuntimeLayout,
    detect_runtime,
)
from servonaut.services.gcp.errors import (
    GcpError,
    GcpReason,
    machine_login_message,
    tls_error,
    tls_failure,
)
from servonaut.utils.endpoints import EndpointOverrideError, endpoint_or_default

if TYPE_CHECKING:
    from google.auth.credentials import Credentials
    from google.auth.transport.requests import Request

COMPUTE_SCOPE = "https://www.googleapis.com/auth/compute"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
TOKEN_URL_ENV = "SERVONAUT_GCP_TOKEN_URL"
DEFAULT_UNIVERSE = "googleapis.com"
ACCEPTED_KEY_FILE_TYPES = ("service_account", "authorized_user")

# A key file is a few kilobytes; anything far larger is some other file.
_KEY_FILE_MAX_BYTES = 64 * 1024
_REQUIRED_FIELDS = {
    "service_account": ("client_email", "private_key"),
    "authorized_user": ("refresh_token", "client_id", "client_secret"),
}
_SECRET_FIELDS = ("private_key", "private_key_id", "refresh_token", "client_secret")
_REQUIREMENT = "google-auth[requests]"
_EXTRA = "gcp"
# google-auth warns about every gcloud login that names no quota project,
# which is the normal case and not something the user has to act on.
_QUOTA_PROJECT_WARNING = "Your application has authenticated using end user credentials"


@dataclass(frozen=True)
class KeyFileSummary:
    """What a key file is; nothing in it is secret.

    Attributes:
        kind: The file's ``type``.
        identity: The service account's e-mail; empty for a gcloud login.
        project_id: The project the file names, or empty.
    """

    kind: str
    identity: str
    project_id: str


class _Session(NamedTuple):
    credentials: "Credentials"
    project: Optional[str]


# A sign-in's result is a value, never a raised exception: a caller that gave
# up waiting would otherwise leave an exception nobody retrieves.
_Outcome = Tuple[Optional[_Session], Optional[GcpError]]


def sign_in_available() -> bool:
    """Whether the sign-in library is installed. Imports nothing of it."""
    try:
        return importlib.util.find_spec("google.auth") is not None
    except (ImportError, ValueError):
        return False


def install_hint(runtime: Optional[RuntimeLayout] = None) -> str:
    """The command that installs the sign-in library.

    Empty where the user cannot install it: packaged builds bring it along.
    """
    runtime = runtime or detect_runtime()
    if runtime.is_frozen:
        return ""
    if runtime.kind is DistributionKind.SOURCE:
        return f"pip install -e '.[{_EXTRA}]'"
    try:
        argv = runtime.package_management.dependency_install_argv([_REQUIREMENT])
    except RuntimeCapabilityError:
        return ""
    # Shells read the square brackets as a pattern.
    return " ".join(f'"{part}"' if part == _REQUIREMENT else part for part in argv)


def key_file_secrets(path: str) -> Tuple[str, ...]:
    """The secret values of a key file, for scrubbing; ``()`` on any problem."""
    try:
        info = _read_key_file(path)
    except GcpError:
        return ()
    values = (info.get(name) for name in _SECRET_FIELDS)
    return tuple(value for value in values if isinstance(value, str) and value)


def key_file_summary(path: str) -> KeyFileSummary:
    """Describe the key file at *path*.

    Raises:
        GcpError: The file cannot be read, is no key file or is of a type
            that is not accepted.
    """
    return _summary(_accepted_key_info(path))


class TokenSource:
    """Access tokens for one account.

    Callers of any event loop share one sign-in at a time. A caller that
    stops waiting leaves it running, so a hanging sign-in holds one thread,
    not one per call.
    """

    def __init__(
        self, credentials_path: str, *, timeout_seconds: float, sign_in: str = "",
        request_timeout_seconds: Optional[float] = None,
    ) -> None:
        """Remember how to sign in; nothing is read until the first token.

        Args:
            credentials_path: The key file, or empty.
            timeout_seconds: How long a caller waits for a sign-in.
            sign_in: ``SIGN_IN_MACHINE`` or ``SIGN_IN_KEY_FILE``; empty goes
                by the path. A key file sign-in without a path fails; it never
                uses the machine's login.
            request_timeout_seconds: The longest one request of the sign-in
                may take; ``timeout_seconds`` when not given.
        """
        self._path = credentials_path.strip()
        if sign_in not in (SIGN_IN_MACHINE, SIGN_IN_KEY_FILE):
            sign_in = SIGN_IN_KEY_FILE if self._path else SIGN_IN_MACHINE
        self.kind = sign_in
        self._timeout = timeout_seconds
        self._request_timeout = request_timeout_seconds or timeout_seconds
        self._lock = threading.Lock()
        self._session: Optional[_Session] = None
        self._flight: Optional["Future[_Outcome]"] = None
        # Raised by forget(), so an older sign-in does not store its result.
        self._generation = 0

    async def token(self) -> str:
        """A valid access token.

        Raises:
            GcpError: The sign-in failed or did not finish in time.
        """
        session = self._session
        if session is None or not session.credentials.valid:
            session = await self._signed_in()
        token = session.credentials.token
        return token.decode("ascii") if isinstance(token, bytes) else str(token)

    async def default_project(self) -> Optional[str]:
        """The project the login itself names, if it names one.

        Raises:
            GcpError: As :meth:`token`.
        """
        session = self._session or await self._signed_in()
        return session.project

    def forget(self) -> None:
        """Load the credentials again at the next call."""
        with self._lock:
            self._generation += 1
            self._session = None

    async def _signed_in(self) -> _Session:
        flight = asyncio.wrap_future(self._current_flight())
        try:
            session, error = await asyncio.wait_for(flight, self._timeout)
        except asyncio.TimeoutError:
            raise _unreachable() from None
        if session is None:
            assert error is not None
            raise error
        return session

    def _current_flight(self) -> "Future[_Outcome]":
        """The sign-in that is running, or a new one."""
        with self._lock:
            if self._flight is None or self._flight.done():
                flight: "Future[_Outcome]" = Future()
                # A running future cannot be cancelled by a caller that leaves.
                flight.set_running_or_notify_cancel()
                threading.Thread(
                    target=self._run, args=(flight, self._generation, self._session),
                    name="gcp-sign-in", daemon=True,
                ).start()
                self._flight = flight
            return self._flight

    def _run(
        self, flight: "Future[_Outcome]", generation: int, session: Optional[_Session],
    ) -> None:
        outcome: _Outcome
        try:
            outcome = (self._sign_in(session), None)
        except GcpError as exc:
            outcome = (None, exc)
        except Exception as exc:  # the library raises more than its own errors
            outcome = (None, _sign_in_error(exc, self.kind))
        with self._lock:
            if generation == self._generation:
                # A failure drops the credentials, so a login the user has
                # renewed is read again.
                self._session = outcome[0]
        flight.set_result(outcome)

    def _sign_in(self, session: Optional[_Session]) -> _Session:
        _require_package()
        request = _capped_request(self._request_timeout)
        if session is None:
            session = self._load(request)
            _require_default_universe(session.credentials.universe_domain)
        if not session.credentials.valid:
            session.credentials.refresh(request)
        return session

    def _load(self, request: "Request") -> _Session:
        if self.kind == SIGN_IN_MACHINE:
            return _machine_session(request)
        if not self._path:
            raise _settings_error(
                "Choose the key file of this account on this device.",
                GcpReason.KEY_FILE_MISSING,
            )
        return _key_file_session(self._path)


def _require_package() -> None:
    try:
        import google.auth  # noqa: F401
        import google.auth.transport.requests  # noqa: F401
    except ImportError:
        hint = install_hint()
        message = (
            f"The Google sign-in library is not installed. Install it with: {hint}"
            if hint
            else "This version of Servonaut lacks the Google sign-in library."
        )
        raise _settings_error(message, GcpReason.SIGN_IN_PACKAGE_MISSING) from None


def _capped_request(limit: float) -> "Request":
    """A transport for google-auth whose requests never exceed *limit* seconds."""
    from google.auth.transport.requests import Request

    class CappedRequest(Request):
        def __call__(
            self, url: str, method: str = "GET", body: Any = None, headers: Any = None,
            timeout: Optional[float] = None, **kwargs: Any,
        ) -> Any:
            # The library asks for short timeouts where it probes; keep those.
            capped = limit if timeout is None else min(timeout, limit)
            return super().__call__(
                url, method=method, body=body, headers=headers, timeout=capped, **kwargs
            )

    return CappedRequest()


def _machine_session(request: "Request") -> _Session:
    import google.auth

    warnings.filterwarnings("ignore", message=_QUOTA_PROJECT_WARNING, category=UserWarning)
    credentials, project = google.auth.default(scopes=[COMPUTE_SCOPE], request=request)
    return _Session(credentials, project)


def _key_file_session(path: str) -> _Session:
    info = _accepted_key_info(path)
    token_url = _token_url()
    try:
        credentials = _key_credentials(info, token_url)
    except Exception as exc:  # a damaged key fails in the crypto library
        raise _invalid_key_file() from exc
    return _Session(credentials, _summary(info).project_id or None)


def _key_credentials(info: Dict[str, Any], token_url: str) -> "Credentials":
    """Credentials for a key file; the file's own token address is not used."""
    if info["type"] == "service_account":
        from google.oauth2 import service_account

        return service_account.Credentials.from_service_account_info(
            {**info, "token_uri": token_url}, scopes=[COMPUTE_SCOPE]
        )
    from google.oauth2.credentials import Credentials

    # No scopes: a user login keeps the ones it was granted.
    return Credentials(
        None, refresh_token=info["refresh_token"], client_id=info["client_id"],
        client_secret=info["client_secret"], token_uri=token_url,
    )


def _token_url() -> str:
    try:
        return endpoint_or_default(TOKEN_URL_ENV, GOOGLE_TOKEN_URL)
    except EndpointOverrideError as exc:
        raise _settings_error(str(exc), GcpReason.OTHER) from None


def _read_key_file(path: str) -> Dict[str, Any]:
    """The JSON object in a key file. The only place one is opened.

    Only a small regular file is read: a pipe or a device named by mistake
    must not hang the app or fill its memory.
    """
    expanded = os.path.expanduser(path.strip())
    try:
        content = _read_regular_file(expanded)
    except (OSError, ValueError):
        raise _settings_error(
            "The key file cannot be read. Choose a regular file that your user can open.",
            GcpReason.KEY_FILE_UNREADABLE,
        ) from None
    try:
        info = json.loads(content.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        raise _invalid_key_file() from None
    if not isinstance(info, dict):
        raise _invalid_key_file()
    return info


def _read_regular_file(path: str) -> bytes:
    # Checked before opening: opening a device can already have an effect.
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise OSError("not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError("not a regular file")
        content = handle.read(_KEY_FILE_MAX_BYTES + 1)
    if len(content) > _KEY_FILE_MAX_BYTES:
        raise OSError("too large for a key file")
    return content


def _accepted_key_info(path: str) -> Dict[str, Any]:
    """The key file's content, once it is a kind of key that can be used."""
    info = _read_key_file(path)
    kind = info.get("type")
    if not isinstance(kind, str) or not kind:
        raise _invalid_key_file()
    if kind not in ACCEPTED_KEY_FILE_TYPES:
        shown = clean_text(kind)[:40]
        raise _settings_error(
            f"A key file of type {shown} is not accepted here. Use a service account "
            "key or a gcloud login file.",
            GcpReason.KEY_FILE_TYPE, {"kind": shown},
        )
    _require_default_universe(info.get("universe_domain"))
    if not all(isinstance(info.get(name), str) and info[name] for name in _REQUIRED_FIELDS[kind]):
        raise _invalid_key_file()
    return info


def _summary(info: Dict[str, Any]) -> KeyFileSummary:
    def text(name: str) -> str:
        value = info.get(name)
        return clean_text(value) if isinstance(value, str) else ""

    identity = text("client_email") if info["type"] == "service_account" else ""
    return KeyFileSummary(info["type"], identity, text("project_id"))


def _require_default_universe(universe: Any) -> None:
    if universe not in (None, "", DEFAULT_UNIVERSE):
        raise _settings_error(
            f"This login belongs to another Google universe. Only {DEFAULT_UNIVERSE} "
            "is supported.",
            GcpReason.OTHER_UNIVERSE,
        )


def _sign_in_error(exc: Exception, kind: str) -> GcpError:
    """The error for a sign-in that the library gave up on.

    The library's own text is never shown: it can name files and tokens.
    """
    from google.auth import exceptions

    machine = kind == SIGN_IN_MACHINE
    if tls_failure(exc):
        return tls_error()
    if isinstance(exc, exceptions.DefaultCredentialsError):
        return _auth_error(machine_login_message(GcpReason.NO_LOGIN), GcpReason.NO_LOGIN)
    if isinstance(exc, exceptions.TransportError):
        return _unreachable()
    if isinstance(exc, exceptions.GoogleAuthError):
        return _refusal(exc, machine)
    if machine and isinstance(exc, (OSError, ValueError)):
        return _auth_error(machine_login_message(GcpReason.NO_LOGIN), GcpReason.NO_LOGIN)
    return GcpError(
        ErrorCode.INTERNAL, f"Signing in to Google Cloud failed ({type(exc).__name__}).",
        reason=GcpReason.OTHER,
    )


def _refusal(exc: Exception, machine: bool) -> GcpError:
    """Google answered and gave no token."""
    if getattr(exc, "retryable", False):
        return _unreachable()
    if _is_wrong_clock(str(exc)):
        return _auth_error(
            "The clock of this computer is wrong, so Google refused the sign-in. "
            "Set the date and time, then test again.",
            GcpReason.CLOCK_SKEW,
        )
    if machine:
        return _auth_error(
            machine_login_message(GcpReason.LOGIN_EXPIRED), GcpReason.LOGIN_EXPIRED
        )
    return _auth_error(
        "Google refused the key file. The key may be deleted or disabled.",
        GcpReason.KEY_REFUSED,
    )


def _is_wrong_clock(text: str) -> bool:
    if "Invalid JWT" not in text:
        return False
    words = text.replace(".", " ").replace(",", " ").split()
    return "iat" in words or "exp" in words or "reasonable timeframe" in text


def _unreachable() -> GcpError:
    return GcpError(
        ErrorCode.PROVIDER_UNAVAILABLE, "Google could not be reached to sign in.",
        reason=GcpReason.UNREACHABLE,
    )


def _auth_error(message: str, reason: GcpReason) -> GcpError:
    return GcpError(ErrorCode.AUTH_FAILED, message, reason=reason)


def _settings_error(
    message: str, reason: GcpReason, detail: Optional[Dict[str, str]] = None,
) -> GcpError:
    return GcpError(ErrorCode.INVALID_SETTINGS, message, reason=reason, detail=detail)


def _invalid_key_file() -> GcpError:
    return _settings_error("This file is not a Google key file.", GcpReason.KEY_FILE_INVALID)
