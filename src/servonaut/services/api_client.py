"""HTTP client for servonaut.dev API."""
from __future__ import annotations

import base64
import json as json_module
import logging
import os
import re
import time
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, Mapping, Optional, Tuple, Type, TYPE_CHECKING

if TYPE_CHECKING:
    from servonaut.services.auth_service import AuthService
    from servonaut.services.vault.identity_store import DeviceSigner

from servonaut.services.format2_switch import Format2Switch, release_switch
from servonaut.services.client_identity import (
    _header_case_insensitive,
    _sanitize_update_hints,
    client_request_headers,
    format_update_required_message,
    parse_upgrade_header,
    response_is_update_required,
)
from servonaut.services.version_policy import normalize_public_version, safe_update_url
from servonaut.utils.endpoints import (
    API_URL_ENV,
    EndpointOverrideError,
    endpoint_or_default,
)

from .interfaces import APIClientInterface

logger = logging.getLogger(__name__)

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    httpx = None  # type: ignore[assignment]
    HAS_HTTPX = False

_DEFAULT_API_BASE = "https://api.servonaut.dev"

DEFAULT_TIMEOUT_SECONDS = 30
LONG_TIMEOUT_SECONDS = 120
EXPORT_TIMEOUT_SECONDS = 300

# Strict shape for team slugs interpolated into URL paths. Matches the
# server-side ``TeamSlug`` constraint (alphanumeric + dash + underscore,
# 1-64 chars). Anything looser exposes a URL-injection vector: a slug of
# ``../admin/users`` would be normalised by the path resolver into a
# different route. We reject before building the URL so the failure
# happens at the call site with a clear message instead of as a
# silent 404 against an unrelated endpoint.
_TEAM_SLUG_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


class APIError(Exception):
    """Base error for all non-2xx API responses."""

    def __init__(
        self,
        *,
        code: str,
        message: str,
        status: int,
        details: Optional[Dict[str, Any]] = None,
        response_headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.details = details
        self.response_headers = response_headers

    @property
    def is_retryable(self) -> bool:
        return self.status in (429, 502, 503, 504)


class FeatureDisabledError(APIError):
    """503 — backend kill-switch active."""


class FeatureNotAvailableError(APIError):
    """403 feature_not_available — beta allowlist excludes caller."""


class ForbiddenEntitlementError(APIError):
    """403 forbidden_entitlement — plan doesn't include this feature."""


class RateLimitedError(APIError):
    """429 rate_limited — per-user rate limiter tripped."""


class ValidationFailedError(APIError):
    """400 / 422 validation_failed — bad request shape."""


class QuotaExceededError(APIError):
    """429 quota_exceeded — hard cap hit."""


class BatchTooLargeError(APIError):
    """413 batch_too_large — more than 100 envelopes per /sync call."""


class NotFoundError(APIError):
    """404 not_found — resource missing or not owned by caller."""


class InsufficientWrapsError(APIError):
    """422 insufficient_wraps — grant call missing DEK wraps for some members."""

    @property
    def missing(self) -> list:
        if self.details:
            return self.details.get("missing", [])
        return []


class GrantExistsError(APIError):
    """409 grant_exists — live grant already covers (team, instance)."""


class WeakPassphraseError(APIError):
    """422 weak_passphrase — key blob declares pw_score < 3."""


class PaymentRequiredError(APIError):
    """402 payment_required — feature gated behind a paid plan.

    Used by the secrets-management endpoint (and any future
    entitlement-gated surface) to give the CLI a structured way to
    surface "upgrade your plan" UX rather than a raw 4xx.

    The server-side body shape is the flat-envelope variant::

        {
          "error": "payment_required",
          "message": "Secrets management requires a Solo or Teams subscription.",
          "required_tier": "solo",
          "upgrade_url": "<site>/pricing",
          "doc_url": "<site>/docs/secrets-management"
        }

    ``upgrade_url`` / ``doc_url`` / ``required_tier`` are surfaced via
    properties so consumers don't have to dig through
    :pyattr:`APIError.details`. The header counterpart
    (``Link: <…>; rel="upgrade"``) is also exposed for callers that
    prefer reading it from there.
    """

    @property
    def upgrade_url(self) -> str:
        return str((self.details or {}).get("upgrade_url", ""))

    @property
    def doc_url(self) -> str:
        return str((self.details or {}).get("doc_url", ""))

    @property
    def required_tier(self) -> str:
        return str((self.details or {}).get("required_tier", ""))


class ForbiddenError(APIError):
    """403 forbidden — caller is authenticated but not a member of the resource.

    Distinct from :class:`ForbiddenEntitlementError` (=403 with code
    ``forbidden_entitlement``, "your plan doesn't include this feature")
    so error-screen copy can be precise: "you don't have access to this
    team" vs "upgrade to use this feature".
    """


class DeviceSignatureExpiredError(APIError):
    """403 device signature timestamp is outside the server's skew window."""


SIGN_IN_ENDED_MESSAGE = (
    "Your Servonaut sign-in has ended. Sign in again with `servonaut login` "
    "or Account / login in the app."
)


class SignInEndedError(APIError):
    """401 after the API refused the stored sign-in for good: sign in again."""


# Why the service refused something about the vault format; the first one stands for any other.
VAULT_FORMAT_REASONS = ("vault_format_2", "header_required", "approver_outdated", "new_device_outdated")


class VaultFormatRequiredError(APIError):
    """426 about the vault format: one vault or one step, not a client below the minimum version.

    Deliberately no :class:`ClientUpdateRequiredError`, which stops whole services.
    """

    def __init__(
        self,
        *,
        code: str = "client_update_required",
        message: str = "",
        status: int = 426,
        details: Optional[Dict[str, Any]] = None,
        response_headers: Optional[Mapping[str, str]] = None,
        missing_library: bool = False,
    ) -> None:
        super().__init__(
            code=code, message=message, status=status, details=details, response_headers=response_headers,
        )
        reason = (details or {}).get("reason")
        #: A reason this version does not know means what ``vault_format_2`` means.
        self.reason = reason if reason in VAULT_FORMAT_REASONS else VAULT_FORMAT_REASONS[0]
        self.missing_library = missing_library
        from servonaut.services.vault.errors import vault_format_message

        self.message = vault_format_message(
            self.reason, missing_library=missing_library,
            minimum_version=normalize_public_version((details or {}).get("minimum_version")),
        )
        self.args = (self.message,)

    @property
    def is_retryable(self) -> bool:
        return False


def _is_vault_format_refusal(status: int, details: Any) -> bool:
    # The one mark of such a refusal; ``reason`` only chooses the wording.
    return status == 426 and isinstance(details, Mapping) and type(details.get("required_vault_format")) is int


class ClientUpdateRequiredError(APIError):
    """426 client_update_required — running client is below the minimum version."""

    def __init__(
        self,
        *,
        code: str = "client_update_required",
        message: str = "",
        status: int = 426,
        details: Optional[Dict[str, Any]] = None,
        response_headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.server_message = message
        super().__init__(
            code=code,
            message=message,
            status=status,
            details=details,
            response_headers=response_headers,
        )
        formatted = format_update_required_message(self)
        self.message = formatted
        self.args = (formatted,)

    @property
    def is_retryable(self) -> bool:
        return False

    @property
    def minimum_version(self) -> str:
        raw = (self.details or {}).get("minimum_version")
        parsed = normalize_public_version(raw)
        if parsed:
            return parsed
        return parse_upgrade_header(
            _header_case_insensitive(self.response_headers, "upgrade")
        )

    @property
    def latest_version(self) -> str:
        return normalize_public_version((self.details or {}).get("latest_version")) or ""

    @property
    def client_version(self) -> str:
        return normalize_public_version((self.details or {}).get("client_version")) or ""

    @property
    def channel(self) -> str:
        raw = (self.details or {}).get("channel")
        return str(raw) if isinstance(raw, str) else ""

    @property
    def update_url(self) -> str:
        return safe_update_url((self.details or {}).get("update_url"))

    @property
    def update_hints(self) -> Dict[str, str]:
        return _sanitize_update_hints((self.details or {}).get("update_hints"))


def find_client_update_required(error: BaseException) -> Optional[ClientUpdateRequiredError]:
    """Find the typed refusal through intentional exception wrappers."""
    current: Optional[BaseException] = error
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        if isinstance(current, ClientUpdateRequiredError):
            return current
        seen.add(id(current))
        current = current.__cause__
    return None


class EndpointConfigError(APIError, EndpointOverrideError):
    """``SERVONAUT_API_URL`` holds a URL the client refuses to use.

    Both an :class:`APIError`, so every caller that already reports API
    failures shows its message (which names the variable, never the URL), and
    an :class:`EndpointOverrideError`, for callers that single out
    configuration problems. It is raised before a request is built, so no
    token is sent and production is never used in its place.
    """

    CODE = "invalid_endpoint"

    def __init__(self, message: str) -> None:
        super().__init__(code=self.CODE, message=message, status=0)


def _api_base() -> str:
    """Return the API base URL, honouring a valid ``SERVONAUT_API_URL``.

    Read at call time so secrets loaded after import are picked up.

    Raises:
        EndpointConfigError: The override is not https (or http to a
            loopback host).
    """
    try:
        return endpoint_or_default(API_URL_ENV, _DEFAULT_API_BASE)
    except EndpointOverrideError as exc:
        raise EndpointConfigError(str(exc)) from exc


_CODE_TO_EXC: Dict[str, Type[APIError]] = {
    "feature_disabled": FeatureDisabledError,
    "feature_not_available": FeatureNotAvailableError,
    "forbidden_entitlement": ForbiddenEntitlementError,
    "rate_limited": RateLimitedError,
    "validation_failed": ValidationFailedError,
    "quota_exceeded": QuotaExceededError,
    "batch_too_large": BatchTooLargeError,
    "not_found": NotFoundError,
    "insufficient_wraps": InsufficientWrapsError,
    "grant_exists": GrantExistsError,
    "weak_passphrase": WeakPassphraseError,
    "payment_required": PaymentRequiredError,
    "forbidden": ForbiddenError,
    "device_signature_expired": DeviceSignatureExpiredError,
}


def _json_or_success(response: Any) -> Any:
    """Decode a JSON body, treating 204 and empty bodies as plain success.

    Some endpoints acknowledge with 202/204 and no body (the chat
    tool-result reply is one); decoding those used to raise.
    """
    if response.status_code == 204 or not response.content:
        return {"success": True}
    return response.json()


class APIClient(APIClientInterface):
    """Authenticated HTTP client for the Servonaut API."""

    def __init__(self, auth_service: 'AuthService', *, format2: Optional[Format2Switch] = None) -> None:
        self._auth = auth_service
        #: The switch of vault format 2; tests pass one that is on.
        self.format2 = release_switch() if format2 is None else format2
        # Optional httpx transport used by every request this client makes.
        # None (the default) means real HTTP. Demo-mode chat replay installs
        # a scripted transport here so the panel can be recorded without a
        # gateway; tests can inject a MockTransport the same way.
        self.transport: Optional[Any] = None
        #: Awaited before a signed request; only set while a computer may owe its confirmation.
        self.before_signed: Optional[Callable[[str, str, str], Awaitable[None]]] = None
        #: Told of each accepted (2xx) signed request, with the same arguments.
        self.after_signed: Optional[Callable[[str, str, str], None]] = None

    def _get_headers(self, path: str = "") -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            **client_request_headers(),
            **self.format2.headers(path),
        }
        token = self._auth.access_token
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _parse_error(self, response: Any) -> APIError:
        """Translate a non-2xx httpx response into a typed APIError subclass."""
        status: int = response.status_code
        content_type: str = response.headers.get("content-type", "")
        headers_dict: Dict[str, str] = {k.lower(): v for k, v in response.headers.items()}
        if status == 401 and getattr(self._auth, "sign_in_ended", False) is True:
            return SignInEndedError(
                code="sign_in_ended",
                message=SIGN_IN_ENDED_MESSAGE,
                status=status,
                response_headers=headers_dict,
            )

        # §7: Symfony PayloadSizeLimitListener emits 413 with HTML, not JSON envelope.
        if status == 413 and "application/json" not in content_type:
            return BatchTooLargeError(
                code="batch_too_large",
                message="Request payload too large",
                status=413,
                response_headers=headers_dict,
            )

        try:
            body = response.json()
            err_obj = body.get("error")
            if isinstance(err_obj, dict):
                # Nested envelope (most servonaut.dev endpoints):
                #   { "error": { "code": "...", "message": "...",
                #                "details": {...} } }
                code = err_obj.get("code", "unknown")
                message = err_obj.get("message", f"HTTP {status}")
                details = err_obj.get("details")
            elif isinstance(err_obj, str):
                # Flat envelope (introduced for the secrets-management
                # 402/403 responses):
                #   { "error": "payment_required",
                #     "message": "...",
                #     "upgrade_url": "...",
                #     ...other top-level extras }
                # The ``error`` scalar IS the code; everything else at
                # the top level (minus ``message``) becomes ``details``
                # so :class:`PaymentRequiredError`'s ``upgrade_url``
                # property has somewhere to read from.
                code = err_obj
                message = body.get("message", f"HTTP {status}")
                details = {
                    k: v for k, v in body.items()
                    if k not in ("error", "message")
                } or None
            else:
                raise ValueError(
                    "error field missing or unsupported envelope shape"
                )
        except Exception:
            # Non-JSON error body. An HTML error page (LB/proxy 502/503,
            # maintenance page) is noise to a CLI user — summarise it
            # instead of printing 500 chars of markup.
            try:
                text = (response.text or "").strip()
            except Exception:
                raw_bytes = getattr(response, "content", None) or b""
                text = (
                    raw_bytes.decode("utf-8", errors="replace").strip()
                    if isinstance(raw_bytes, (bytes, bytearray))
                    else ""
                )
            if "text/html" in content_type or text[:15].lower().startswith(
                ("<!doctype", "<html")
            ):
                message = f"HTTP {status} — service returned an error page"
            else:
                message = text[:200] or f"HTTP {status}"
            code, details = "unknown", None

        if _is_vault_format_refusal(status, details):
            return VaultFormatRequiredError(
                code="client_update_required", message=message, status=status, details=details,
                response_headers=headers_dict,
                missing_library=self.format2.ready and not self.format2.usable(),
            )
        if (status == 426 or code == "client_update_required") and response_is_update_required(response):
            exc_class = ClientUpdateRequiredError
            code = "client_update_required"
        elif status == 426:
            exc_class = APIError
        else:
            exc_class = _CODE_TO_EXC.get(code, APIError)
        return exc_class(
            code=code,
            message=message,
            status=status,
            details=details,
            response_headers=headers_dict,
        )

    async def _request(
        self,
        method: str,
        path: str,
        *,
        timeout: float,
        json: Optional[Any] = None,
        params: Optional[Dict[str, Any]] = None,
        accept: str = "application/json",
        retry_on_401: bool = True,
    ) -> Any:
        if not HAS_HTTPX:
            raise RuntimeError(
                "httpx not installed. Install with: pip install 'servonaut[pro]'"
            )

        url = f"{_api_base()}{path}"
        headers = self._get_headers(path)
        if accept != "application/json":
            headers["Accept"] = accept

        client_kwargs: Dict[str, Any] = {"timeout": timeout}
        if self.transport is not None:
            client_kwargs["transport"] = self.transport
        async with httpx.AsyncClient(**client_kwargs) as client:
            response = await client.request(
                method, url, headers=headers, json=json, params=params
            )

            # Sensitive-body endpoints (passphrase, wrapped private key) opt out of
            # retry to avoid resending those secrets on a token refresh round-trip.
            if response.status_code == 401 and retry_on_401:
                if await self._auth.refresh_token():
                    headers = self._get_headers(path)
                    if accept != "application/json":
                        headers["Accept"] = accept
                    response = await client.request(
                        method, url, headers=headers, json=json, params=params
                    )

            if response.status_code >= 400:
                raise self._parse_error(response)

            return response

    async def request_signed(
        self,
        method: str,
        path: str,
        body: bytes | Dict[str, Any] | None = None,
        device: "DeviceSigner" | None = None,
        *,
        json: Optional[Any] = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        accept: str = "application/json",
    ) -> Any:
        """Send an exact-byte Team Vault request signed by *device*.

        This route is deliberately separate from :meth:`_request`: httpx's
        ``json=`` parameter would serialise a second time after the signature
        was calculated.  A token refresh gets one fresh signed request; a
        timestamp refusal gets one server-clock-corrected request.  Neither
        condition enables generic retries.
        """
        if not HAS_HTTPX:
            raise RuntimeError(
                "httpx not installed. Install with: pip install 'servonaut[pro]'"
            )
        if device is None:
            raise ValueError("request_signed requires a device signer")
        if isinstance(body, dict):
            if json is not None:
                raise ValueError("request_signed accepts one JSON body")
            json, body = body, None
        if json is not None and body is not None:
            raise ValueError("request_signed accepts either json or body, not both")
        if not isinstance(path, str) or not path.startswith("/") or "#" in path:
            raise ValueError("request_signed path must be an absolute request target")
        if "%" in path:
            raise ValueError("signed request targets may not be percent-encoded")
        raw_body = (
            body
            if body is not None
            else json_module.dumps(
                json, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            if json is not None
            else b""
        )
        if not isinstance(raw_body, bytes):
            raise TypeError("request_signed body must be bytes")
        from servonaut.services.vault.crypto import request_message

        if self.before_signed is not None:
            await self.before_signed(method, path, device.device_id)

        url = f"{_api_base()}{path}"
        clock_offset = 0
        refreshed = False
        corrected_clock = False
        client_kwargs: Dict[str, Any] = {"timeout": timeout}
        if self.transport is not None:
            client_kwargs["transport"] = self.transport
        async with httpx.AsyncClient(**client_kwargs) as client:
            while True:
                timestamp = int(time.time() + clock_offset)
                nonce = os.urandom(16)
                headers = self._get_headers(path)
                headers.update(
                    {
                        "X-Servonaut-Device": device.device_id,
                        "X-Servonaut-Timestamp": str(timestamp),
                        "X-Servonaut-Nonce": base64.b64encode(nonce).decode("ascii"),
                        "X-Servonaut-Signature": base64.b64encode(
                            device.sign(
                                request_message(
                                    method, path, timestamp, nonce,
                                    device.device_id, raw_body,
                                )
                            )
                        ).decode("ascii"),
                    }
                )
                if accept != "application/json":
                    headers["Accept"] = accept
                response = await client.request(
                    method, url, headers=headers, content=raw_body
                )
                if response.status_code == 401 and not refreshed:
                    refreshed = True
                    if await self._auth.refresh_token():
                        continue
                if response.status_code >= 400:
                    error = self._parse_error(response)
                    if (
                        isinstance(error, DeviceSignatureExpiredError)
                        and not corrected_clock
                        and type((error.details or {}).get("server_time")) is int
                    ):
                        corrected_clock = True
                        clock_offset = int((error.details or {})["server_time"]) - int(time.time())
                        continue
                    raise error
                if self.after_signed is not None and 200 <= response.status_code < 300:
                    self.after_signed(method, path, device.device_id)
                return _json_or_success(response)

    async def get(self, path: str, *, timeout: float = DEFAULT_TIMEOUT_SECONDS, params: Optional[Dict[str, Any]] = None, retry_on_401: bool = True, **kwargs: Any) -> Dict[str, Any]:
        response = await self._request(
            "GET", path, timeout=timeout, params=params, retry_on_401=retry_on_401
        )
        return response.json()

    async def get_with_headers(
        self,
        path: str,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        params: Optional[Dict[str, Any]] = None,
        retry_on_401: bool = True,
    ) -> Tuple[Any, Dict[str, str]]:
        """:meth:`get`, plus the response headers (names in lower case).

        For a caller that needs the server's view of a response, e.g. its
        ``Date`` to judge an expiry by the server's clock.
        """
        response = await self._request(
            "GET", path, timeout=timeout, params=params, retry_on_401=retry_on_401
        )
        headers = {name.lower(): value for name, value in response.headers.items()}
        return response.json(), headers

    async def post(self, path: str, *, json: Optional[Any] = None, timeout: float = DEFAULT_TIMEOUT_SECONDS, retry_on_401: bool = True, **kwargs: Any) -> Dict[str, Any]:
        response = await self._request(
            "POST", path, timeout=timeout, json=json, retry_on_401=retry_on_401
        )
        return _json_or_success(response)

    async def patch(self, path: str, *, json: Optional[Any] = None, timeout: float = DEFAULT_TIMEOUT_SECONDS, retry_on_401: bool = True, **kwargs: Any) -> Dict[str, Any]:
        response = await self._request(
            "PATCH", path, timeout=timeout, json=json, retry_on_401=retry_on_401
        )
        return _json_or_success(response)

    async def put(self, path: str, *, json: Optional[Any] = None, timeout: float = DEFAULT_TIMEOUT_SECONDS, retry_on_401: bool = True, **kwargs: Any) -> Dict[str, Any]:
        response = await self._request(
            "PUT", path, timeout=timeout, json=json, retry_on_401=retry_on_401
        )
        return _json_or_success(response)

    async def delete(self, path: str, *, timeout: float = DEFAULT_TIMEOUT_SECONDS, params: Optional[Dict[str, Any]] = None, retry_on_401: bool = True, **kwargs: Any) -> Dict[str, Any]:
        response = await self._request(
            "DELETE", path, timeout=timeout, params=params, retry_on_401=retry_on_401
        )
        return _json_or_success(response)

    async def stream_sse(
        self,
        path: str,
        body: Optional[dict],
        *,
        timeout: float = LONG_TIMEOUT_SECONDS,
        method: str = "POST",
        params: Optional[Dict[str, Any]] = None,
        silence_timeout: Optional[float] = None,
        drain_terminal_error: bool = False,
    ) -> AsyncIterator[Dict[str, Any]]:
        """Stream Server-Sent Events from ``path`` with ``body``.

        ``method``/``params`` allow GET streams (findings scan
        progress); the defaults keep the original POST behaviour.
        ``silence_timeout`` overrides the heartbeat watchdog limit
        (``None`` keeps the default).
        ``drain_terminal_error`` is reserved for hosted chat's final usage
        accounting; direct consumers retain immediate terminal errors.

        Thin wrapper that delegates to
        :func:`servonaut.services.ai_sse.stream_sse` so SSE concerns
        stay in their own module. The lazy import keeps ``ai_sse`` from
        being a load-time dependency of every consumer of this client.

        Yields normalised events of shape ``{"event": str, "data": dict}``.
        ``ping`` events are absorbed inside ``ai_sse``; consumers see only
        the meaningful events.

        Errors:
        - :class:`APIError` (and subclasses) for pre-stream HTTP failures.
        - :class:`servonaut.services.ai_sse.SSEStreamError` for terminal
          ``error`` SSE events.
        - :class:`servonaut.services.ai_sse.SSEStreamDead` when no event
          arrives within the heartbeat window.
        """
        if not HAS_HTTPX:
            raise RuntimeError(
                "httpx not installed. Install with: pip install 'servonaut[pro]'"
            )
        # Lazy import to avoid circular at module load — ai_sse imports
        # this module for ``_api_base`` and ``_parse_error``.
        from servonaut.services.ai_sse import stream_sse as _stream_sse

        async for event in _stream_sse(
            self, path, body, timeout=timeout, method=method, params=params,
            silence_timeout=silence_timeout,
            drain_terminal_error=drain_terminal_error,
        ):
            yield event

    async def get_bytes(self, path: str, *, timeout: float = EXPORT_TIMEOUT_SECONDS, params: Optional[Dict[str, Any]] = None) -> Tuple[bytes, Dict[str, str]]:
        """Download raw bytes (e.g. export tarball).

        Returns (content, headers) on 200 application/gzip.
        Raises APIError if the server returns application/json (error envelope).
        """
        if not HAS_HTTPX:
            raise RuntimeError(
                "httpx not installed. Install with: pip install 'servonaut[pro]'"
            )

        url = f"{_api_base()}{path}"
        headers = self._get_headers(path)

        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.get(url, headers=headers, params=params)

            if response.status_code == 401:
                if await self._auth.refresh_token():
                    headers = self._get_headers(path)
                    response = await client.get(url, headers=headers, params=params)

            if response.status_code >= 400:
                raise self._parse_error(response)

            content_type = response.headers.get("content-type", "")
            if "application/json" in content_type:
                # Server returned a JSON body on 2xx — treat as error envelope.
                raise self._parse_error(response)

            response_headers = {k.lower(): v for k, v in response.headers.items()}
            return response.content, response_headers

    # ------------------------------------------------------------------
    # Secrets-management
    # ------------------------------------------------------------------

    async def get_team_secrets_config(
        self,
        slug: str,
    ) -> Optional[Dict[str, Any]]:
        """Fetch the team's effective :class:`SecretsConfig` from the API.

        Wire contract (the endpoint is keyed on slug, not id, because
        the rest of ``/api/v1/teams/{slug}/*`` already uses slug —
        Team::$id is a UUID anyway):

        - ``GET /api/v1/teams/{slug}/secrets-config``, Bearer auth.
        - ``200`` →  return the parsed JSON body:
          ``{"provider": "...", "config": {...}, "updated_at": "..."}``.
        - ``404`` → return ``None``. The CLI's calling layer falls
          back to the LocalProvider and clears its cached payload.
          ``not_found`` is NOT exceptional here; this is the explicit
          "no team config on file" path.
        - ``402`` → raises :class:`PaymentRequiredError`; the CLI
          surfaces the response's ``upgrade_url`` to the user.
        - ``403`` → raises :class:`ForbiddenError` (not a team
          member, OR slug doesn't exist — server collapses the two
          intentionally to prevent slug enumeration via error shape).
        - Everything else → :class:`APIError` propagates per the
          standard ``_request`` contract (refresh-on-401, rate-limit
          retry semantics, etc.).

        Slug normalisation: we reject empty/whitespace-only slugs at
        the call site rather than letting them silently hit
        ``/api/v1/teams//secrets-config`` (which would 404 against a
        non-existent route and obscure the real bug — usually a
        caller forgetting to thread the active team through).
        """
        clean = (slug or "").strip()
        if not clean:
            raise ValueError(
                "get_team_secrets_config requires a non-empty team slug; "
                "got %r" % (slug,)
            )
        # Defence-in-depth: reject anything outside the locked slug
        # shape BEFORE interpolating into the URL path. A malicious
        # slug like ``../admin/users`` would be normalised by the
        # path resolver into a wholly different route; without this
        # guard the only line of defence is the server-side
        # router (which is good but shouldn't be the only check on
        # values we control client-side). Pattern matches the
        # server-side ``TeamSlug`` constraint.
        if not _TEAM_SLUG_RE.match(clean):
            raise ValueError(
                "get_team_secrets_config slug must match "
                f"{_TEAM_SLUG_RE.pattern!r}; got %r" % (slug,)
            )
        path = f"/api/v1/teams/{clean}/secrets-config"
        try:
            return await self.get(path)
        except NotFoundError:
            # Distinguished into ``None`` for the caller's convenience —
            # they were always going to special-case 404 anyway, and
            # raising-then-catching across every consumer would just be
            # ceremony.
            logger.info(
                "get_team_secrets_config(slug=%s): server returned 404 "
                "(no team config on file) — caller should fall back to "
                "LocalProvider",
                clean,
            )
            return None

    async def get_user_secrets_config(self) -> Optional[Dict[str, Any]]:
        """Fetch the caller's personal :class:`SecretsConfig` from the API.

        The personal-scope analogue of :meth:`get_team_secrets_config`.
        There is no slug — the ``/me`` route is keyed on the bearer token,
        so the same status-code contract applies without the slug guard:

        - ``GET /api/v1/me/secrets-config``, Bearer auth.
        - ``200`` → return the parsed JSON body
          (``{"provider": ..., "config": {...}, "updated_at": ...}``;
          the body does NOT include ``user_id`` — the caller just
          proceeds).
        - ``404`` → return ``None`` ("no personal config on file"); the
          caller clears its personal cache and falls back to the
          LocalProvider / team precedence.
        - ``402`` → :class:`PaymentRequiredError` (Free tier; the CLI
          surfaces ``upgrade_url``).
        - ``403`` → :class:`ForbiddenError`.
        - Everything else → :class:`APIError` per the standard
          ``_request`` contract.
        """
        try:
            return await self.get("/api/v1/me/secrets-config")
        except NotFoundError:
            logger.info(
                "get_user_secrets_config: server returned 404 (no personal "
                "config on file) — caller should fall back to LocalProvider",
            )
            return None

    async def put_user_secrets_config(
        self,
        provider: str,
        config: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Upsert the caller's personal SecretsConfig.

        ``PUT /api/v1/me/secrets-config`` with body ``{provider, config}``.
        The server validates, upserts, audits, and returns the persisted
        ``{provider, config, updated_at, created}`` shape.

        IMPORTANT — the request body carries only the ``token_env_var``
        NAME inside ``config`` (e.g. ``{"project_id": "...",
        "token_env_var": "BWS_ACCESS_TOKEN"}``); the bws access TOKEN
        itself is never sent. It lives only in the operator's env and is
        resolved client-side at bws-invocation time. Never put the token
        value in ``config``.

        - ``200`` → the persisted body.
        - ``402`` → :class:`PaymentRequiredError` (Free tier).
        - ``403`` → :class:`ForbiddenError`.
        - ``400``/``422`` → :class:`ValidationFailedError` (bad shape).
        """
        return await self.put(
            "/api/v1/me/secrets-config",
            json={"provider": provider, "config": dict(config or {})},
        )
