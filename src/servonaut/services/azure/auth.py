"""Signing in to Azure: an app registration, or this computer's own login.

An app registration is one form post to the sign-in host of the account's
cloud. The computer's login is left to ``azure-identity``, an optional package
that is slow to import, so it is imported inside the function that needs it.
An account uses the one it asks for and never the other.

Both run on the account's sign-in thread. A token lives in memory only; a
client secret is resolved for the one request and kept nowhere.
"""

from __future__ import annotations

import asyncio
import importlib.util
import math
import os
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Optional, Tuple

from servonaut.config.azure_accounts import (
    SIGN_IN_CLIENT_SECRET,
    AzureAccountSettings,
    sign_in_problem,
)
from servonaut.config.secrets import is_secret_ref, resolve_secret
from servonaut.providers.contract import ErrorCode
from servonaut.runtime import (
    DistributionKind,
    RuntimeCapabilityError,
    RuntimeLayout,
    detect_runtime,
)
from servonaut.services.azure.endpoints import cloud, login_url, token_scope
from servonaut.services.azure.errors import (
    AzureError,
    AzureReason,
    azure_error,
    from_machine_login,
    from_token_response,
    from_transport,
)
from servonaut.services.cloud_common.sign_in_thread import (
    SharedSignIn,
    SignInInterrupted,
    SignInTimeout,
)

# A token this close to its end is replaced before it is used.
_EXPIRY_MARGIN_SECONDS = 300.0
_REQUIREMENT = "azure-identity"
_EXTRA = "azure"


class IdentityKind(str, Enum):
    """Which identity a token belongs to, as far as the sign-in tells."""

    APP_REGISTRATION = "app_registration"
    ENVIRONMENT = "environment"
    WORKLOAD_IDENTITY = "workload_identity"
    MANAGED_IDENTITY = "managed_identity"
    SHARED_TOKEN_CACHE = "shared_token_cache"
    VISUAL_STUDIO_CODE = "visual_studio_code"
    AZURE_CLI = "azure_cli"
    POWERSHELL = "powershell"
    DEVELOPER_CLI = "developer_cli"
    UNKNOWN = "unknown"


# The member of the library's chain that answered, by its class name.
_CHAIN_MEMBERS = {
    "EnvironmentCredential": IdentityKind.ENVIRONMENT,
    "WorkloadIdentityCredential": IdentityKind.WORKLOAD_IDENTITY,
    "ManagedIdentityCredential": IdentityKind.MANAGED_IDENTITY,
    "SharedTokenCacheCredential": IdentityKind.SHARED_TOKEN_CACHE,
    "VisualStudioCodeCredential": IdentityKind.VISUAL_STUDIO_CODE,
    "AzureCliCredential": IdentityKind.AZURE_CLI,
    "AzurePowerShellCredential": IdentityKind.POWERSHELL,
    "AzureDeveloperCliCredential": IdentityKind.DEVELOPER_CLI,
}


@dataclass(frozen=True)
class _Session:
    token: str = field(repr=False)
    expires_on: float
    identity: IdentityKind
    # The library's credential, asked again when the token nears its end. It
    # keeps tokens of its own, so forgetting a session drops it too.
    credential: Any = field(default=None, repr=False)

    def is_fresh(self) -> bool:
        return self.expires_on - _EXPIRY_MARGIN_SECONDS > time.time()


class TokenSource:
    """Management tokens for one account.

    Callers of any event loop share one sign-in at a time.
    """

    def __init__(
        self, settings: AzureAccountSettings, *, timeout_seconds: float,
        request_timeout_seconds: float, transport: Optional[Any] = None,
    ) -> None:
        """Remember how to sign in; nothing is read until the first token.

        Args:
            settings: The account.
            timeout_seconds: How long a caller waits for a sign-in.
            request_timeout_seconds: The longest one request of it may take.
            transport: An ``httpx.AsyncBaseTransport`` for the app
                registration's request; the default is the network.
        """
        self._settings = settings
        self._timeout = timeout_seconds
        self._request_timeout = request_timeout_seconds
        self._transport = transport
        self.kind = settings.sign_in
        self._shared: "SharedSignIn[_Session]" = SharedSignIn(
            self._sign_in, is_valid=_Session.is_fresh,
            timeout_seconds=timeout_seconds, thread_name="azure-sign-in",
        )

    async def token(self) -> str:
        """A token for the management API.

        Raises:
            AzureError: The settings cannot work, or the sign-in failed.
        """
        return (await self._session()).token

    async def identity(self) -> IdentityKind:
        """Which identity the current token belongs to; signs in if need be.

        Raises:
            AzureError: As :meth:`token`.
        """
        return (await self._session()).identity

    def forget(self) -> None:
        """Sign in from nothing at the next call."""
        self._shared.forget()

    async def _session(self) -> _Session:
        problem = _settings_problem(self._settings)
        if problem is not None:
            raise AzureError(
                ErrorCode.INVALID_SETTINGS, problem, reason=AzureReason.SETTINGS_PROBLEM,
            )
        try:
            return await self._shared.session()
        except SignInTimeout:
            raise azure_error(AzureReason.SIGN_IN_TIMEOUT) from None
        except SignInInterrupted:
            raise azure_error(AzureReason.OTHER) from None

    def _sign_in(self, previous: Optional[_Session]) -> _Session:
        """Blocking; runs on the sign-in thread."""
        try:
            if self.kind == SIGN_IN_CLIENT_SECRET:
                return asyncio.run(self._client_secret_session())
            return self._machine_session(previous)
        except AzureError:
            raise
        except Exception as exc:  # the libraries raise more than their own errors
            failure = from_transport(exc)
        # Raised out here so that it does not carry the library's error, which
        # can hold the request and with it the secret.
        raise failure

    async def _client_secret_session(self) -> _Session:
        secret = _resolved_secret(self._settings.client_secret)
        if not secret:
            raise azure_error(AzureReason.SECRET_NOT_READABLE)
        # An error raised here keeps this frame's variables: neither the secret
        # nor the answer, which may repeat it, is among them.
        result = _read_token_answer(*await asyncio.wait_for(
            self._token_request(secret), self._timeout
        ))
        del secret
        if isinstance(result, AzureError):
            raise result
        return result

    async def _token_request(self, secret: str) -> Tuple[int, Any, Mapping[str, str]]:
        """Post the secret to the cloud's sign-in host, and nowhere else."""
        import httpx

        settings = self._settings
        url = f"{login_url(settings.cloud)}/{settings.tenant_id}/oauth2/v2.0/token"
        form = {
            "grant_type": "client_credentials",
            "client_id": settings.client_id,
            "client_secret": secret,
            "scope": token_scope(settings.cloud),
        }
        async with httpx.AsyncClient(
            transport=self._transport, timeout=self._request_timeout, follow_redirects=False,
        ) as client:
            response = await client.post(url, data=form)
        try:
            body = response.json()
        except (ValueError, RecursionError):
            body = None
        return response.status_code, body, response.headers

    def _machine_session(self, previous: Optional[_Session]) -> _Session:
        try:
            from azure.core.exceptions import ClientAuthenticationError
            from azure.identity import DefaultAzureCredential
        except ImportError:
            raise azure_error(AzureReason.SIGN_IN_PACKAGE_MISSING) from None

        credential = previous.credential if previous is not None else None
        if credential is None:
            credential = DefaultAzureCredential(**self._chain_options())
        tenant = self._settings.tenant_id
        try:
            token = credential.get_token(
                token_scope(self._settings.cloud), **({"tenant_id": tenant} if tenant else {})
            )
        except ClientAuthenticationError as exc:
            raise from_machine_login(str(exc)) from None
        # The library names the member that answered nowhere else than in a log.
        member = getattr(credential, "_successful_credential", None)
        return _Session(
            token.token, float(token.expires_on),
            _CHAIN_MEMBERS.get(type(member).__name__, IdentityKind.UNKNOWN), credential,
        )

    def _chain_options(self) -> "dict[str, Any]":
        """No browser and no broker: neither may open a window.

        Without the two timeouts a metadata address that never answers holds
        the sign-in for minutes.
        """
        options: "dict[str, Any]" = {
            "exclude_interactive_browser_credential": True,
            "exclude_broker_credential": True,
            "authority": cloud(self._settings.cloud).login_host,
            "read_timeout": self._request_timeout,
            "connection_timeout": self._request_timeout,
            "process_timeout": max(1, math.ceil(self._timeout)),
        }
        if self._settings.tenant_id:
            options["additionally_allowed_tenants"] = [self._settings.tenant_id]
        return options


def sign_in_available() -> bool:
    """Whether the sign-in library is installed. Imports nothing of it."""
    try:
        return importlib.util.find_spec("azure.identity") is not None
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
    return " ".join(argv)


def secret_values(settings: AzureAccountSettings) -> Tuple[str, ...]:
    """What a message about this account must never show.

    A secret kept in something that is no regular file is not read: this may
    run on the interface thread.
    """
    reference = settings.client_secret
    if reference.startswith("file:") and not os.path.isfile(os.path.expanduser(reference[5:])):
        resolved = ""
    else:
        resolved = _resolved_secret(reference)
    written = reference if is_secret_ref(reference) else ""
    return tuple(dict.fromkeys(value for value in (resolved, written) if value))


def _settings_problem(settings: AzureAccountSettings) -> Optional[str]:
    """Why no sign-in may be tried, or None."""
    problem = sign_in_problem(settings)
    if problem is not None:
        return problem
    try:
        cloud(settings.cloud)  # no address is worked out for an unknown one
    except ValueError as exc:
        return str(exc)
    return None


def _resolved_secret(reference: str) -> str:
    """The secret a config value stands for; empty when it cannot be read."""
    try:
        return resolve_secret(reference, warn_unreadable=False).strip()
    except (ValueError, RuntimeError):  # not text, or a path without a home
        return ""


def _read_token_answer(
    status: int, body: Any, headers: Mapping[str, str],
) -> "_Session | AzureError":
    """The session in the sign-in host's answer, or why there is none."""
    if status != 200:
        return from_token_response(status, body, headers)
    token = body.get("access_token") if isinstance(body, Mapping) else None
    lifetime = body.get("expires_in") if isinstance(body, Mapping) else None
    if isinstance(lifetime, str) and lifetime.isascii() and lifetime.isdigit():
        lifetime = int(lifetime)
    # The token becomes a header value.
    if not (
        isinstance(token, str) and token and token.isascii() and token.isprintable()
        and " " not in token
        and type(lifetime) is int and 0 < lifetime < 10**9
    ):
        return azure_error(AzureReason.BAD_ANSWER)
    return _Session(token, time.time() + lifetime, IdentityKind.APP_REGISTRATION)
