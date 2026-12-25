"""What can go wrong with Azure, as the provider contract's errors.

Every error carries an :class:`AzureReason`, so a screen can word it for
itself; the message is the English sentence for everything else. Azure's own
texts are never shown: they can name identities, requests and tokens. Only an
error code, an ``AADSTS`` number and a subscription id are taken from them.
"""

from __future__ import annotations

import math
import os
import re
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple

from servonaut.config.azure_accounts import SIGN_IN_MACHINE, SUBSCRIPTION_ID_RE
from servonaut.providers.contract import ErrorCode, ProviderError
from servonaut.services.cloud_common.transport_errors import (
    TransportFailure,
    retry_after_header,
    transport_failure,
)
from servonaut.utils.endpoints import EndpointOverrideError

# What kind of call an answer belongs to; it decides what 403 and 404 mean.
CALL_LIST = "list"
CALL_READ = "read"
CALL_POWER = "power"
CALL_CHECK = "check"

# Used when Azure limits requests without saying for how long.
DEFAULT_RETRY_AFTER_SECONDS = 60.0

# With this set, azure-identity asks for a token of the login's own directory.
TENANT_IGNORED_ENV = "AZURE_IDENTITY_DISABLE_MULTITENANTAUTH"

# No dots: Azure's codes have none, and a token is made of parts joined by them.
_CODE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,59}")
_AADSTS_RE = re.compile(r"AADSTS(\d{4,9})(?!\d)")
_CAPACITY_CODES = frozenset((
    "SkuNotAvailable", "AllocationFailed", "ZonalAllocationFailed",
    "OverconstrainedAllocationRequest", "OverconstrainedZonalAllocationRequest",
))
_THROTTLE_CODES = frozenset(("TooManyRequests", "SubscriptionRequestsThrottled", "RateLimiting"))
_BUSY_CODES = frozenset(("Conflict",))


class AzureReason(str, Enum):
    SIGN_IN_PACKAGE_MISSING = "sign_in_package_missing"
    NO_MACHINE_LOGIN = "no_machine_login"
    SIGN_IN_TIMEOUT = "sign_in_timeout"
    SIGN_IN_REFUSED = "sign_in_refused"
    INVALID_SECRET = "invalid_secret"
    EXPIRED_SECRET = "expired_secret"
    SECRET_NOT_READABLE = "secret_not_readable"
    APP_NOT_IN_TENANT = "app_not_in_tenant"
    TENANT_NOT_FOUND = "tenant_not_found"
    WRONG_TENANT = "wrong_tenant"
    NO_ROLE = "no_role"
    NO_POWER_ROLE = "no_power_role"
    NO_SUBSCRIPTION_ACCESS = "no_subscription_access"
    SUBSCRIPTION_NOT_FOUND = "subscription_not_found"
    SUBSCRIPTION_DISABLED = "subscription_disabled"
    SUBSCRIPTION_WARNED = "subscription_warned"
    SUBSCRIPTION_DELETED = "subscription_deleted"
    SUBSCRIPTION_READ_ONLY = "subscription_read_only"
    PROVIDER_NOT_REGISTERED = "provider_not_registered"
    RATE_LIMITED = "rate_limited"
    NO_CAPACITY = "no_capacity"
    BUSY = "busy"
    NOT_ALLOWED_NOW = "not_allowed_now"
    SETTINGS_PROBLEM = "settings_problem"
    SERVER_NOT_FOUND = "server_not_found"
    NO_VM_ID = "no_vm_id"
    TLS = "tls"
    TIMEOUT = "timeout"
    UNREACHABLE = "unreachable"
    BAD_ANSWER = "bad_answer"
    OTHER = "other"


_R = AzureReason
_NO_ANSWER = "Azure did not answer. Check the network."
_SENTENCES: Dict[AzureReason, Tuple[ErrorCode, str]] = {
    _R.SIGN_IN_PACKAGE_MISSING: (
        ErrorCode.INVALID_SETTINGS,
        "Azure sign-in support is not installed. Run the install command shown in "
        "Settings, Azure, or switch the account to an app registration.",
    ),
    _R.NO_MACHINE_LOGIN: (
        ErrorCode.AUTH_FAILED,
        "No Azure login was found on this computer. Run az login, then test again.",
    ),
    _R.SIGN_IN_TIMEOUT: (
        ErrorCode.PROVIDER_UNAVAILABLE,
        "Azure sign-in did not answer in time. Check the network, then try again.",
    ),
    _R.SIGN_IN_REFUSED: (
        ErrorCode.AUTH_FAILED, "Azure did not accept the login. Sign in again, then test.",
    ),
    _R.INVALID_SECRET: (
        ErrorCode.AUTH_FAILED,
        "Azure refused the client secret. Paste the secret's value, not its ID.",
    ),
    _R.EXPIRED_SECRET: (
        ErrorCode.AUTH_FAILED,
        "The client secret has expired. Create a new secret in the app registration "
        "and save it here.",
    ),
    _R.SECRET_NOT_READABLE: (
        ErrorCode.INVALID_SETTINGS,
        "The client secret could not be read. Set the environment variable or fix the "
        "file path.",
    ),
    _R.APP_NOT_IN_TENANT: (
        ErrorCode.AUTH_FAILED,
        "This application ID does not exist in this directory. Check the application "
        "(client) ID and the directory (tenant) ID.",
    ),
    _R.TENANT_NOT_FOUND: (
        ErrorCode.AUTH_FAILED,
        "Azure does not know this directory (tenant) ID. Check the ID; a government or "
        "China directory needs the matching cloud setting.",
    ),
    _R.WRONG_TENANT: (
        ErrorCode.AUTH_FAILED,
        "This login belongs to a different directory than the subscription. Enter the "
        "subscription's directory (tenant) ID in the account, or run az login --tenant.",
    ),
    _R.NO_ROLE: (
        ErrorCode.PERMISSION_DENIED,
        "This login may not read virtual machines here. Assign the Reader role.",
    ),
    _R.NO_POWER_ROLE: (
        ErrorCode.PERMISSION_DENIED,
        "This login may not start, stop or restart this server. Assign the power role "
        "from the Azure documentation page.",
    ),
    _R.NO_SUBSCRIPTION_ACCESS: (
        ErrorCode.PERMISSION_DENIED,
        "No access to this subscription, or it is not in this directory. Assign the "
        "Reader role on the subscription, or check the ID and the directory.",
    ),
    _R.SUBSCRIPTION_NOT_FOUND: (
        ErrorCode.NOT_FOUND,
        "Azure does not know this subscription. Check the subscription ID.",
    ),
    _R.SUBSCRIPTION_DISABLED: (
        ErrorCode.CONFLICT,
        "This subscription is disabled. Re-enable it in the Azure portal.",
    ),
    _R.SUBSCRIPTION_WARNED: (
        ErrorCode.CONFLICT,
        "Azure has put a warning on this subscription and made it read-only, so its "
        "servers cannot be started, stopped or restarted. See the subscription in the "
        "Azure portal.",
    ),
    _R.SUBSCRIPTION_DELETED: (
        ErrorCode.CONFLICT,
        "This subscription has been deleted. Remove it from the account in Settings, Azure.",
    ),
    _R.SUBSCRIPTION_READ_ONLY: (
        ErrorCode.CONFLICT,
        "Azure has made this subscription read-only (it is disabled, expired or has a "
        "warning), so its servers cannot be started, stopped or restarted. See the "
        "subscription in the Azure portal.",
    ),
    _R.PROVIDER_NOT_REGISTERED: (
        ErrorCode.INVALID_SETTINGS,
        "Resource Graph is not registered in this subscription. Register "
        "Microsoft.ResourceGraph in the subscription.",
    ),
    _R.RATE_LIMITED: (
        ErrorCode.RATE_LIMITED, "Azure is limiting requests. Try again in {seconds} seconds.",
    ),
    _R.NO_CAPACITY: (
        ErrorCode.PROVIDER_UNAVAILABLE,
        "Azure has no free capacity for this size in this region right now. Try later, "
        "or change the size or region in Azure.",
    ),
    _R.BUSY: (
        ErrorCode.CONFLICT,
        "Azure cannot do this while the server is in its current state. Wait for the "
        "running operation, then try again.",
    ),
    _R.NOT_ALLOWED_NOW: (
        ErrorCode.CONFLICT,
        "Azure refused this for now. Either another operation is still running on the "
        "server, or a limit (quota) of the subscription is reached. Wait a moment and "
        "try again; if it happens again, check the quotas in the Azure portal.",
    ),
    _R.SETTINGS_PROBLEM: (
        ErrorCode.INVALID_SETTINGS,
        "The settings of this Azure account are not complete. Check them in Settings, Azure.",
    ),
    _R.SERVER_NOT_FOUND: (
        ErrorCode.NOT_FOUND, "This server no longer exists in Azure. Refresh the list.",
    ),
    _R.NO_VM_ID: (
        ErrorCode.INTERNAL,
        "Virtual machines without an ID are not listed: {detail}. Usually they are "
        "still being created; refresh later.",
    ),
    _R.TLS: (
        ErrorCode.PROVIDER_UNAVAILABLE,
        "The secure connection to Azure failed. Check the proxy and the certificates.",
    ),
    _R.TIMEOUT: (ErrorCode.PROVIDER_UNAVAILABLE, _NO_ANSWER),
    _R.UNREACHABLE: (ErrorCode.PROVIDER_UNAVAILABLE, _NO_ANSWER),
    _R.BAD_ANSWER: (
        ErrorCode.INTERNAL, "Azure's answer could not be read. Please report this problem.",
    ),
    _R.OTHER: (ErrorCode.PROVIDER_UNAVAILABLE, "Azure had a problem. Try again later."),
}

# The reasons whose sentence says "this subscription" or "here".
_ABOUT_SUBSCRIPTION = frozenset((
    _R.NO_ROLE, _R.NO_POWER_ROLE, _R.NO_SUBSCRIPTION_ACCESS, _R.SUBSCRIPTION_NOT_FOUND,
    _R.SUBSCRIPTION_DISABLED, _R.SUBSCRIPTION_WARNED, _R.SUBSCRIPTION_DELETED,
    _R.SUBSCRIPTION_READ_ONLY, _R.PROVIDER_NOT_REGISTERED,
))
_SECRET_NUMBERS = {
    7000215: _R.INVALID_SECRET,
    7000222: _R.EXPIRED_SECRET,
    700016: _R.APP_NOT_IN_TENANT,
    90002: _R.TENANT_NOT_FOUND,
    900023: _R.TENANT_NOT_FOUND,
}


class AzureError(ProviderError):
    """An Azure failure.

    Attributes:
        reason: Which failure it is.
        detail: The ``AADSTS`` number of a sign-in failure, the count for
            ``NO_VM_ID``, else Azure's error code; may be empty.
    """

    def __init__(
        self, code: ErrorCode, message: str, *, reason: AzureReason,
        detail: str = "", retry_after_seconds: Optional[float] = None,
    ) -> None:
        super().__init__(code, message, retry_after_seconds=retry_after_seconds)
        self.reason = reason
        self.detail = detail


def azure_error(
    reason: AzureReason, *, detail: str = "", subscription: str = "",
    retry_after_seconds: Optional[float] = None,
) -> AzureError:
    """The error for *reason* with its usual code and sentence.

    Args:
        detail: See :class:`AzureError`.
        subscription: Named in the message where the sentence is about one.
        retry_after_seconds: Only used for ``RATE_LIMITED``.
    """
    code, sentence = _SENTENCES[reason]
    if reason is _R.RATE_LIMITED:
        retry_after_seconds = retry_after_seconds or DEFAULT_RETRY_AFTER_SECONDS
        sentence = sentence.format(seconds=math.ceil(retry_after_seconds))
    else:
        retry_after_seconds = None
        if reason is _R.NO_VM_ID:
            sentence = sentence.format(detail=detail)
    if reason in _ABOUT_SUBSCRIPTION and SUBSCRIPTION_ID_RE.fullmatch(subscription):
        sentence = f"{sentence} (Subscription: {subscription})"
    return AzureError(
        code, sentence, reason=reason, detail=detail, retry_after_seconds=retry_after_seconds,
    )


def tenant_is_ignored(sign_in: str, tenant_id: str) -> bool:
    """Whether the account names a directory that the sign-in will not ask for."""
    return bool(
        sign_in == SIGN_IN_MACHINE and tenant_id and os.environ.get(TENANT_IGNORED_ENV)
    )


def from_response(
    status: int, body: Any, headers: Mapping[str, str], *, call: str,
    subscription: str = "", tenant_ignored: bool = False,
) -> AzureError:
    """The error for an answer of the management API.

    Also for a failed operation, whose answer carries the ``error`` object
    under a success status.

    Args:
        status: The HTTP status.
        body: The decoded body; anything is accepted.
        headers: The response headers.
        call: ``CALL_LIST``, ``CALL_READ``, ``CALL_POWER`` or ``CALL_CHECK``.
        subscription: The subscription the call was about, if only one.
        tenant_ignored: See :func:`tenant_is_ignored`.
    """
    codes = error_codes(body)
    reason = _reason_of(status, frozenset(codes), call)
    error = azure_error(
        reason, detail=codes[0] if codes else "", subscription=subscription,
        retry_after_seconds=retry_after_header(headers),
    )
    if reason is _R.BAD_ANSWER:
        error = _unexpected(status, error.detail)
    elif reason is _R.WRONG_TENANT and tenant_ignored:
        error = _with_note(
            error,
            f"{TENANT_IGNORED_ENV} is set, so the account's directory ID is ignored. "
            "Unset it and start Servonaut again.",
        )
    return error


def from_token_response(
    status: int, body: Any, headers: Optional[Mapping[str, str]] = None,
) -> AzureError:
    """The error for a refused client-secret sign-in."""
    if status == 429:
        return azure_error(
            _R.RATE_LIMITED, retry_after_seconds=retry_after_header(headers or {}),
        )
    if status >= 500:
        return azure_error(_R.OTHER)
    number = _aadsts_number(body)
    if number is None:
        return azure_error(_R.SIGN_IN_REFUSED) if 400 <= status < 500 else _unexpected(status, "")
    reason = _SECRET_NUMBERS.get(number)
    if reason is not None:
        return azure_error(reason, detail=str(number))
    return AzureError(
        ErrorCode.AUTH_FAILED,
        f"Azure refused the sign-in (AADSTS{number}). Look up the number in Microsoft's "
        "error list.",
        reason=_R.SIGN_IN_REFUSED, detail=str(number),
    )


def from_machine_login(text: str) -> AzureError:
    """The error for a machine login that gave no token.

    Args:
        text: The sign-in library's message; only an ``AADSTS`` number is taken.
    """
    found = _AADSTS_RE.search(text)
    if found is None:
        return azure_error(_R.NO_MACHINE_LOGIN)
    return AzureError(
        ErrorCode.AUTH_FAILED,
        f"The Azure login on this computer was not accepted (AADSTS{found.group(1)}). "
        "Run az login, then test again.",
        reason=_R.NO_MACHINE_LOGIN, detail=found.group(1),
    )


def from_transport(exc: BaseException) -> AzureError:
    """The error for a request that got no answer."""
    if isinstance(exc, EndpointOverrideError):
        # Names the variable, never its value.
        return AzureError(ErrorCode.INVALID_SETTINGS, str(exc), reason=_R.OTHER)
    failure = transport_failure(exc)
    if failure is TransportFailure.TLS:
        return azure_error(_R.TLS)
    if failure is TransportFailure.TIMEOUT:
        return azure_error(_R.TIMEOUT)
    if failure is TransportFailure.UNREACHABLE:
        return azure_error(_R.UNREACHABLE)
    return AzureError(
        ErrorCode.INTERNAL, f"Talking to Azure failed ({type(exc).__name__}).", reason=_R.OTHER,
    )


def error_codes(body: Any) -> Tuple[str, ...]:
    """The error's code, then those of its details; only code-shaped values."""
    error = body.get("error") if isinstance(body, Mapping) else None
    if not isinstance(error, Mapping):
        return ()
    details = error.get("details")
    entries: List[Any] = [error] + (details if isinstance(details, list) else [])
    codes = (entry.get("code") for entry in entries if isinstance(entry, Mapping))
    return tuple(code for code in codes if isinstance(code, str) and _CODE_RE.fullmatch(code))


def _reason_of(status: int, codes: FrozenSet[str], call: str) -> AzureReason:
    """The codes are looked at before the status: they say more."""
    # A write answers 409, which would read as a server that is busy. Azure sends
    # this code whatever made the subscription read-only.
    if "ReadOnlyDisabledSubscription" in codes:
        return _R.SUBSCRIPTION_READ_ONLY
    if status == 429 or codes & _THROTTLE_CODES:
        return _R.RATE_LIMITED
    if "MissingSubscriptionRegistration" in codes:
        return _R.PROVIDER_NOT_REGISTERED
    if "SubscriptionNotFound" in codes:
        return _R.SUBSCRIPTION_NOT_FOUND
    if "InvalidAuthenticationTokenTenant" in codes:
        return _R.WRONG_TENANT
    if status == 401:
        return _R.SIGN_IN_REFUSED
    if codes & _CAPACITY_CODES:
        return _R.NO_CAPACITY
    # Also Azure's code for a reached quota, so it does not only mean "wait".
    if "OperationNotAllowed" in codes and (call == CALL_POWER or status == 409):
        return _R.NOT_ALLOWED_NOW
    if status == 403 or "AuthorizationFailed" in codes:
        return _R.NO_POWER_ROLE if call == CALL_POWER else _R.NO_ROLE
    return _reason_of_state(status, codes, call)


def _reason_of_state(status: int, codes: FrozenSet[str], call: str) -> AzureReason:
    if status == 404 and call in (CALL_READ, CALL_POWER):
        return _R.SERVER_NOT_FOUND
    if status == 409 or (call == CALL_POWER and codes & _BUSY_CODES):
        return _R.BUSY
    # A success status here is an operation that failed.
    if status >= 500 or (call == CALL_POWER and status < 400):
        return _R.OTHER
    return _R.BAD_ANSWER


def _unexpected(status: int, detail: str) -> AzureError:
    shown = f"HTTP {status}, {detail}" if detail else f"HTTP {status}"
    return _with_note(azure_error(_R.BAD_ANSWER, detail=detail), f"({shown})")


def _with_note(error: AzureError, note: str) -> AzureError:
    return AzureError(
        error.code, f"{error.message} {note}", reason=error.reason, detail=error.detail,
    )


def _aadsts_number(body: Any) -> Optional[int]:
    """The first ``error_codes`` entry, else the number in the description."""
    if not isinstance(body, Mapping):
        return None
    numbers = body.get("error_codes")
    for number in numbers if isinstance(numbers, list) else []:
        if type(number) is int and 0 < number < 10**9:
            return number
    description = body.get("error_description")
    found = _AADSTS_RE.search(description) if isinstance(description, str) else None
    return int(found.group(1)) if found else None
