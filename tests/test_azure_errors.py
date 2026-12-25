"""Azure failures become contract errors with a reason and a safe sentence."""

from __future__ import annotations

import ssl

import httpx
import pytest

from servonaut.providers.contract import ErrorCode, ProviderError
from servonaut.services.azure import errors
from servonaut.services.azure.errors import AzureError, AzureReason as R
from servonaut.utils.endpoints import EndpointOverrideError

SUB = "11111111-2222-3333-4444-555555555555"  # leak-guard:allow, a made-up ID
# What Azure's own texts carry and no message may repeat.
TOKEN = "eyJ0eXAiOiJKV1QifQ.eyJhdWQiOiJ4In0.c2lnbmF0dXJlLXZhbHVl"
SECRET = "made~up-client.secret_value"
REQUEST = f"/subscriptions/{SUB}/resourceGroups/rg-a/providers/Microsoft.Compute/x"
AZURE_TEXT = f"The client with token {TOKEN} and secret {SECRET} may not call {REQUEST}"


def body(code: str = "Nope", *detail_codes: str) -> dict:
    error: dict = {"code": code, "message": AZURE_TEXT}
    if detail_codes:
        error["details"] = [{"code": item, "message": AZURE_TEXT} for item in detail_codes]
    return {"error": error}


def answer(status: int, payload=None, call: str = "list", headers=None, **kwargs) -> AzureError:
    return errors.from_response(status, payload, headers or {}, call=call, **kwargs)


def token_body(*numbers: int) -> dict:
    return {
        "error": "invalid_client", "error_codes": list(numbers),
        "error_description": f"AADSTS{numbers[0] if numbers else ''}: {AZURE_TEXT}",
        "trace_id": "trace-1",
    }


def assert_safe(error: AzureError) -> None:
    shown = f"{error.message} {error.detail} {error!r} {error.args}"
    for private in (TOKEN, SECRET, REQUEST, "trace-1"):
        assert private not in shown
    assert len(error.message) < 400


# One case for each row of the error table, in the table's order.
ROWS = {
    "package missing": (
        lambda: errors.azure_error(R.SIGN_IN_PACKAGE_MISSING),
        R.SIGN_IN_PACKAGE_MISSING, ErrorCode.INVALID_SETTINGS, "install command",
    ),
    "no login": (
        lambda: errors.from_machine_login(f"DefaultAzureCredential failed. {AZURE_TEXT}"),
        R.NO_MACHINE_LOGIN, ErrorCode.AUTH_FAILED, "az login",
    ),
    "sign-in too slow": (
        lambda: errors.azure_error(R.SIGN_IN_TIMEOUT),
        R.SIGN_IN_TIMEOUT, ErrorCode.PROVIDER_UNAVAILABLE, "in time",
    ),
    "wrong secret": (
        lambda: errors.from_token_response(401, token_body(7000215)),
        R.INVALID_SECRET, ErrorCode.AUTH_FAILED, "value, not its ID",
    ),
    "expired secret": (
        lambda: errors.from_token_response(401, token_body(7000222)),
        R.EXPIRED_SECRET, ErrorCode.AUTH_FAILED, "expired",
    ),
    "unreadable secret": (
        lambda: errors.azure_error(R.SECRET_NOT_READABLE),
        R.SECRET_NOT_READABLE, ErrorCode.INVALID_SETTINGS, "environment variable",
    ),
    "application not in the directory": (
        lambda: errors.from_token_response(400, token_body(700016)),
        R.APP_NOT_IN_TENANT, ErrorCode.AUTH_FAILED, "application ID",
    ),
    "unknown directory": (
        lambda: errors.from_token_response(400, token_body(90002)),
        R.TENANT_NOT_FOUND, ErrorCode.AUTH_FAILED, "cloud setting",
    ),
    "badly formed directory": (
        lambda: errors.from_token_response(400, token_body(900023)),
        R.TENANT_NOT_FOUND, ErrorCode.AUTH_FAILED, "cloud setting",
    ),
    "another sign-in refusal": (
        lambda: errors.from_token_response(400, token_body(53003)),
        R.SIGN_IN_REFUSED, ErrorCode.AUTH_FAILED, "AADSTS53003",
    ),
    "token of another directory": (
        lambda: answer(401, body("InvalidAuthenticationTokenTenant")),
        R.WRONG_TENANT, ErrorCode.AUTH_FAILED, "different directory",
    ),
    "token rejected": (
        lambda: answer(401, body("ExpiredAuthenticationToken")),
        R.SIGN_IN_REFUSED, ErrorCode.AUTH_FAILED, "Sign in again",
    ),
    "subscription not visible": (
        lambda: errors.azure_error(R.NO_SUBSCRIPTION_ACCESS, subscription=SUB),
        R.NO_SUBSCRIPTION_ACCESS, ErrorCode.PERMISSION_DENIED, SUB,
    ),
    "subscription unknown": (
        lambda: answer(404, body("SubscriptionNotFound")),
        R.SUBSCRIPTION_NOT_FOUND, ErrorCode.NOT_FOUND, "subscription ID",
    ),
    "subscription disabled": (
        lambda: errors.azure_error(R.SUBSCRIPTION_DISABLED),
        R.SUBSCRIPTION_DISABLED, ErrorCode.CONFLICT, "disabled",
    ),
    "no read role": (
        lambda: answer(403, body("AuthorizationFailed"), "read"),
        R.NO_ROLE, ErrorCode.PERMISSION_DENIED, "Reader",
    ),
    "no power role": (
        lambda: answer(403, body("AuthorizationFailed"), "power"),
        R.NO_POWER_ROLE, ErrorCode.PERMISSION_DENIED, "power role",
    ),
    "provider not registered": (
        lambda: answer(409, body("MissingSubscriptionRegistration")),
        R.PROVIDER_NOT_REGISTERED, ErrorCode.INVALID_SETTINGS, "Microsoft.ResourceGraph",
    ),
    "rate limit": (
        lambda: answer(429, body(), headers={"Retry-After": "17"}),
        R.RATE_LIMITED, ErrorCode.RATE_LIMITED, "17 seconds",
    ),
    "compute rate limit": (
        lambda: answer(409, body("OperationNotAllowed", "TooManyRequests"), "power"),
        R.RATE_LIMITED, ErrorCode.RATE_LIMITED, "60 seconds",
    ),
    "no capacity": (
        lambda: answer(200, body("AllocationFailed"), "power"),
        R.NO_CAPACITY, ErrorCode.PROVIDER_UNAVAILABLE, "capacity",
    ),
    "busy": (
        lambda: answer(409, body("Conflict"), "power"),
        R.BUSY, ErrorCode.CONFLICT, "current state",
    ),
    "operation not allowed or quota reached": (
        lambda: answer(409, body("OperationNotAllowed"), "power"),
        R.NOT_ALLOWED_NOW, ErrorCode.CONFLICT, "quota",
    ),
    "failed operation on a busy server": (
        lambda: answer(200, body("Conflict"), "power"),
        R.BUSY, ErrorCode.CONFLICT, "current state",
    ),
    "server gone": (
        lambda: answer(404, body("ResourceNotFound"), "power"),
        R.SERVER_NOT_FOUND, ErrorCode.NOT_FOUND, "no longer exists",
    ),
    "machines without id": (
        lambda: errors.azure_error(R.NO_VM_ID, detail="2"),
        R.NO_VM_ID, ErrorCode.INTERNAL, "not listed: 2.",
    ),
    "certificate": (
        lambda: errors.from_transport(ssl.SSLError(AZURE_TEXT)),
        R.TLS, ErrorCode.PROVIDER_UNAVAILABLE, "certificates",
    ),
    "timeout": (
        lambda: errors.from_transport(httpx.ReadTimeout(AZURE_TEXT)),
        R.TIMEOUT, ErrorCode.PROVIDER_UNAVAILABLE, "did not answer",
    ),
    "no route": (
        lambda: errors.from_transport(httpx.ConnectError(AZURE_TEXT)),
        R.UNREACHABLE, ErrorCode.PROVIDER_UNAVAILABLE, "did not answer",
    ),
    "server error": (
        lambda: answer(503, "<html>"),
        R.OTHER, ErrorCode.PROVIDER_UNAVAILABLE, "Try again later",
    ),
    "refused query": (
        lambda: answer(400, body("BadRequest")),
        R.BAD_ANSWER, ErrorCode.INTERNAL, "(HTTP 400, BadRequest)",
    ),
}


@pytest.mark.parametrize("make,reason,code,words", ROWS.values(), ids=ROWS.keys())
def test_each_row_of_the_error_table(make, reason, code, words) -> None:
    error = make()

    assert isinstance(error, ProviderError)
    assert (error.reason, error.code) == (reason, code)
    assert words in error.message
    assert_safe(error)


def test_every_reason_has_a_sentence() -> None:
    for reason in R:
        error = errors.azure_error(reason, detail="1")

        assert error.message and "{" not in error.message


@pytest.mark.parametrize("status,payload,call,reason", [
    (403, None, "list", R.NO_ROLE),
    (403, "<html>", "check", R.NO_ROLE),
    (200, body("AuthorizationFailed"), "power", R.NO_POWER_ROLE),
    (404, body(), "list", R.BAD_ANSWER),
    (404, body(), "check", R.BAD_ANSWER),
    (400, body("OperationNotAllowed"), "power", R.NOT_ALLOWED_NOW),
    (200, body("OperationNotAllowed"), "power", R.NOT_ALLOWED_NOW),
    (403, body("OperationNotAllowed"), "power", R.NOT_ALLOWED_NOW),
    (409, None, "power", R.BUSY),
    (409, body("SomethingElse"), "power", R.BUSY),
    (409, body("ReadOnlyDisabledSubscription"), "power", R.SUBSCRIPTION_READ_ONLY),
    (409, body("ReadOnlyDisabledSubscription"), "list", R.SUBSCRIPTION_READ_ONLY),
    (403, body("ReadOnlyDisabledSubscription"), "read", R.SUBSCRIPTION_READ_ONLY),
    (200, body("ReadOnlyDisabledSubscription"), "check", R.SUBSCRIPTION_READ_ONLY),
    (400, body("Nope"), "power", R.BAD_ANSWER),
    (200, body("InternalExecutionError"), "power", R.OTHER),
    (200, {"status": "Canceled"}, "power", R.OTHER),
    (200, "not json", "list", R.BAD_ANSWER),
    (400, body("OverconstrainedAllocationRequest"), "power", R.NO_CAPACITY),
])
def test_other_answers(status, payload, call, reason) -> None:
    error = answer(status, payload, call)

    assert error.reason is reason
    assert_safe(error)


@pytest.mark.parametrize("payload", [
    None, [], "text", {"error": "text"}, {"error": {"code": 5}},
    {"error": {"code": TOKEN, "details": "x"}},
    {"error": {"code": SECRET, "details": [None, {"code": REQUEST}, {"code": "A" * 200}]}},
])
def test_only_code_shaped_values_are_taken_from_a_body(payload) -> None:
    assert errors.error_codes(payload) == ()
    assert_safe(answer(400, payload))


def test_the_codes_of_the_details_follow_the_errors_own() -> None:
    assert errors.error_codes(body("A", "B", "C")) == ("A", "B", "C")


@pytest.mark.parametrize("given", ["", "not-an-id", f"{SUB}\n{TOKEN}", TOKEN])
def test_only_a_subscription_id_is_named(given) -> None:
    error = errors.azure_error(R.NO_ROLE, subscription=given)

    assert "Subscription:" not in error.message
    assert_safe(error)


def test_a_rate_limit_carries_the_wait() -> None:
    assert answer(429, None, headers={"retry-after": "3"}).retry_after_seconds == 3.0
    assert answer(429).retry_after_seconds == errors.DEFAULT_RETRY_AFTER_SECONDS
    assert errors.from_token_response(429, None, {"Retry-After": "9"}).retry_after_seconds == 9.0
    assert answer(403, headers={"Retry-After": "9"}).retry_after_seconds is None


@pytest.mark.parametrize("status,payload,reason", [
    (503, token_body(7000215), R.OTHER),
    (401, None, R.SIGN_IN_REFUSED),
    (400, {"error_codes": ["7000215", True, -1]}, R.SIGN_IN_REFUSED),
    (400, {"error_description": "AADSTS7000222: old"}, R.EXPIRED_SECRET),
    (200, {"unexpected": True}, R.BAD_ANSWER),
])
def test_other_sign_in_answers(status, payload, reason) -> None:
    error = errors.from_token_response(status, payload)

    assert error.reason is reason
    assert_safe(error)


def test_a_machine_login_keeps_only_the_number() -> None:
    error = errors.from_machine_login(f"AzureCliCredential: AADSTS700082 expired. {AZURE_TEXT}")

    assert (error.reason, error.detail) == (R.NO_MACHINE_LOGIN, "700082")
    assert "AADSTS700082" in error.message
    assert_safe(error)


@pytest.mark.parametrize("sign_in,tenant,variable,ignored", [
    ("machine", "contoso.example", "true", True),
    ("machine", "contoso.example", "", False),
    ("machine", "", "true", False),
    ("client_secret", "contoso.example", "true", False),
])
def test_when_the_accounts_directory_is_ignored(
    monkeypatch, sign_in, tenant, variable, ignored,
) -> None:
    monkeypatch.setenv(errors.TENANT_IGNORED_ENV, variable)

    assert errors.tenant_is_ignored(sign_in, tenant) is ignored


def test_a_wrong_directory_says_when_the_accounts_one_is_ignored() -> None:
    payload = body("InvalidAuthenticationTokenTenant")

    assert errors.TENANT_IGNORED_ENV not in answer(401, payload).message
    assert errors.TENANT_IGNORED_ENV in answer(401, payload, tenant_ignored=True).message


def test_an_unsafe_override_is_a_settings_error() -> None:
    error = errors.from_transport(EndpointOverrideError("SERVONAUT_AZURE_API_URL must be https."))

    assert error.code is ErrorCode.INVALID_SETTINGS
    assert "SERVONAUT_AZURE_API_URL" in error.message


def test_an_unknown_failure_names_only_its_type() -> None:
    error = errors.from_transport(ValueError(AZURE_TEXT))

    assert (error.reason, error.code) == (R.OTHER, ErrorCode.INTERNAL)
    assert "ValueError" in error.message
    assert_safe(error)


def test_a_refused_write_claims_no_single_state_of_the_subscription() -> None:
    error = errors.from_response(
        409, body("ReadOnlyDisabledSubscription"), {}, call="power",
    )

    assert "disabled, expired or has a warning" in error.message
    assert "Re-enable" not in error.message
