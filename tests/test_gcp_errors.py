"""Google Cloud failures become contract errors with a reason."""

from __future__ import annotations

import ssl

import httpx
import pytest

from servonaut.providers.contract import ErrorCode, ProviderError
from servonaut.services.gcp import errors
from servonaut.services.gcp.errors import GcpError, GcpReason

PROJECT = "example-shop"
# Google's text for what is switched off names a project number and a link.
GOOGLE_DISABLED_TEXT = (
    "Compute Engine API has not been used in project 123456789012 before or it is "
    "disabled. Enable it by visiting https://console.developers.google.com/ then retry."
)


def body(message: str = "nope", reason: str = "", detail_reason: str = "") -> dict:
    error: dict = {"message": message}
    if reason:
        error["errors"] = [{"reason": reason, "message": message}]
    if detail_reason:
        error["details"] = [{"reason": detail_reason}]
    return {"error": error}


def answer(status: int, payload: object = None, headers: dict = None, **kwargs) -> GcpError:
    return errors.from_response(status, payload, headers or {}, project=PROJECT, **kwargs)


@pytest.mark.parametrize(
    "status,payload,call,code,reason",
    [
        (401, body(), "project", ErrorCode.AUTH_FAILED, GcpReason.LOGIN_EXPIRED),
        (403, body(reason="accessNotConfigured"), "project",
         ErrorCode.INVALID_SETTINGS, GcpReason.API_DISABLED),
        (403, body(detail_reason="SERVICE_DISABLED"), "project",
         ErrorCode.INVALID_SETTINGS, GcpReason.API_DISABLED),
        (403, body(reason="accessNotConfigured", detail_reason="BILLING_DISABLED"), "project",
         ErrorCode.INVALID_SETTINGS, GcpReason.BILLING_DISABLED),
        (403, body(reason="rateLimitExceeded"), "project",
         ErrorCode.RATE_LIMITED, GcpReason.RATE_LIMITED),
        (403, body(detail_reason="RATE_LIMIT_EXCEEDED"), "project",
         ErrorCode.RATE_LIMITED, GcpReason.RATE_LIMITED),
        (429, None, "project", ErrorCode.RATE_LIMITED, GcpReason.RATE_LIMITED),
        (403, body(reason="forbidden"), "project",
         ErrorCode.PERMISSION_DENIED, GcpReason.PERMISSION_MISSING),
        (404, body(), "project", ErrorCode.NOT_FOUND, GcpReason.PROJECT_NOT_FOUND),
        (404, body(), "instance", ErrorCode.NOT_FOUND, GcpReason.SERVER_NOT_FOUND),
        (404, body(), "power", ErrorCode.NOT_FOUND, GcpReason.SERVER_NOT_FOUND),
        (400, body(), "power", ErrorCode.CONFLICT, GcpReason.REFUSED),
        (409, body(), "power", ErrorCode.CONFLICT, GcpReason.REFUSED),
        (412, body(), "power", ErrorCode.CONFLICT, GcpReason.REFUSED),
        (400, body(), "project", ErrorCode.INTERNAL, GcpReason.OTHER),
        (503, "<html>", "project", ErrorCode.PROVIDER_UNAVAILABLE, GcpReason.UNREACHABLE),
        (418, {"error": "text"}, "project", ErrorCode.INTERNAL, GcpReason.OTHER),
    ],
)
def test_answers_become_a_code_and_a_reason(status, payload, call, code, reason) -> None:
    error = answer(status, payload, call=call)

    assert (error.code, error.reason) == (code, reason)
    assert isinstance(error, ProviderError)


@pytest.mark.parametrize(
    "status,payload",
    [
        (403, body(GOOGLE_DISABLED_TEXT, reason="accessNotConfigured")),
        (403, body(GOOGLE_DISABLED_TEXT, detail_reason="BILLING_DISABLED")),
        (404, body(GOOGLE_DISABLED_TEXT)),
    ],
)
def test_what_is_switched_off_is_said_in_our_own_words(status, payload) -> None:
    message = answer(status, payload).message

    assert PROJECT in message
    assert "123456789012" not in message and "http" not in message


def test_a_missing_permission_is_named() -> None:
    text = "Required 'compute.instances.list' permission for 'projects/example-shop'"

    error = answer(403, body(text, reason="forbidden"))

    assert error.detail == {"project": PROJECT, "permission": "compute.instances.list"}
    assert "compute.instances.list" in error.message


@pytest.mark.parametrize(
    "headers,seconds",
    [({"Retry-After": "7"}, 7.0), ({"retry-after": "9"}, 9.0), ({}, 60.0),
     ({"Retry-After": "Wed, 01 Jan 2020 00:00:00 GMT"}, 60.0),
     # A digit float() refuses, and a number too large for one.
     ({"Retry-After": "\u00b2"}, 60.0), ({"Retry-After": "9" * 400}, 60.0)],
)
def test_a_rate_limit_says_when_to_retry(headers, seconds) -> None:
    assert answer(429, body(), headers).retry_after_seconds == seconds


def test_a_refused_power_call_shows_one_line_of_googles_message() -> None:
    error = answer(400, body("VM has a Local SSD attached.\nSecond line."), call="power")

    assert error.message == "Google Cloud refused: VM has a Local SSD attached."


def test_a_refused_sign_in_names_the_environment_login_without_a_command(monkeypatch) -> None:
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/srv/keys/example.json")

    message = answer(401).message

    assert message == (
        "The Google login named by GOOGLE_APPLICATION_CREDENTIALS cannot be used."
    )


@pytest.mark.parametrize(
    "reason,expected",
    [(GcpReason.NO_LOGIN, "No Google login"), (GcpReason.LOGIN_EXPIRED, "expired")],
)
def test_the_machine_login_message_says_how_to_sign_in(reason, expected) -> None:
    message = errors.machine_login_message(reason)

    assert expected in message
    assert "gcloud auth application-default login" in message


@pytest.mark.parametrize(
    "exc",
    [
        httpx.ConnectError("refused"),
        httpx.RemoteProtocolError("closed"),
        httpx.ReadTimeout("slow"),
    ],
)
def test_no_answer_is_unreachable(exc) -> None:
    error = errors.from_transport(exc)

    assert (error.code, error.reason) == (ErrorCode.PROVIDER_UNAVAILABLE, GcpReason.UNREACHABLE)


def _caused_by_tls() -> httpx.ConnectError:
    error = httpx.ConnectError("handshake")
    error.__cause__ = ssl.SSLError("certificate verify failed")
    return error


@pytest.mark.parametrize("exc", [_caused_by_tls(), httpx.ProxyError("proxy said no")])
def test_tls_and_proxy_problems_are_told_apart(exc) -> None:
    error = errors.from_transport(exc)

    assert (error.code, error.reason) == (ErrorCode.INTERNAL, GcpReason.TLS)


def test_a_tls_problem_is_found_inside_an_argument() -> None:
    wrapped = RuntimeError(ValueError(ssl.SSLError("bad certificate")))

    assert errors.tls_failure(wrapped)
    assert not errors.tls_failure(RuntimeError("plain"))


def test_any_other_exception_shows_its_type_only() -> None:
    error = errors.from_transport(KeyError("secret-value"))

    assert error.reason is GcpReason.OTHER
    assert "secret-value" not in error.message


def test_every_reason_is_named_after_its_value() -> None:
    assert all(reason.value == reason.name.lower() for reason in GcpReason)
