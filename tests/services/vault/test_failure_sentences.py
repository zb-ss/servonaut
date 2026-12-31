"""Every vault failure reaches a person as a sentence, never as a class name."""
from __future__ import annotations

import importlib
import pkgutil

import pytest

import servonaut.services.vault as vault_package
from servonaut.services.api_client import APIError, RateLimitedError
from servonaut.services.vault import errors
from servonaut.services.vault.ca_client import CertificateValidationError, SshCaNotEnabled
from servonaut.services.vault.crypto import IntegrityError
from servonaut.services.vault.errors import VaultUserError, loggable_failure, vault_failure_reason
from servonaut.utils.validation import validate_provider

_SERVER_TEXT = "text the service sent"
# Caught in the module that raises it, so nobody is ever shown one.
_STAYS_INSIDE = {"_DifferentAnswer"}


def _failure_classes() -> list[type[BaseException]]:
    found: set[type[BaseException]] = set()
    for info in pkgutil.walk_packages(vault_package.__path__, f"{vault_package.__name__}."):
        module = importlib.import_module(info.name)
        found.update(
            value for value in vars(module).values()
            if isinstance(value, type) and issubclass(value, BaseException) and value.__module__ == module.__name__
            and value.__name__ not in _STAYS_INSIDE
        )
    return sorted(found, key=lambda cls: f"{cls.__module__}.{cls.__name__}")


def test_the_walk_sees_the_failure_classes():
    names = {cls.__name__ for cls in _failure_classes()}

    assert {"VaultStateError", "LocalStateError", "KnownHostsError", "IssuanceAuditError"} <= names


@pytest.mark.parametrize("cls", _failure_classes(), ids=lambda cls: cls.__name__)
def test_no_vault_failure_is_shown_as_its_class_name(cls):
    # These show their own message, which needs the constructor.
    if issubclass(cls, VaultUserError) or getattr(cls, "user_message_safe", False):
        return
    reason = vault_failure_reason(cls.__new__(cls))

    assert reason != cls.__name__ and " " in reason


def test_a_class_without_a_sentence_of_its_own_takes_its_parents():
    class Narrower(CertificateValidationError):
        pass

    Narrower.__module__ = CertificateValidationError.__module__

    assert vault_failure_reason(Narrower("x")) == vault_failure_reason(CertificateValidationError("y"))


def test_data_that_did_not_verify_keeps_its_own_sentence():
    assert vault_failure_reason(IntegrityError(_SERVER_TEXT)) == errors.NOT_VERIFIED


def test_certificates_not_switched_on_is_said_in_words():
    assert "`servonaut ca enable`" in vault_failure_reason(SshCaNotEnabled("said `servonaut ca enable`"))


def test_a_name_that_is_refused_on_this_computer_says_what_is_allowed():
    with pytest.raises(ValueError) as refused:
        validate_provider("nowhere")

    reason = vault_failure_reason(refused.value)

    assert reason.startswith("Unknown provider 'nowhere'. Allowed: ") and not reason.endswith(".")


@pytest.mark.parametrize(("headers", "when"), [
    ({"retry-after": "30"}, "try again in 30 s"),
    ({"retry-after": "600"}, "try again in 10 min"),
    (None, "try again later"),
])
def test_a_used_up_limit_says_when_to_try_again(headers, when):
    refused = RateLimitedError(code="rate_limited", message=_SERVER_TEXT, status=429, response_headers=headers)

    assert vault_failure_reason(refused) == f"too many requests; {when}; HTTP 429, rate_limited"
    assert loggable_failure(refused) == "RateLimitedError: HTTP 429, rate_limited"


@pytest.mark.parametrize("status", [500, 502, 504])
def test_a_fault_of_the_service_is_said_to_be_one(status):
    failed = APIError(code="server_error", message=_SERVER_TEXT, status=status)

    assert vault_failure_reason(failed) == (
        "the Servonaut service had a problem and nothing is wrong with your setup; try again later"
        f"; HTTP {status}, server_error"
    )
    assert loggable_failure(failed) == f"APIError: HTTP {status}, server_error"


def test_a_refusal_with_its_own_sentence_keeps_it():
    busy = APIError(code="ssh_ca_busy", message=_SERVER_TEXT, status=503)

    assert "switching on SSH certificates" in vault_failure_reason(busy)
