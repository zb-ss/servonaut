"""Vault failure text shows actionable client messages, never server text."""
from __future__ import annotations

import pytest

from unittest.mock import MagicMock

from servonaut.services.api_client import APIClient, APIError, FeatureDisabledError
from servonaut.services.vault.crypto import IntegrityError
from servonaut.services.vault.errors import (
    SSH_CA_SWITCHED_OFF,
    VaultUserError,
    is_feature_disabled,
    vault_failure_reason,
)
from servonaut.services.vault.roster_pins import IdentityPinChangedError
from servonaut.services.vault.team_vault_client import VaultStateError


def test_user_error_message_is_shown_verbatim() -> None:
    exc = VaultUserError("device safety number was not confirmed; registration was rejected")

    assert vault_failure_reason(exc) == "device safety number was not confirmed; registration was rejected"
    assert isinstance(exc, RuntimeError)


def test_other_exceptions_show_only_their_class() -> None:
    assert vault_failure_reason(RuntimeError("secret-looking server text")) == "RuntimeError"
    assert vault_failure_reason(ValueError("SVRK1-AAAA-BBBB")) == "ValueError"


@pytest.mark.parametrize("name", ["ConnectError", "ConnectTimeout", "ReadTimeout", "RemoteProtocolError"])
def test_a_missing_answer_is_a_sentence_without_the_exceptions_text(name: str) -> None:
    httpx = pytest.importorskip("httpx")

    exc = getattr(httpx, name)("proxy.internal.example:3128 refused")

    assert vault_failure_reason(exc) == "the Servonaut service did not answer"


def test_data_that_does_not_verify_is_said_in_words_and_other_failures_are_not_mixed_up() -> None:
    said = vault_failure_reason(IntegrityError("signature of item 1 is invalid"))

    assert said.startswith("the data could not be verified on this computer")
    assert "item 1" not in said
    assert vault_failure_reason(VaultStateError("changed meanwhile")).startswith("the vault's data is not")
    assert vault_failure_reason(IdentityPinChangedError("member 1")).startswith("a member's vault identity changed")


def test_a_server_that_refuses_a_connection_is_not_the_service() -> None:
    assert vault_failure_reason(ConnectionRefusedError("ssh")) == "ConnectionRefusedError"


@pytest.mark.parametrize(("status", "expected"), [
    ("rejected", "the other device rejected this registration"),
    ("revoked", "this device was revoked"),
    ("expired", "the approval window expired"),
])
def test_inactive_device_reason_follows_server_status(status: str, expected: str) -> None:
    exc = APIError(
        code="device_not_active", message="This device is not active.", status=403,
        details={"status": status},
    )

    assert vault_failure_reason(exc).startswith(expected)


def test_api_error_shows_status_and_safe_code_but_never_message() -> None:
    exc = APIError(code="device_not_owned", message="server text", status=403)

    assert vault_failure_reason(exc) == "HTTP 403, device_not_owned"


def test_api_error_with_unsafe_code_shows_status_only() -> None:
    exc = APIError(code="Bad Code <script>", message="server text", status=400)

    assert vault_failure_reason(exc) == "HTTP 400"


def test_inactive_device_with_unknown_status_falls_back_to_code() -> None:
    exc = APIError(code="device_not_active", message="x", status=403, details={"status": "weird"})

    assert vault_failure_reason(exc) == "HTTP 403, device_not_active"


@pytest.mark.parametrize(("code", "expected"), [
    ("identity_unconfirmed", "vault identity is not confirmed yet"),
    ("mfa_required", "needs a recent MFA sign-in"),
    ("step_up_required", "needs a recent MFA sign-in"),
    ("vault_exists", "one personal vault per account and one vault per team"),
    ("no_identity", "does not hold your current vault identity"),
])
def test_actionable_refusals_say_what_to_do(code: str, expected: str) -> None:
    exc = APIError(code=code, message="server text", status=409)

    reason = vault_failure_reason(exc)

    assert expected in reason
    assert "server text" not in reason


def test_validation_refusal_names_a_safe_field_only() -> None:
    named = APIError(code="validation_failed", message="x", status=422, details={"field": "role_logins.member"})
    unsafe = APIError(code="validation_failed", message="x", status=422, details={"field": "<b>secret</b>"})

    assert vault_failure_reason(named) == "HTTP 422, validation_failed, field role_logins.member"
    assert vault_failure_reason(unsafe) == "HTTP 422, validation_failed"


def test_a_generic_wrapper_shows_the_user_safe_reason_it_was_raised_from() -> None:
    try:
        try:
            raise VaultUserError("this device has no vault identity yet")
        except VaultUserError as inner:
            raise RuntimeError("wrapper") from inner
    except RuntimeError as outer:
        assert vault_failure_reason(outer) == "this device has no vault identity yet"
    try:
        try:
            raise ValueError("server text")
        except ValueError as inner:
            raise RuntimeError("wrapper") from inner
    except RuntimeError as outer:
        assert vault_failure_reason(outer) == "RuntimeError"


@pytest.mark.parametrize(("feature", "expected"), [
    ("personal_vault", "your plan does not include a personal vault"),
    ("team_vault", "your plan does not include a team vault"),
    ("ssh_ca", "your plan does not include SSH certificates"),
    ("<b>other</b>", "your plan does not include this feature"),
])
def test_plan_refusal_names_the_missing_feature(feature: str, expected: str) -> None:
    exc = APIError(code="entitlement_required", message="server text", status=402,
                   details={"feature": feature, "upgrade_url": "https://example.com/upgrade"})

    assert vault_failure_reason(exc) == expected


def _ssh_ca_switched_off() -> FeatureDisabledError:
    return FeatureDisabledError(
        code="feature_disabled", message="server text", status=503, details={"feature": "ssh_ca"},
    )


def test_switched_off_ssh_certificates_are_explained_not_reported_as_a_failure() -> None:
    reason = vault_failure_reason(_ssh_ca_switched_off())

    assert reason == SSH_CA_SWITCHED_OFF.rstrip(".")  # shown inside "... failed (reason)."
    assert reason.startswith("SSH certificates are switched off on this Servonaut service")
    assert "vault keys" in reason
    assert "server text" not in reason


def test_feature_disabled_is_recognised_from_the_service_error_envelope() -> None:
    body = {"error": {
        "code": "feature_disabled", "message": "server text", "http": 503,
        "details": {"feature": "ssh_ca"}, "retry_after_seconds": None,
    }}
    response = MagicMock(status_code=503, headers={"content-type": "application/json"})
    response.json.return_value = body

    exc = APIClient(MagicMock())._parse_error(response)

    assert is_feature_disabled(exc, "ssh_ca")
    assert not is_feature_disabled(exc, "team_vault")


def test_feature_disabled_looks_through_a_generic_wrapper() -> None:
    try:
        try:
            raise _ssh_ca_switched_off()
        except APIError as inner:
            raise RuntimeError("wrapper") from inner
    except RuntimeError as outer:
        assert is_feature_disabled(outer, "ssh_ca")
        assert vault_failure_reason(outer) == SSH_CA_SWITCHED_OFF.rstrip(".")


@pytest.mark.parametrize("exc", [
    APIError(code="feature_disabled", message="x", status=503, details={"feature": "other"}),
    APIError(code="feature_disabled", message="x", status=503, details=None),
    APIError(code="ssh_ca_unavailable", message="x", status=503, details={"feature": "ssh_ca"}),
    APIError(code="entitlement_required", message="x", status=402, details={"feature": "ssh_ca"}),
    RuntimeError("feature_disabled ssh_ca"),
])
def test_feature_disabled_needs_the_code_and_the_named_feature(exc: BaseException) -> None:
    assert not is_feature_disabled(exc, "ssh_ca")


def test_a_user_safe_error_keeps_its_own_message_over_its_cause() -> None:
    try:
        try:
            raise _ssh_ca_switched_off()
        except APIError as inner:
            raise VaultUserError("fixed client text") from inner
    except VaultUserError as outer:
        assert not is_feature_disabled(outer, "ssh_ca")
        assert vault_failure_reason(outer) == "fixed client text"


def test_another_switched_off_feature_gets_a_generic_reason() -> None:
    exc = APIError(code="feature_disabled", message="server text", status=503, details={"feature": "other"})

    assert vault_failure_reason(exc) == "this feature is switched off on this Servonaut service right now"


def test_a_service_that_cannot_sign_certificates_does_not_blame_the_user() -> None:
    exc = APIError(code="ssh_ca_unavailable", message="server text", status=503)

    assert vault_failure_reason(exc) == (
        "the Servonaut service cannot issue SSH certificates right now; "
        "nothing is wrong with your setup, so try again later"
    )


def test_paused_certificate_switch_on_points_to_support_without_blaming_the_user() -> None:
    exc = APIError(code="ssh_ca_enable_frozen", message="server text", status=409)

    assert vault_failure_reason(exc) == (
        "switching on SSH certificates is paused on the Servonaut service for now; "
        "nothing is wrong with your setup, so contact support at https://servonaut.dev/contact "
        "to ask for them for your team"
    )


def test_a_busy_certificate_service_says_to_try_again_and_names_the_service_not_the_team() -> None:
    exc = APIError(code="ssh_ca_busy", message="server text", status=503)

    reason = vault_failure_reason(exc)

    assert reason == (
        "the Servonaut service is busy switching on SSH certificates; "
        "nothing is wrong with your setup, so try again in a minute"
    )
    assert "team" not in reason


def test_a_due_vault_key_rotation_says_who_rotates_it_and_how() -> None:
    exc = APIError(
        code="vault_rotation_required", message="server text", status=409, details={"current_version": 3},
    )

    reason = vault_failure_reason(exc)

    assert reason == (
        "the vault key must be rotated first, usually because a member left; a team owner or admin "
        "rotates it with Rotate vault key or `servonaut vault rotate --vault <vault>`, then try again"
    )
    assert "server text" not in reason


def test_duplicate_key_message_and_description() -> None:
    from servonaut.services.vault.errors import VaultDuplicateKey

    existing = "11111111-1111-4111-8111-111111111111"
    exc = VaultDuplicateKey(existing_item_id=existing, existing_name="key-1\x1b[31m", fingerprint="SHA256:abc")
    assert str(exc) == "this key is already in this vault; nothing was imported"
    assert exc.existing_item_id == existing
    assert "\x1b" not in exc.existing_name
    assert exc.described().startswith("already in this vault as key-1")
    assert isinstance(exc, VaultUserError)


def test_duplicate_key_unknown_name_and_bad_id() -> None:
    from servonaut.services.vault.errors import VaultDuplicateKey

    exc = VaultDuplicateKey(existing_item_id="not-a-uuid", existing_name="")
    assert exc.existing_item_id is None
    assert exc.existing_name is None
    assert exc.described() == "already in this vault"


def test_key_in_use_new_fields_and_messages() -> None:
    from servonaut.services.vault.errors import VaultKeyInUse

    others = VaultKeyInUse(team_servers=[], own_servers=[], unchecked=[], other_members=2, other_servers=3, can_unbind=True)
    assert others.in_use and others.can_unbind
    assert (others.other_members, others.other_servers) == (2, 3)
    assert str(others) == (
        "this key is still used by other members' servers: they must give those servers another vault key first"
    )
    listed = VaultKeyInUse(team_servers=["site-1"], own_servers=[], unchecked=[], other_servers=1)
    assert str(listed) == "this key is still used by the servers listed: give them another vault key first"
    empty = VaultKeyInUse(team_servers=[], own_servers=[], unchecked=["site-2"])
    assert not empty.in_use
    assert str(empty).startswith("could not read the saved key assignments")


def test_key_in_use_coerces_bad_counts_and_flag() -> None:
    from servonaut.services.vault.errors import VaultKeyInUse

    exc = VaultKeyInUse(team_servers=[], own_servers=[], unchecked=[], other_members=True, other_servers=-1, can_unbind="yes")  # type: ignore[arg-type]
    assert (exc.other_members, exc.other_servers, exc.can_unbind) == (0, 0, False)


def test_key_in_use_from_usage_with_and_without_new_keys() -> None:
    from servonaut.services.vault.errors import VaultKeyInUse

    base = {"team_servers": ["site-1"], "own_servers": [], "unchecked": []}
    old = VaultKeyInUse.from_usage(base)
    assert (old.other_members, old.other_servers, old.can_unbind) == (0, 0, False)
    new = VaultKeyInUse.from_usage({**base, "other_members": {"members": 2, "servers": 4}, "can_unbind": True})
    assert (new.other_members, new.other_servers, new.can_unbind) == (2, 4, True)


@pytest.mark.parametrize(("status", "code"), [(429, "rate_limited"), (500, "server_error"), (503, "server_error")])
def test_a_limit_or_fault_has_no_brackets_because_callers_put_the_reason_in_brackets(status: int, code: str) -> None:
    reason = vault_failure_reason(APIError(code=code, message="server text", status=status))

    assert "(" not in reason and ")" not in reason
    assert reason.endswith(f"; HTTP {status}, {code}")
