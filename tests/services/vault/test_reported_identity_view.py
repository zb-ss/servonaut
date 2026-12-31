"""Vault answer fields newer than some services: without one the client behaves as before."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import onboarding
from servonaut.services.vault.command_service import VaultCommandService, _ApprovalCounter, _process_vault_grants
from servonaut.services.vault.display import (
    grant_summary,
    key_change_not_allowed,
    key_change_required_line,
    may_change_vault_key,
    roster_status_label,
)
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.grant_processor import describe_run
from servonaut.services.vault.rotation import RotationService
from servonaut.services.vault.start_over import team_state, vault_state
from servonaut.services.vault.team_vault_client import VaultRotationBlockedError

from test_command_service import _Api, _WELL_FORMED_KEY, _config

VAULT_ID = "11111111-1111-4111-8111-111111111111"  # leak-guard:allow — neutral placeholder id
ESCROW_ID = "22222222-2222-4222-8222-222222222222"  # leak-guard:allow — neutral placeholder id


def _vault(*, may_rotate=None, **rotation):
    vault = {
        "vault_id": VAULT_ID, "kind": "team", "scope": "team:example", "name": "Ops", "my_role": "admin",
        "permissions": {"grant": True}, "rotation": {"required": False, **rotation},
    }
    if may_rotate is not None:
        vault["permissions"]["rotate"] = may_rotate
    return vault


# -- permissions.rotate ------------------------------------------------------


OWN_ENTRY = {"user_id": 1, "status": "identity_compromised"}
NOBODY_REPORTED = "was not reported"
CASES = [
    pytest.param("member", [], "nly an owner or admin", id="member"),
    pytest.param("admin", [OWN_ENTRY], "an owner or admin whose vault identity was not reported can", id="reported"),
    pytest.param("admin", [], "can't be changed from this computer now", id="no-known-reason"),
]


def _refused(role, roster, **rotation):
    vault = _vault(may_rotate=False, **rotation)
    return {**vault, "my_role": role, "roster": roster, "permissions": {"rotate": False, "grant": False}}


@pytest.mark.asyncio
@pytest.mark.parametrize("role, roster, says", CASES)
async def test_a_key_change_the_service_does_not_allow_is_not_attempted(role, roster, says) -> None:
    client = MagicMock()
    client._identity_store.identity = SimpleNamespace(user_id=1)
    client.get_vault = AsyncMock(return_value=_refused(role, roster))

    with pytest.raises(VaultRotationBlockedError, match=says) as caught:
        await RotationService(client, None).rotate(VAULT_ID)

    assert (NOBODY_REPORTED in str(caught.value)) is bool(roster)
    client.open_my_grant.assert_not_called()
    client._signed.assert_not_called()


@pytest.mark.parametrize("role, roster, says", CASES)
def test_a_due_key_change_gives_no_reason_that_is_not_known(role, roster, says) -> None:
    line = key_change_required_line(_refused(role, roster, vault_required=True), 1)

    assert "must be changed" in line
    assert (NOBODY_REPORTED in line) is bool(roster)
    assert ("ask an owner or admin" if role == "member" else says) in line


def test_an_older_service_says_nothing_about_who_may_change_the_key() -> None:
    old = _vault(required=True)

    assert may_change_vault_key(old) and may_change_vault_key({})
    assert "vault rotate --vault" in key_change_required_line(old)


@pytest.mark.asyncio
@pytest.mark.parametrize("status, sent", [("identity_compromised", False), ("granted", True)])
async def test_recovery_keys_are_not_sent_for_a_reported_identity(monkeypatch, status, sent) -> None:
    from servonaut.services.vault import command_service

    vault = {**_vault(), "escrow": [{}], "roster": [{"user_id": 1, "status": status}]}
    needed = MagicMock(return_value=[])
    monkeypatch.setattr(command_service, "keys_needing_grant", needed)
    monkeypatch.setattr(command_service, "current_identity", lambda _store: object())
    service = SimpleNamespace(
        store=SimpleNamespace(identity=SimpleNamespace(user_id=1)),
        vaults=SimpleNamespace(key_change_due=lambda _vault_id: False),
    )

    said = await command_service._catch_up_recovery_keys(service, vault, _ApprovalCounter(None), reread=False)

    assert said == {} and needed.called is sent


def _run_service(vault):
    vaults = MagicMock()
    vaults.access_blockers.return_value = []
    vaults.pending_identities.return_value = []
    vaults.key_change_due.return_value = False
    review = SimpleNamespace(review=AsyncMock(return_value={"approved": [], "pending": []}), answers=None)
    return SimpleNamespace(
        store=SimpleNamespace(identity=object()), vaults=vaults, identity_review=review,
        rotation=SimpleNamespace(rotate=AsyncMock(return_value={})),
        grants=SimpleNamespace(process_auto_grants=AsyncMock(return_value=describe_run(
            {"accepted": [], "skipped": [], "pending_confirmation": []}, vault))),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)),
    )


@pytest.mark.asyncio
async def test_a_grant_run_lets_people_in_and_says_who_changes_the_key() -> None:
    vault = _vault(may_rotate=False, vault_required=True)
    service = _run_service(vault)

    run = await _process_vault_grants(service, vault, None, _ApprovalCounter(None), {})

    service.rotation.rotate.assert_not_awaited()
    service.grants.process_auto_grants.assert_awaited_once()
    assert key_change_not_allowed(vault, reported=False) in grant_summary([run])


@pytest.mark.asyncio
async def test_a_grant_run_with_an_older_service_changes_a_due_key() -> None:
    vault = _vault(required=True)
    service = _run_service(vault)

    run = await _process_vault_grants(service, vault, None, _ApprovalCounter(None), {})

    service.rotation.rotate.assert_awaited_once_with(VAULT_ID, unattended=True)
    assert "rotation_not_allowed" not in run


@pytest.mark.parametrize("role, trust, says", [
    ("member", None, "Only an owner or admin can change the vault key."),
    ("admin", "compromised", "whose vault identity was not reported can"),
    ("admin", "active", "can't be changed from this computer now"),
])
def test_the_vault_screen_says_why_rotate_is_off(role, trust, says) -> None:
    from servonaut.screens.vault import VaultScreen

    screen = SimpleNamespace(_identity_status={"remote": {"identity": {"user_id": 1, "trust_status": trust}}})

    assert says in VaultScreen._no_key_change_sentence(screen, _refused(role, []))


# -- access_recovery: via_owner ----------------------------------------------


def _closed(role, state):
    return {**_vault(), "my_role": role, "my_grant": None,
            **({"access_recovery": {"state": state, "escrow_ids": []}} if state else {})}


def test_an_admin_is_told_that_only_the_owner_route_is_left() -> None:
    vault = _closed("admin", "via_owner")

    assert vault_state(vault) == "cannot_open"
    code = onboarding.vault_problem(vault, {})
    message = onboarding.problem_step(code, vault).message
    assert code == "team_via_owner" and "they give the team's owner access first" in message
    assert "must not reset their identity" in message


def test_an_owner_is_never_told_to_go_through_the_owner_and_an_older_service_says_nothing() -> None:
    assert team_state(_closed("owner", "via_owner")) is None
    old = _closed("admin", None)
    assert team_state(old) is None and vault_state(old) == "waiting"


# -- roster identity.grantable -----------------------------------------------


@pytest.mark.parametrize("identity, label", [
    ({"grantable": False}, "Can't be let in now"),
    ({"grantable": True}, "Waiting for access"),
    ({}, "Waiting for access"),
    (None, "Waiting for access"),
])
def test_a_waiting_member_this_identity_cannot_let_in_is_listed_so(identity, label) -> None:
    entry = {"user_id": 3, "status": "awaiting_grant", "identity": identity}

    assert roster_status_label(entry) == label
    run = describe_run({"accepted": []}, {**_vault(), "roster": [entry]})
    assert (label == "Can't be let in now") is ("can't be let in now" in grant_summary([run]))


# -- recovering a computer ---------------------------------------------------


def _recovering(fetch=None, activate=None):
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.store.check_can_keep_key = lambda _user_id: None  # this computer can keep a key
    identity = MagicMock()
    identity.register_pending_device = AsyncMock(return_value={"identity": {"identity_id": "x"}})
    identity.fetch_recovery_wrap = AsyncMock(side_effect=fetch, return_value={"blob": "AAAA"})
    identity.activate_with_recovery = AsyncMock(side_effect=activate)
    identity.withdraw_pending_device = AsyncMock()
    service.identity = identity
    return service, identity


@pytest.mark.asyncio
@pytest.mark.parametrize("step", ["fetch", "activate"])
@pytest.mark.parametrize("details, says", [
    ({"reason": "mfa_stale", "max_age_seconds": 900}, "`servonaut login --force` and confirm it there"),
    ({"reason": "mfa_not_enrolled", "enroll_url": "https://example.test/security"}, "https://example.test/security"),
    ({"reason": "mfa_not_enrolled", "enroll_url": "javascript:x"}, "your account's security page"),
])
async def test_a_refusal_for_a_second_factor_says_what_to_do(step, details, says) -> None:
    refused = APIError(code="mfa_required", message="no", status=403, details=details)
    service, identity = _recovering(**{step: refused})

    with pytest.raises(VaultUserError) as caught:
        await service.recover(recovery_key=_WELL_FORMED_KEY, device_name=None, platform=None)

    assert says in str(caught.value) and "`servonaut vault recover` again" in str(caught.value)
    identity.withdraw_pending_device.assert_awaited_once_with()


@pytest.mark.asyncio
async def test_any_other_refusal_of_a_recovery_is_passed_on() -> None:
    refused = APIError(code="forbidden", message="no", status=403)
    service, _identity = _recovering(fetch=refused)

    with pytest.raises(APIError):
        await service.recover(recovery_key=_WELL_FORMED_KEY, device_name=None, platform=None)


# -- a recovery key the service wants covered --------------------------------


@pytest.mark.parametrize("role, who", [
    ("owner", "servonaut vault escrow remove --vault"), ("admin", "Ask the team's owner to remove it"),
])
def test_a_refused_key_change_names_the_recovery_key_and_who_removes_it(role, who) -> None:
    from servonaut.services.vault.rotation import _recovery_keys_left_out

    vault = {**_vault(), "my_role": role, "escrow": [{"escrow_id": ESCROW_ID, "label": "Office safe"}]}
    refused = APIError(code="validation_failed", message="no", status=422,
                       details={"missing_escrow_ids": [ESCROW_ID]})

    said = _recovery_keys_left_out(vault, refused)

    assert 'the vault recovery key "Office safe"' in said and who in said
    assert _recovery_keys_left_out(vault, APIError(code="grant_coverage", message="no", status=422)) is None
