"""A vault in a newer format, met by an app that does not open it, asks for an update and nothing else."""
from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.screens._vault_blocked import blocked_sentence
from servonaut.services import format2_switch
from servonaut.services.api_client import VaultFormatRequiredError
from servonaut.services.client_identity import get_client_identity
from servonaut.services.memory.custody_errors import custody_code_message
from servonaut.services.memory.headless_shared import LockReason, locked_hint, upload_locked_text
from servonaut.services.vault import app_update, hybrid_kem, onboarding, start_over
from servonaut.services.vault.app_keys import AppKeyItems, PersonalVaultNeedsUpdate
from servonaut.services.vault.display import grant_summary
from servonaut.services.vault.errors import (
    VaultAppUpdateNeeded,
    VaultUserError,
    vault_failure_reason,
    vault_format_message,
)
from servonaut.services.vault.team_vault_client import require_readable
from tests.format2_position import only_off

pytestmark = only_off("the app under test is the one without the newer format")

_CONFIRMED = {"remote": {"identity": {"trust_status": "confirmed"}}, "local_identity": "fp"}
_PERSONAL = "Your personal vault uses the new vault format. Update Servonaut on this computer to open it."
_TEAM = 'The team vault "Platform" uses the new vault format. Update Servonaut on this computer to open it.'


def _reduced(kind: str, role: str = "owner", grant: str = "placeholder") -> dict[str, Any]:
    """A list row as the service hands it on to an app that cannot read the vault."""
    return {
        "vault_id": f"v-{kind}", "kind": kind, "name": "Platform", "format": 2,
        "my_role": role if grant == "placeholder" else "viewer",
        "my_grant": {"version": 1, "update_required": True} if grant == "placeholder" else None,
        "capabilities": ["discard_vault"],
    }


@pytest.mark.parametrize("grant", ["placeholder", "none"])
@pytest.mark.parametrize("role", ["owner", "admin", "member"])
@pytest.mark.parametrize("kind", ["personal", "team"])
def test_every_vault_and_role_is_asked_to_update_and_nothing_else(kind: str, role: str, grant: str) -> None:
    vault = _reduced(kind, role, grant)

    code = onboarding.vault_problem(vault, _CONFIRMED)

    assert code == "needs_update"
    assert onboarding.problem_step(code, vault).message == (_PERSONAL if kind == "personal" else _TEAM)
    assert not onboarding.is_awaiting_access(vault)
    assert start_over.vault_state(vault) == "needs_update"
    assert start_over.offer(vault, _CONFIRMED).kind == "not_offered"
    with pytest.raises(VaultAppUpdateNeeded, match="update Servonaut"):
        require_readable(vault)


@pytest.mark.parametrize("vault", [
    {"kind": "personal", "format": 1, "my_grant": {"version": 1}},
    {"kind": "team", "my_role": "member", "my_grant": None},
    {"kind": "team", "my_role": "member", "my_grant": None, "format": 1},
    {"kind": "team", "my_grant": {"version": 2, "update_required": False}},
])
def test_another_vault_is_judged_as_before(vault: dict[str, Any]) -> None:
    assert not app_update.needs_app_update(vault)


def test_an_app_that_reads_the_newer_format_judges_such_a_vault_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)

    monkeypatch.setattr(hybrid_kem, "is_usable", lambda: True)

    assert not app_update.needs_app_update(_reduced("team", grant="none"))
    assert not app_update.needs_app_update(_reduced("team"))  # there, a request to update is the service's fault


def test_a_switched_on_app_without_the_algorithms_says_which_library(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)
    monkeypatch.setattr(hybrid_kem, "is_usable", lambda: False)
    vault = {"kind": "team", "name": "Platform", "format": 2, "my_role": "member", "my_grant": None}

    assert app_update.needs_app_update(vault)
    message = onboarding.problem_step("needs_update", vault).message
    assert "its encryption library is too old or was built without it" in message


@pytest.mark.parametrize(("kind", "sentence"), [("personal", _PERSONAL), ("team", _TEAM)])
def test_the_vault_screen_names_the_vault_it_speaks_of(kind: str, sentence: str) -> None:
    assert blocked_sentence("needs_update", _reduced(kind), str) == sentence


@pytest.mark.parametrize(("minimum", "named"), [("0.0.1", False), (None, False), ("999.0.0", True)])
def test_a_minimum_version_is_named_only_when_it_is_above_this_one(minimum: str | None, named: bool) -> None:
    running = get_client_identity().version
    minimum = running if minimum is None else minimum

    said = vault_format_message("vault_format_2", missing_library=False, minimum_version=minimum)

    assert (f"(version {minimum} or newer)" in said) is named, said


def test_the_headline_says_the_update_first_and_the_other_reason_too() -> None:
    lost = {"kind": "team", "name": "Web", "my_role": "owner", "my_grant": None,
            "access_recovery": {"state": "locked_out"}}

    step = onboarding.vault_step([lost, _reduced("team")], status=_CONFIRMED, can_create_personal=False)

    assert step.code == "needs_update"
    assert step.message == f'{_TEAM} Nobody holds the key of the team vault "Web" any more. Its items cannot be read.'


def test_the_headline_asks_for_the_update_before_anything_else() -> None:
    waiting = {"kind": "team", "name": "Web", "my_role": "member", "my_grant": None}

    step = onboarding.vault_step([waiting, _reduced("team")], status={}, can_create_personal=False)

    assert (step.code, step.message) == ("needs_update", _TEAM)


def test_a_grant_run_over_every_vault_names_those_it_left_out() -> None:
    left_out = {"vault": _reduced("team"), "needs_update": True, "grants_processed": False}
    other = {"vault": {"kind": "team", "name": "Web"}, "accepted": [], "skipped": []}

    assert grant_summary([other, left_out]) == (
        'No one is waiting for access. Left out, because they use the new vault format: the team vault "Platform". '
        "Update Servonaut on this computer to open them."
    )
    assert grant_summary([left_out]).startswith("Left out, because")


@pytest.mark.asyncio
async def test_the_servonaut_keys_of_an_upgraded_vault_ask_for_an_update() -> None:
    vaults = MagicMock()
    vaults.list_vaults = AsyncMock(return_value=[_reduced("personal")])
    items = MagicMock()
    items.is_own_personal_vault.return_value = True

    with pytest.raises(PersonalVaultNeedsUpdate) as refused:
        await AppKeyItems(vaults, items, lambda: True).personal_vault_id(create=True)

    assert str(refused.value) == _PERSONAL
    assert refused.value.code == "personal_vault_needs_update"
    vaults.create_personal.assert_not_called()
    vaults.get_vault.assert_not_called()


@pytest.mark.parametrize(("code", "what"), [
    ("personal_vault_needs_update", "Memory Sync"),
    ("config_personal_vault_needs_update", "config sync"),
])
def test_memory_and_config_sync_say_which_of_them_cannot_read_its_key(code: str, what: str) -> None:
    assert custody_code_message(code) == (
        f"Your personal vault uses the new vault format, so {what} cannot read its key on this computer. "
        "Update Servonaut."
    )


def test_shared_memory_and_saved_findings_have_their_own_lock_reason() -> None:
    reason = LockReason.VAULT_NEEDS_UPDATE

    assert "uses the new vault format" in upload_locked_text(reason)
    assert "Update Servonaut" in locked_hint(reason)
    assert "vault identity" not in locked_hint(reason) + upload_locked_text(reason)


@pytest.mark.parametrize("refusal", [
    VaultAppUpdateNeeded("update Servonaut"),
    VaultFormatRequiredError(message="update Servonaut"),
])
def test_the_refusal_is_found_behind_a_wrapper(refusal: Exception) -> None:
    wrapper = RuntimeError("resolving failed")
    wrapper.__cause__ = refusal

    assert app_update.find_app_update(wrapper) is refusal
    assert vault_failure_reason(wrapper) == getattr(refusal, "message", str(refusal))
    assert app_update.find_app_update(VaultUserError("locked")) is None
