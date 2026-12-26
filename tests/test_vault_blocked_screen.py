"""The Vault screen explains a vault it cannot open instead of calling it ready."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from textual.widgets import Static

from servonaut.screens._vault_blocked import unopenable_sentence
from servonaut.services.vault.app_keys import PersonalVaultUnopenable

from tests._async_bounds import wait_until
from tests.test_vault_screen import _OnboardingService, _StyledVaultHost


def _personal(state: str | None = "locked_out") -> dict[str, Any]:
    recovery = None if state is None else {"state": state}
    return {"vault_id": "v-1", "kind": "personal", "name": "Personal", "my_role": "owner", "my_grant": None,
            "access_recovery": recovery, "capabilities": ["discard_vault"], "counts": {"items": 7}}


def _team() -> dict[str, Any]:
    return {"vault_id": "v-2", "kind": "team", "name": "Platform [team]", "my_role": "owner", "my_grant": None,
            "access_recovery": {"state": "held_by_member", "member_user_ids": [1]},
            "roster": [{"user_id": 1, "display_name": "Dana [bold]Example"}], "counts": {}}


def _text(screen, selector: str) -> str:
    return " ".join(str(screen.query_one(selector, Static).render()).split())


async def _loaded(app, pilot):
    await wait_until(lambda: getattr(app.screen, "_identity_state", "loading") == "ready"
                     and not app.screen._busy_work and app.screen._vaults)
    await pilot.pause(0.2)
    return app.screen


@pytest.mark.asyncio
async def test_the_status_line_and_inspector_explain_an_unopenable_personal_vault() -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[_personal()]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert "Your personal vault cannot be opened any more" in _text(screen, "#vault_status")
        facts = _text(screen, "#vault_inspector_facts")
        assert "State: cannot be opened" in facts
        assert "no device and no recovery key holds its key" in facts
        # The screen cannot remove a vault itself: it names the command that can.
        assert "servonaut vault start-over" in facts


@pytest.mark.asyncio
async def test_listing_items_explains_instead_of_reading_the_vault() -> None:
    service = _OnboardingService(vaults=[_personal("escrow")])
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen._status("")

        screen.action_items()
        await pilot.pause()

        assert "starts with SVTR1-" in _text(screen, "#vault_status")
        assert service.item_calls == 0


@pytest.mark.asyncio
async def test_create_vault_explains_why_there_is_nothing_to_create() -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[_personal(None)], options=[]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen._status("")

        screen.action_create()
        await wait_until(lambda: "cannot be created" in _text(screen, "#vault_status"))

        assert "does not say whether anything else can still open it" in _text(screen, "#vault_status")


@pytest.mark.asyncio
async def test_a_team_owner_reads_who_holds_the_key_with_names_shown_literally() -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[_team()]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        status = _text(screen, "#vault_status")
        assert 'team vault "Platform [team]"' in status
        assert "Make Dana [bold]Example an admin of the team." in status
        assert "approve your own earlier vault identity" in status
        assert "Dana [bold]Example needs a device that still works" in status
        assert "State: held by a member" in _text(screen, "#vault_inspector_facts")


@pytest.mark.asyncio
async def test_the_key_holder_is_named_from_the_single_vault() -> None:
    row = _team()
    roster = row.pop("roster")

    class Service(_OnboardingService):
        async def add_holder_names(self, *, vaults):
            return [{**vault, "roster": roster} for vault in vaults]

    app = _StyledVaultHost(Service(vaults=[row]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert "Make Dana [bold]Example an admin" in _text(screen, "#vault_status")


@pytest.mark.asyncio
async def test_a_personal_vault_with_a_grant_can_still_be_closed() -> None:
    vault = {**_personal("escrow"), "my_grant": {"version": 1}}
    service = _OnboardingService(vaults=[vault])
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _loaded(app, pilot)

        assert "State: recovery key only" in _text(screen, "#vault_inspector_facts")
        screen.action_items()
        await pilot.pause()

        assert "cannot yet open a personal vault with it" in _text(screen, "#vault_status")
        assert service.item_calls == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_a_reported_key_holder_is_named_as_the_way_back(size) -> None:
    row = _team()
    row["roster"][0]["status"] = "identity_compromised"
    app = _StyledVaultHost(_OnboardingService(vaults=[row]))
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)

        status = _text(screen, "#vault_status")
        assert "Dana [bold]Example still can, but their vault identity was reported" in status
        assert "Nobody there may reset it yet" in status and "vault rotate --vault" in status


@pytest.mark.asyncio
async def test_an_unnamed_key_holder_is_not_to_be_made_admin() -> None:
    row = _team()
    del row["roster"]
    app = _StyledVaultHost(_OnboardingService(vaults=[row]))
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _loaded(app, pilot)

        status = _text(screen, "#vault_status")
        assert "could not read who that is. Refresh before you change anything" in status
        assert "admin" not in status


def test_a_refused_personal_vault_is_explained_with_the_screens_own_sentence() -> None:
    assert "no device and no recovery key" in unopenable_sentence(PersonalVaultUnopenable("start_over", "x"))
    assert unopenable_sentence(PersonalVaultUnopenable()) is None
    assert unopenable_sentence(OSError("offline")) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["action_grants", "action_rotate"])
async def test_a_closed_personal_vault_with_a_grant_runs_no_vault_work(action: str) -> None:
    vault = {**_personal(), "my_grant": {"version": 1}}
    app = _StyledVaultHost(_OnboardingService(vaults=[vault]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen._status("")

        getattr(screen, action)()
        await pilot.pause()

        assert app.screen is screen
        assert "cannot be opened any more" in _text(screen, "#vault_status")


@pytest.mark.asyncio
async def test_demo_mode_hides_the_key_holders_name() -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[_team()]))
    app.demo_mode = True
    app.redaction_service = SimpleNamespace(
        scrub_stream=lambda text: str(text).replace("Dana [bold]Example", "[person]")
    )
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        shown = _text(screen, "#vault_status") + _text(screen, "#vault_inspector_facts")
        assert "Dana" not in shown
        assert "[person]" in shown


@pytest.mark.asyncio
async def test_a_key_that_still_has_to_be_changed_is_said_on_the_status_line() -> None:
    row = _team()
    service = _OnboardingService(vaults=[row])
    service.key_change_due_ids = lambda: [row["vault_id"]]
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _loaded(app, pilot)

        assert "Change the vault key now" in _text(screen, "#vault_status")
