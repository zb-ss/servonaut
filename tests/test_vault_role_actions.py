"""A plain team member isn't offered what the service refuses them."""

from __future__ import annotations

import pytest
from textual.widgets import Button, DataTable, Static

from servonaut.screens.vault import VaultScreen
from servonaut.services.format2_switch import Format2Switch
from tests._async_bounds import wait_until
from tests.test_vault_screen import _OnboardingService, _StyledVaultHost

_SIZES = [(160, 50), (100, 30)]
_SAID = "Only an owner or admin of the team can do this."
# What the selected vault has to allow before these buttons can be used.
_GUARDED = (
    "vault_import", "vault_rename_key", "vault_delete_key", "vault_delete_keys", "vault_rotate",
    "vault_exposures", "vault_resolve_exposure", "vault_rotate_exposure",
)
_KEYS = ("p", "n", "x", "D", "R", "e", "o", "t")


def _vault(role: str, *, kind: str = "team", permissions: bool = True) -> dict:
    allowed = role != "member"
    row = {
        "vault_id": f"v-{kind}-{role}", "kind": kind, "name": f"{kind} {role}", "my_role": role,
        "my_grant": {"version": 1}, "counts": {"items": 0, "open_exposures": 0},
    }
    if permissions:
        row["permissions"] = {
            "read_items": True, "write_items": allowed, "grant": allowed, "rotate": allowed,
            "manage": allowed, "view_exposures": allowed,
        }
    return row


async def _open(app, pilot) -> VaultScreen:
    await wait_until(lambda: isinstance(app.screen, VaultScreen) and app.screen._identity_state == "ready")
    screen = app.screen
    await wait_until(lambda: not screen._busy_work)
    await pilot.pause()
    return screen


def _off(screen) -> set[str]:
    return {button_id for button_id in _GUARDED if screen.query_one(f"#{button_id}", Button).disabled}


def _hidden(screen) -> set[str]:
    return {button_id for button_id in _GUARDED if not screen.query_one(f"#{button_id}", Button).display}


def _gone(screen) -> set[str]:
    """The groups that are not on the screen."""
    return {group.id for group in screen.query("#vault_actions .vault_action_group") if not group.display}


def _facts(screen) -> str:
    return " ".join(str(screen.query_one("#vault_inspector_facts", Static).render()).split())


def _footer(screen) -> set[str]:
    return {active.binding.key for active in screen.active_bindings.values() if active.binding.show}


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_a_member_gets_one_line_instead_of_a_form(size) -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[_vault("member")]))
    said: list[str] = []
    app.notify = lambda message, **_kwargs: said.append(str(message))

    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        assert _off(screen) == _hidden(screen) == set(_GUARDED)
        # Nothing is left of the exposure actions, so their heading goes too.
        assert "vault_maintenance_group" in _gone(screen)
        assert not {"vault_keys_group", "vault_identity_group", "vault_danger_group"} & _gone(screen)
        assert not any(
            row.display and not any(button.display for button in row.query(Button))
            for row in screen.query("#vault_actions .vault_group_buttons")
            if any(button.id in _GUARDED for button in row.query(Button))
        )
        assert "e" not in _footer(screen)
        screen.query_one("#vault_table", DataTable).focus()
        for key in _KEYS:
            said.clear()
            await pilot.press(key)
            await pilot.pause()
            assert said == [_SAID], key
            assert app.screen is screen, key


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
@pytest.mark.parametrize("vault", [
    _vault("admin"), _vault("owner"), _vault("owner", kind="personal"),
    # A service that says nothing about permissions is asked, and decides.
    _vault("member", permissions=False),
], ids=["admin", "owner", "personal", "no permissions"])
async def test_who_may_act_is_offered_every_action(size, vault) -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[vault]))
    said: list[str] = []
    app.notify = lambda message, **_kwargs: said.append(str(message))

    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        assert _off(screen) == _hidden(screen) == set()
        assert "vault_maintenance_group" not in _gone(screen)
        assert {"e", "g"} <= _footer(screen)
        screen.query_one("#vault_table", DataTable).focus()
        await pilot.press("n")
        await pilot.pause()
        assert _SAID not in said


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_the_actions_follow_the_vault_under_the_cursor(size, monkeypatch) -> None:
    _hold_the_later_repaint(monkeypatch)
    app = _StyledVaultHost(_OnboardingService(vaults=[_vault("owner", kind="personal"), _vault("member")]))

    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        table = screen.query_one("#vault_table", DataTable)
        table.focus()
        for key, expected in (("down", set(_GUARDED)), ("up", set()), ("down", set(_GUARDED))):
            await pilot.press(key)
            await pilot.pause()
            assert _off(screen) == _hidden(screen) == expected
            assert ("vault_maintenance_group" in _gone(screen)) is bool(expected)
            assert ("e" in _footer(screen)) is not bool(expected)
            assert app.focused is table


def _hold_the_later_repaint(monkeypatch) -> None:
    """The facts are repainted a moment after the cursor rests; the buttons must not wait for that."""
    monkeypatch.setattr("servonaut.screens.vault._FACTS_DELAY", 3600)


def _refused_for_another_reason(role: str) -> dict:
    row = _vault(role)
    row["permissions"].update(rotate=False, grant=False)
    return row


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
@pytest.mark.parametrize("role", ["owner", "admin"])
async def test_an_owner_refused_for_another_reason_sees_the_button_greyed_and_why(size, role) -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[_refused_for_another_reason(role)]))
    said: list[str] = []
    app.notify = lambda message, **_kwargs: said.append(str(message))

    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        assert _off(screen) == {"vault_rotate"}
        assert _hidden(screen) == set()
        assert "can't be changed" in str(screen.query_one("#vault_inspector_facts", Static).render())
        screen.query_one("#vault_table", DataTable).focus()
        await pilot.press("R")
        await pilot.pause()
        assert said == [] and app.screen is screen


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_a_member_keeps_process_grants_to_approve_a_changed_identity(size) -> None:
    asked: list[bool] = []

    class _Service(_OnboardingService):
        async def process_grants(self, **_kwargs):
            asked.append(True)
            return []

    app = _StyledVaultHost(_Service(vaults=[_vault("member")]))

    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        button = screen.query_one("#vault_grants", Button)
        assert button.display and not button.disabled
        assert "g" in _footer(screen)
        screen.query_one("#vault_table", DataTable).focus()
        await pilot.press("g")
        await wait_until(lambda: asked)


@pytest.mark.asyncio
async def test_a_member_whose_identity_is_reported_is_not_offered_it_either() -> None:
    class _Reported(_OnboardingService):
        async def status(self):
            status = await super().status()
            status["remote"]["identity"]["user_id"] = "u-1"
            return status

    row = {**_vault("member"), "roster": [{"user_id": "u-1", "status": "identity_compromised"}]}
    app = _StyledVaultHost(_Reported(vaults=[row]))

    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        assert _off(screen) == _hidden(screen) == set(_GUARDED)
        assert "was not reported can" in _facts(screen)


@pytest.mark.asyncio
async def test_the_buttons_come_back_greyed_between_a_members_vault_and_an_owners(monkeypatch) -> None:
    _hold_the_later_repaint(monkeypatch)
    owned = _refused_for_another_reason("owner")
    owned["permissions"] = {name: False for name in owned["permissions"]}
    app = _StyledVaultHost(_OnboardingService(vaults=[_vault("member"), owned]))

    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        screen.query_one("#vault_table", DataTable).focus()
        assert _hidden(screen) == set(_GUARDED)
        await pilot.press("down")
        await pilot.pause()
        assert _off(screen) == set(_GUARDED) and _hidden(screen) == set()


@pytest.mark.asyncio
async def test_focus_moves_to_the_list_when_its_button_goes() -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[_vault("owner", kind="personal"), _vault("member")]))

    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        table = screen.query_one("#vault_table", DataTable)
        screen.query_one("#vault_import", Button).focus()
        await pilot.pause()
        table.move_cursor(row=1)
        await wait_until(lambda: "vault_import" in _hidden(screen))
        await pilot.pause()
        assert app.focused is table


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_a_member_without_a_personal_vault_can_still_create_one(size) -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[_vault("member")]))

    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        assert not screen.query_one("#vault_create", Button).disabled
        screen.query_one("#vault_table", DataTable).focus()
        await pilot.press("c")
        await wait_until(lambda: app.screen is not screen)
        assert app.screen.query_one("#vault_create_modal")


@pytest.mark.asyncio
@pytest.mark.parametrize("opens_newer", [True, False], ids=["opens it", "needs an update"])
async def test_a_members_vault_in_the_newer_format_hides_actions_only_where_it_opens(opens_newer) -> None:
    class _Service(_OnboardingService):
        async def list_vaults(self):
            return [{**_vault("member"), "format": 2}]

    service = _Service()
    service.vaults = type("Client", (), {"_switch": Format2Switch(opens_newer, usable=lambda: True)})()
    app = _StyledVaultHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        # Where an update is what is missing, the buttons stay, greyed, and the role is not named.
        assert _hidden(screen) == (set(_GUARDED) if opens_newer else set())
        assert screen._selected_needs_update is not opens_newer
