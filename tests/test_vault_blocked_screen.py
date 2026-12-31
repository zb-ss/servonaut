"""The Vault screen explains a vault it cannot open instead of calling it ready."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from textual.widgets import Button, Input, Static

from servonaut.screens._vault_blocked import unopenable_sentence
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault_start_over import VaultStartOverScreen
from servonaut.services.redaction_service import RedactionService
from servonaut.services.vault.app_keys import PersonalVaultUnopenable
from servonaut.services.vault.reported_holder import saved_under

from servonaut.services.format2_switch import release_switch
from tests.format2_position import SWITCHED_ON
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
        assert f"no device and no {'vault ' if SWITCHED_ON else ''}recovery key holds its key" in facts
        assert "choose Start over on the Vault screen" in facts


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_start_over_is_offered_only_for_a_vault_that_can_be_replaced(size) -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[_personal()]))
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)
        button = screen.query_one("#vault_start_over", Button)

        assert button.display and not button.disabled
        assert "Next: Start over (N)" in _text(screen, "#vault_next_step")
        await pilot.press("N")
        await wait_until(lambda: isinstance(app.screen, VaultStartOverScreen))


@pytest.mark.asyncio
@pytest.mark.parametrize("vault", [_personal(None), _team()], ids=["state-unknown", "team"])
async def test_start_over_is_not_there_otherwise(vault) -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[vault]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert not screen.query_one("#vault_start_over", Button).display
        assert not screen.query_one("#vault_lost_devices", Button).display


@pytest.mark.asyncio
@pytest.mark.parametrize("size, demo", [((160, 50), False), ((100, 30), False), ((160, 50), True)])
async def test_losing_every_device_asks_with_the_devices_first_and_gives_that_reason(size, demo) -> None:
    class _Away(_OnboardingService):
        reasons: list[str] = []

        async def status(self):
            devices = [{"name": "laptop [old]", "platform": "linux", "status": "active",
                        "last_seen_at": "2026-01-02T10:00:00Z"},
                       {"name": "gone", "platform": "linux", "status": "revoked"}]
            return {"remote": {"identity": {"identity_id": "i", "trust_status": "confirmed"}, "devices": devices},
                    "local_identity": None, "fingerprint": None}

        async def reset_identity(self, *, reason, recovery_confirmation):
            self.reasons.append(reason)
            return {}

    service = _Away()
    app = _StyledVaultHost(service)
    app.demo_mode = demo
    app.redaction_service = RedactionService()
    async with app.run_test(size=size) as pilot:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "remote_identity"
                         and not app.screen._busy_work)
        screen = app.screen
        button = screen.query_one("#vault_lost_devices", Button)
        assert button.display and not button.disabled

        screen.action_lost_devices()
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen))
        await pilot.pause()
        said = " ".join(str(part.render()) for part in app.screen.query(Static))
        assert "1 device still holds your vault identity: " in said and "gone" not in said
        assert ("laptop [old]" in said) is not demo
        app.screen.query_one("#confirm_input", Input).value = "RESET"
        await pilot.pause()
        await pilot.click("#btn_confirm")
        await wait_until(lambda: service.reasons == ["lost_all_devices"])


@pytest.mark.asyncio
async def test_the_buttons_of_a_lost_identity_leave_the_screen_together_while_work_runs() -> None:
    class _Away(_OnboardingService):
        async def status(self):
            devices = [{"name": "laptop", "status": "active", "last_seen_at": "2026-01-02T10:00:00Z"}]
            return {"remote": {"identity": {"identity_id": "i", "trust_status": "confirmed"}, "devices": devices},
                    "local_identity": None, "fingerprint": None}

    app = _StyledVaultHost(_Away())
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "remote_identity"
                         and not app.screen._busy_work)
        screen = app.screen
        buttons = [screen.query_one(f"#vault_{name}", Button) for name in ("recover", "add_device", "lost_devices")]
        await wait_until(lambda: all(button.display for button in buttons))

        async with screen._busy("Working…"):
            await wait_until(lambda: not buttons[0].display)
            assert [button.display for button in buttons] == [False, False, False]

        await wait_until(lambda: all(button.display and not button.disabled for button in buttons))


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
        named = "“Platform [team]”" if release_switch().ready else '"Platform [team]"'
        assert f"team vault {named}" in status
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

        # The newer format has name and state on one line of a narrow screen.
        state = "Personal · cannot be opened" if release_switch().ready else "State: cannot be opened"
        assert state in _text(screen, "#vault_inspector_facts")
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
        assert "Nobody there may reset it yet" in status
        assert ("choose Change vault key right away" if SWITCHED_ON else "vault rotate --vault") in status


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
        assert "Your personal vault cannot be opened" in _text(screen, "#vault_status")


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


_SIZES = [(160, 50), (100, 30)]
_ITEM_NAME = "Deploy [bold]key"


def _redacting(app, secret: str) -> None:
    app.demo_mode = True
    app.redaction_service = SimpleNamespace(
        scrub_stream=lambda text: str(text).replace(secret, "[hidden]"),
        redact_name=lambda name: str(name).replace(secret, "[hidden]"),
    )


def _service_with_items(count: int, *, noted: bool = True) -> _OnboardingService:
    """An open team vault whose items were last saved under the identity of the note, if there is one."""
    row = {**_team(), "my_grant": {"version": 1}, "access_recovery": None}
    rows = [{"item_id": f"item-{number}", "type": "secret", "revision": 1, "author_identity_id": "sam",
             "name": f"{_ITEM_NAME} {number}"} for number in range(1, count + 1)]
    service = _OnboardingService(vaults=[row])

    async def list_items(**_kwargs):
        return {"data": rows}

    async def ssh_key_choices(**_kwargs):
        return []

    service.list_items = list_items
    service.ssh_key_choices = ssh_key_choices
    service.reported_items = lambda *, vault_id, rows, names: saved_under(rows, "sam", names) if noted else []
    return service


async def _items_status(app, pilot) -> str:
    screen = await _loaded(app, pilot)
    screen.action_items()
    await wait_until(lambda: screen._table_mode == "items" and not screen._busy_work
                     and any(said in _text(screen, "#vault_status") for said in ("Items loaded", "Last saved under")))
    return _text(screen, "#vault_status")


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
@pytest.mark.parametrize("count", [1, 7])
async def test_the_items_view_names_what_the_reported_member_saved_last(size, count) -> None:
    app = _StyledVaultHost(_service_with_items(count))
    async with app.run_test(size=size) as pilot:
        status = await _items_status(app, pilot)

        assert "Last saved under the reported vault identity" in status
        assert "check them before you use them" in status
        for number in range(1, min(count, 5) + 1):
            assert f"{_ITEM_NAME} {number}" in status
        assert f"{_ITEM_NAME} 6" not in status
        assert ("and 2 more" in status) is (count == 7)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_the_items_view_says_nothing_about_it_without_a_note(size) -> None:
    app = _StyledVaultHost(_service_with_items(1, noted=False))
    async with app.run_test(size=size) as pilot:
        status = await _items_status(app, pilot)

        assert "reported" not in status and "Items loaded" in status


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_demo_mode_hides_the_names_of_those_items(size) -> None:
    app = _StyledVaultHost(_service_with_items(7))
    _redacting(app, _ITEM_NAME)
    async with app.run_test(size=size) as pilot:
        status = await _items_status(app, pilot)

        assert "Last saved under the reported vault identity" in status
        assert "Deploy" not in status and "[hidden] 1" in status


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_the_due_key_change_is_said_until_it_was_made(size) -> None:
    row = _team()
    due = [row["vault_id"]]
    service = _OnboardingService(vaults=[row])
    service.key_change_due_ids = lambda: list(due)
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)

        for selector in ("#vault_status", "#vault_inspector_facts"):
            shown = _text(screen, selector)
            assert "Platform [team]: access came from" in shown and "Change the vault key now" in shown

        due.clear()
        screen.action_refresh()
        await wait_until(lambda: "Change the vault key now" not in _text(screen, "#vault_status"))
        screen = await _loaded(app, pilot)

        for selector in ("#vault_status", "#vault_inspector_facts"):
            assert "Change the vault key now" not in _text(screen, selector)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_demo_mode_hides_the_vault_name_in_the_due_key_change(size) -> None:
    row = _team()
    service = _OnboardingService(vaults=[row])
    service.key_change_due_ids = lambda: [row["vault_id"]]
    app = _StyledVaultHost(service)
    _redacting(app, row["name"])
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)

        for selector in ("#vault_status", "#vault_inspector_facts"):
            shown = _text(screen, selector)
            assert "[hidden]: access came from" in shown and "Platform" not in shown


@pytest.mark.asyncio
@pytest.mark.parametrize("role, says", [
    ("owner", f"must be changed ({'Change' if SWITCHED_ON else 'Rotate'} vault key)"),
    ("member", "Ask an owner or admin"),
])
async def test_a_key_change_the_service_asks_for_is_said(role, says) -> None:
    row = {**_team(), "my_role": role, "rotation": {"required": True},
           "my_grant": {"version": 1}, "access_recovery": None}
    app = _StyledVaultHost(_OnboardingService(vaults=[row]))
    async with app.run_test(size=_SIZES[0]) as pilot:
        screen = await _loaded(app, pilot)

        for selector in ("#vault_status", "#vault_inspector_facts"):
            shown = _text(screen, selector)
            assert "the vault key must be changed" in shown and says in shown
