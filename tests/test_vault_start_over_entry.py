"""The Vault screen around starting over: how it is offered, and where it leads afterwards."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from textual.widgets import Button, Static

from servonaut.screens.vault_import_modal import VaultImportModal
from servonaut.screens.vault_start_over import VaultStartOverScreen
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import StartOverRefused

from tests._async_bounds import wait_until
from tests.test_vault_blocked_screen import _loaded, _personal, _text
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_start_over_screen import _Service, result


def _shared(vault_id: str = "v-team", grant: Any = True) -> dict[str, Any]:
    return {"vault_id": vault_id, "kind": "team", "name": "Platform", "my_role": "owner",
            "my_grant": {"version": 1} if grant else None, "counts": {"items": 1, "open_exposures": 0}}


def _new(**changes: Any) -> dict[str, Any]:
    row = {"vault_id": "v-new", "kind": "personal", "name": "Personal", "my_role": "owner",
           "my_grant": {"version": 1}, "counts": {"items": 0, "open_exposures": 0}}
    return {**row, **changes}


class _Replacing(_Service):
    """A team vault is listed first; after the removal the new personal vault is listed last."""

    def __init__(self, listed_afterwards: list[dict[str, Any]], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.vaults = [_shared(), _personal()]
        self.listed_afterwards = listed_afterwards

    async def create_vault_after_start_over(self, done):
        self.vaults = self.listed_afterwards
        return result(new_vault="created", new_vault_id="v-new")

    async def others_can_read(self, vault_id: str) -> bool:
        return False


async def _import_after_starting_over(app, pilot) -> Any:
    screen = await _loaded(app, pilot)
    await pilot.press("N")
    await wait_until(lambda: getattr(app.screen, "_step", "") == "review")
    await pilot.press("ctrl+s")
    await wait_until(lambda: app.screen._step == "name")
    await pilot.pause()
    await pilot.press(*"Personal", "enter", "enter")
    await wait_until(lambda: getattr(app.screen, "_step", "") == "done")
    await pilot.pause()
    await pilot.press("p")
    return screen


@pytest.mark.asyncio
async def test_import_goes_into_the_new_personal_vault_not_the_first_listed() -> None:
    app = _StyledVaultHost(_Replacing([_shared(), _new()]))
    async with app.run_test(size=(160, 50)) as pilot:
        await _import_after_starting_over(app, pilot)
        await wait_until(lambda: isinstance(app.screen, VaultImportModal))

        assert app.screen._vault_id == "v-new"


@pytest.mark.asyncio
@pytest.mark.parametrize("listed", [
    [_shared()], [_shared(), _new(kind="team")], [_shared(), _new(my_grant=None)],
], ids=["not-listed", "not-personal", "not-open"])
async def test_nothing_is_imported_when_the_new_vault_cannot_be_used(listed) -> None:
    app = _StyledVaultHost(_Replacing(listed))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _import_after_starting_over(app, pilot)
        await wait_until(lambda: app.screen is screen and not screen._busy_work
                         and "nothing was imported" in _text(screen, "#vault_status"))
        await pilot.pause(0.2)

        assert not isinstance(app.screen, VaultImportModal)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_start_over_acts_on_the_personal_vault_whichever_row_is_selected(size) -> None:
    service = _Service()
    service.vaults = [_shared(), _personal()]
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)
        assert screen._selected_vault()["vault_id"] == "v-team"
        button = screen.query_one("#vault_start_over", Button)
        assert button.display and not button.disabled
        assert "Next: Start over (N)" in _text(screen, "#vault_next_step")

        await pilot.press("N")
        await wait_until(lambda: isinstance(app.screen, VaultStartOverScreen))
        assert app.screen._vault_id == "v-1"


@pytest.mark.asyncio
async def test_start_over_is_not_offered_outside_the_vault_list() -> None:
    service = _Service()
    service.vaults = [_shared(), _personal()]
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        assert screen.query_one("#vault_start_over", Button).display

        screen.action_items()
        await wait_until(lambda: screen._table_mode == "items" and not screen._busy_work)
        await pilot.pause()

        assert not screen.query_one("#vault_start_over", Button).display
        await pilot.press("N")
        await pilot.pause(0.2)
        assert app.screen is screen


@pytest.mark.asyncio
async def test_a_vault_with_its_recovery_key_is_not_the_suggested_step() -> None:
    service = _Service()
    service.vaults = [_personal("escrow")]
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert screen.query_one("#vault_start_over", Button).display
        assert "Start over" not in _text(screen, "#vault_next_step")
        said = _text(screen, "#vault_status")
        assert "If you no longer have the key" in said and "choose Start over on the Vault screen" in said


@pytest.mark.asyncio
async def test_a_recovered_key_is_not_described_as_no_key_at_all() -> None:
    service = _Service()
    service.vaults = [{**_personal(), "my_grant": {"version": 1}}]
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        said = _text(screen, "#vault_status")
        assert "holds a recovered key" in said and "no recovery key holds its key" not in said
        assert "Start over" not in _text(screen, "#vault_next_step")


class _Noted(_Service):
    """This computer notes a removal that got no answer."""

    def __init__(self, finished: Any, noted: bool = True) -> None:
        super().__init__()
        self.vaults = []
        self.finished = finished
        self.noted = noted
        self.finishes = 0

    def start_over_unsettled(self) -> bool:
        return self.noted

    async def finish_pending_start_over(self):
        self.finishes += 1
        if isinstance(self.finished, BaseException):
            raise self.finished
        self.noted = False
        return self.finished


async def _listed(app, pilot) -> Any:
    await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "ready" and not app.screen._busy_work)
    await pilot.pause(0.2)
    return app.screen


@pytest.mark.asyncio
async def test_the_vault_screen_finishes_an_unanswered_removal_and_creates_nothing() -> None:
    service = _Noted(result(outcome="already_removed", removed=None))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _listed(app, pilot)

        said = _text(screen, "#vault_status")
        for part in ("Your old personal vault was already removed", "choose Set up Memory Sync",
                     "your next upload makes a new key", "remove them from authorized_keys"):
            assert part in said, part
        assert service.finishes == 1 and service.created == [] and service.confirmations == []


@pytest.mark.asyncio
@pytest.mark.parametrize("finished, noted, asked", [
    (None, False, 0), (None, True, 1), (StartOverRefused("outcome_unknown"), True, 1), (OSError("gone"), True, 1),
], ids=["no-note", "still-there", "cannot-tell", "failed"])
async def test_an_unsettled_note_never_blocks_the_screen(finished, noted, asked) -> None:
    service = _Noted(finished, noted)
    service.vaults = [_new()]
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _listed(app, pilot)

        assert [row["vault_id"] for row in screen._vaults] == ["v-new"]
        assert "already removed" not in str(screen.query_one("#vault_status", Static).render())
        assert service.finishes == asked


@pytest.mark.asyncio
async def test_memory_sync_is_opened_without_reloading_the_vault_screen() -> None:
    service = _Replacing([_shared(), _new()])
    reads: list[int] = []
    list_vaults = service.list_vaults

    async def counted():
        reads.append(1)
        return await list_vaults()

    service.list_vaults = counted
    app = _StyledVaultHost(service)
    opened: list[bool] = []
    app.open_memory_sync = lambda: opened.append(True)
    async with app.run_test(size=(160, 50)) as pilot:
        await _loaded(app, pilot)
        await pilot.press("N")
        await wait_until(lambda: getattr(app.screen, "_step", "") == "review")
        await pilot.press("ctrl+s")
        await wait_until(lambda: app.screen._step == "name")
        await pilot.pause()
        await pilot.press(*"Personal", "enter", "enter")
        await wait_until(lambda: getattr(app.screen, "_step", "") == "done")
        await pilot.pause()
        before = len(reads)

        await pilot.press("m")
        await wait_until(lambda: opened == [True])
        await pilot.pause(0.3)

        assert len(reads) == before


_NONE_LEFT = "You have no personal vault now. To make a new, empty one, choose Create vault (c)."


@pytest.mark.asyncio
@pytest.mark.parametrize("vaults, can_create, said", [
    ([_shared()], True, True), ([_shared()], False, False), ([_shared(), _new()], True, False),
], ids=["none-left", "plan-without-one", "has-one"])
async def test_after_a_finished_removal_it_says_when_there_is_no_personal_vault(vaults, can_create, said) -> None:
    service = _Noted(result(outcome="already_removed", removed=None))
    service.vaults = vaults
    service.can_create = can_create
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _listed(app, pilot)

        status = _text(screen, "#vault_status")
        assert "Finishing on this computer." in status
        assert (f"Finishing on this computer. {_NONE_LEFT}" in status) is said
        assert (_NONE_LEFT in status) is said


@pytest.mark.asyncio
async def test_a_finished_removal_is_told_even_when_the_vaults_cannot_be_listed() -> None:
    service = _Noted(result(outcome="already_removed", removed=None))

    async def unreachable():
        raise OSError("offline")

    service.list_vaults = unreachable
    app = _StyledVaultHost(service)
    told: list[str] = []
    app.notify = lambda message, **_kwargs: told.append(str(message))
    async with app.run_test(size=(160, 50)):
        await wait_until(lambda: any("Finishing on this computer." in text for text in told))


@pytest.mark.asyncio
async def test_a_personal_vault_can_be_created_beside_a_selected_team_vault() -> None:
    async def teams() -> list[dict[str, Any]]:
        return []

    account = SimpleNamespace(can_create_personal_vault=lambda: True, teams=SimpleNamespace(list_teams=teams))

    options = await VaultCommandService.creatable_vaults(account, [_shared()])

    assert [option["team"] for option in options] == [None]
