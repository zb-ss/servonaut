"""The Vault screen acts on the vault, item and device the user is looking at.

Vault-wide actions (Rotate, Import, Process grants, Members, Items, Exposures)
must reach the vault whose records are on screen, whichever table is open and
wherever its cursor is. Row actions (Reveal, Approve, Resolve, Rotate exposed
key) must read only the table they belong to.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Awaitable, Callable

import pytest
from textual.widgets import Button, DataTable, Input

from servonaut.services.format2_switch import release_switch
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault import VaultMemberApprovalModal
from servonaut.screens.vault_import_modal import VaultImportModal
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.removed_keys import returned_keys
from servonaut.services.vault.team_vault_client import VaultRotationBlockedError
from tests.format2_position import SWITCHED_ON
from tests._async_bounds import wait_until
from tests._vault_target_harness import (
    VAULT_A, VAULT_B, FakeVaultService, VaultHost, move_cursor, press, ready, settle, short,
    vault_screen,
)

pytestmark = pytest.mark.asyncio


async def _confirm_typed(app: Any, pilot: Any, word: str) -> None:
    await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen) and bool(app.screen.query("#confirm_input")))
    app.screen.query_one("#confirm_input", Input).value = word
    await pilot.pause()
    button = app.screen.query_one("#btn_confirm", Button)
    button.post_message(Button.Pressed(button))
    await settle(app, pilot)


async def _approve_grant(app: Any, pilot: Any) -> None:
    await wait_until(lambda: isinstance(app.screen, VaultMemberApprovalModal))
    button = app.screen.query_one("#vault_member_approve", Button)
    button.post_message(Button.Pressed(button))
    await settle(app, pilot)


async def _import_target(app: Any, pilot: Any) -> str:
    await wait_until(lambda: isinstance(app.screen, VaultImportModal))
    target = app.screen._vault_id
    app.screen.dismiss(None)
    await pilot.pause()
    return short(target)


async def _rotate(app: Any, pilot: Any) -> None:
    await press(app, pilot, "vault_rotate")
    await _confirm_typed(app, pilot, "CHANGE" if SWITCHED_ON else "ROTATE")


async def _grants(app: Any, pilot: Any) -> None:
    await press(app, pilot, "vault_grants")
    await _approve_grant(app, pilot)


async def _run(steps: Callable[[Any, Any, FakeVaultService], Awaitable[Any]]) -> Any:
    service = FakeVaultService()
    app = VaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        await ready(app, pilot)
        service.calls.clear()
        return await steps(app, pilot, service)


VAULT_TARGETS = "rotate", "process_grants", "get_vault", "list_items", "list_exposures"


@pytest.mark.parametrize("name,vault_row,expected,view_row", [
    ("items", 0, VAULT_A, 1),
    ("devices", 0, VAULT_A, 1),
    ("members", 1, VAULT_B, 0),
])
@pytest.mark.parametrize("action", ["rotate", "grants"])
async def test_vault_wide_actions_hit_the_vault_on_screen_not_a_table_cursor(
    name: str, vault_row: int, expected: str, view_row: int, action: str,
) -> None:
    """Open a view of one vault, put the cursor on another row, act on the vault."""

    async def steps(app: Any, pilot: Any, service: FakeVaultService) -> list:
        await move_cursor(app, pilot, vault_row)
        await press(app, pilot, "vault_roster" if name == "members" else "vault_items")
        if name == "devices":
            await press(app, pilot, "vault_devices")
        await move_cursor(app, pilot, view_row)
        service.calls.clear()
        await (_rotate if action == "rotate" else _grants)(app, pilot)
        return service.targets(*VAULT_TARGETS)

    targets = await _run(steps)
    wanted = [f"{'rotate' if action == 'rotate' else 'process_grants'}->{short(expected)}"]
    if action == "grants" and name == "members":  # the open list is read again
        wanted.append(f"get_vault->{short(expected)}")
    assert targets == wanted


async def test_a_key_change_nobody_knows_the_outcome_of_is_not_called_undone() -> None:
    """The service answers a sent change with an error; it may have been made."""
    from tests.test_vault_recovery_keys_screen import _answer_lost

    async def steps(app: Any, pilot: Any, service: FakeVaultService) -> tuple[str, list[str]]:
        async def rotate(**_kwargs: Any) -> Any:
            raise _answer_lost()

        service.rotate = rotate
        notices: list[str] = []
        app.notify = lambda message, **_kwargs: notices.append(str(message))
        await _rotate(app, pilot)
        status = vault_screen(app).query_one("#vault_status")
        await wait_until(lambda: "HTTP 500" in str(status.render()))
        return str(status.render()), notices

    said, notices = await _run(steps)

    assert said.startswith("It is not known whether the vault key was changed (") and said.endswith(").")
    assert not [notice for notice in notices if "not changed" in notice or "not rotated" in notice]


async def test_import_from_the_items_view_targets_the_open_vault() -> None:
    async def steps(app: Any, pilot: Any, service: FakeVaultService) -> str:
        await move_cursor(app, pilot, 0)
        await press(app, pilot, "vault_items")
        await move_cursor(app, pilot, 1)
        await press(app, pilot, "vault_import")
        return await _import_target(app, pilot)

    assert await _run(steps) == short(VAULT_A)


async def test_import_from_an_empty_items_table_targets_the_open_vault() -> None:
    async def steps(app: Any, pilot: Any, service: FakeVaultService) -> str:
        await move_cursor(app, pilot, 1)
        await press(app, pilot, "vault_items")
        screen = vault_screen(app)
        screen._items = []
        screen._render_items()
        await pilot.pause()
        await press(app, pilot, "vault_import")
        return await _import_target(app, pilot)

    assert await _run(steps) == short(VAULT_B)


async def test_a_devices_row_does_not_pick_a_vault_for_import_or_items() -> None:
    """The vault highlighted in the list stays the target; a device row never is."""

    async def steps(app: Any, pilot: Any, service: FakeVaultService) -> tuple:
        await move_cursor(app, pilot, 0)
        await press(app, pilot, "vault_devices")
        await move_cursor(app, pilot, 1)
        service.calls.clear()
        await press(app, pilot, "vault_import")
        target = await _import_target(app, pilot)
        await press(app, pilot, "vault_items")
        return target, service.targets(*VAULT_TARGETS)

    assert await _run(steps) == (short(VAULT_A), [f"list_items->{short(VAULT_A)}"])


async def test_members_tab_then_grants_and_rotate_hit_the_vault_whose_members_are_shown() -> None:
    async def steps(app: Any, pilot: Any, service: FakeVaultService) -> list:
        await move_cursor(app, pilot, 0)
        await press(app, pilot, "vault_items")
        await press(app, pilot, "vault_refresh")
        await move_cursor(app, pilot, 1)
        await press(app, pilot, "vault_roster")
        service.calls.clear()
        await _grants(app, pilot)
        await _rotate(app, pilot)
        await press(app, pilot, "vault_exposures")
        return service.targets(*VAULT_TARGETS)

    assert await _run(steps) == [
        f"process_grants->{short(VAULT_B)}", f"get_vault->{short(VAULT_B)}",  # the open list is read again
        f"rotate->{short(VAULT_B)}", f"list_exposures->{short(VAULT_B)}",
    ]


async def test_the_roster_view_records_which_vault_it_shows() -> None:
    async def steps(app: Any, pilot: Any, service: FakeVaultService) -> str:
        await move_cursor(app, pilot, 1)
        await press(app, pilot, "vault_roster")
        return short(vault_screen(app)._selected_vault_id)

    assert await _run(steps) == short(VAULT_B)


async def test_highlighting_a_vault_makes_it_the_selected_one_and_a_redraw_keeps_the_cursor_on_it() -> None:
    async def steps(app: Any, pilot: Any, service: FakeVaultService) -> tuple:
        screen = vault_screen(app)
        await move_cursor(app, pilot, 1)
        selected = short(screen._selected_vault_id)
        screen._render_vaults()
        await pilot.pause()
        await pilot.pause()
        return selected, screen.query_one("#vault_table", DataTable).cursor_row, short(screen._selected_vault_id)

    assert await _run(steps) == (short(VAULT_B), 1, short(VAULT_B))


async def test_vault_actions_without_a_selected_vault_ask_for_one() -> None:
    async def steps(app: Any, pilot: Any, service: FakeVaultService) -> tuple:
        await press(app, pilot, "vault_devices")
        vault_screen(app)._selected_vault_id = None
        service.calls.clear()
        for button in ("vault_rotate", "vault_grants", "vault_roster", "vault_import"):
            await press(app, pilot, button)
        return service.targets(*VAULT_TARGETS), type(app.screen).__name__, [n.message for n in app._notifications]

    targets, screen_name, notices = await _run(steps)
    assert targets == [] and screen_name == "VaultScreen"
    assert notices.count("Select a vault first.") == 4


@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_the_reason_of_a_refused_rotation_stays_on_the_screen(size: tuple[int, int]) -> None:
    command = "servonaut vault delete item-1 --vault vault-1 --unverified"

    class Refusing(FakeVaultService):
        async def rotate(self, *, vault_id: str, **kw: Any) -> str:
            raise VaultRotationBlockedError(f"Key rotation did not run: nothing was changed. Remove it with `{command}`.")

    app = VaultHost(Refusing())
    async with app.run_test(size=size) as pilot:
        await ready(app, pilot)
        await _rotate(app, pilot)
        status = vault_screen(app).query_one("#vault_status")

        assert command in str(status.render()).replace("\n", " ")
        assert status.region.height == status.virtual_region.height
        assert vault_screen(app).region.contains_region(status.region)
        notice = [note.message for note in app._notifications]
        assert not any(command in message for message in notice)
        assert any(("not changed" if SWITCHED_ON else "not rotated") in message for message in notice)


async def test_a_finished_rotation_is_said_in_one_sentence() -> None:
    class Rotating(FakeVaultService):
        async def rotate(self, *, vault_id: str, **kw: Any) -> dict:
            return {"vault": {"kind": "team", "name": "Deploy keys"}, "current_version": 3, "grants_created": 2}

    app = VaultHost(Rotating())
    async with app.run_test(size=(100, 30)) as pilot:
        await ready(app, pilot)
        await _rotate(app, pilot)

        assert vault_screen(app)._status_raw == (
            'The key of "Deploy keys" was replaced (now version 3). 2 people have access.'
        )


async def test_a_key_that_came_back_is_named_whole_on_a_small_terminal(tmp_path) -> None:
    vault_id, key_id = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
    state = VaultLocalState(tmp_path / "vault_state.json")
    state.note_listed_recovery_keys(vault_id, [key_id], vault_format=1)
    state.note_listed_recovery_keys(vault_id, [], vault_format=1)
    sentence = await returned_keys(SimpleNamespace(_state=state), {
        "vault_id": vault_id, "scope": "team:t1", "my_role": "owner",
        "escrow": [{"escrow_id": key_id, "label": "Office safe in the second floor cabinet"}],
    }, None)

    class Refusing(FakeVaultService):
        async def rotate(self, *, vault_id: str, **kw: Any) -> str:
            raise VaultRotationBlockedError(sentence)

    app = VaultHost(Refusing())
    async with app.run_test(size=(100, 30)) as pilot:
        await ready(app, pilot)
        await _rotate(app, pilot)
        status = vault_screen(app).query_one("#vault_status")

        shown = "".join(str(status.render()).split())
        # With the newer format on, the command is said as the name of its button.
        named = (["(id 22222222)", "Remove it with Remove key"] if release_switch().ready
                 else ["--key 22222222`"])
        assert all("".join(words.split()) in shown for words in named), shown
        assert "".join("say whether to keep it.".split()) in shown
        assert status.region.height == status.virtual_region.height
        assert vault_screen(app).region.contains_region(status.region)
