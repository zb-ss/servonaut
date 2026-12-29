"""The Rotate, Import and Process grants dialogs name the vault they act on."""

from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import DataTable, Static

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault import VaultMemberApprovalModal
from servonaut.screens.vault_import_modal import VaultImportModal
from tests.format2_position import SWITCHED_ON
from tests._async_bounds import wait_until
from tests._vault_target_harness import FakeVaultService, VaultHost, move_cursor, press, ready

pytestmark = pytest.mark.asyncio

HOSTILE = "Platform [ @click=app.bell]team [/ [PROD]"


async def _open(names: dict, steps: Any) -> Any:
    service = FakeVaultService(names=names)
    app = VaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        await ready(app, pilot)
        return await steps(app, pilot)


def _plain(widget: Static) -> str:
    return widget.visual.plain


async def test_rotate_dialog_names_the_vault_and_keeps_its_other_lines() -> None:
    async def steps(app: Any, pilot: Any) -> tuple:
        await move_cursor(app, pilot, 1)
        await press(app, pilot, "vault_items")
        await press(app, pilot, "vault_rotate")
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen))
        return _plain(app.screen.query_one("#modal_description", Static)), app.screen._title

    description, title = await _open({"B": HOSTILE}, steps)
    assert description.startswith(f"Vault: {HOSTILE}\n")
    assert description.endswith(
        "Everybody who can open this vault gets a new vault key; the old one stops working." if SWITCHED_ON
        else "A new vault key version will replace every current grant.")
    assert title == ("Change vault key" if SWITCHED_ON else "Rotate vault key")


async def test_import_dialog_names_the_vault() -> None:
    async def steps(app: Any, pilot: Any) -> str:
        await move_cursor(app, pilot, 1)
        await press(app, pilot, "vault_items")
        await move_cursor(app, pilot, 0)
        await press(app, pilot, "vault_import")
        await wait_until(lambda: isinstance(app.screen, VaultImportModal))
        return _plain(app.screen.query_one("#vault_import_title", Static))

    title = await _open({"B": HOSTILE}, steps)
    assert title == f"Import SSH key into encrypted vault\nVault: {HOSTILE}"


async def test_grant_dialog_names_the_vault_and_keeps_its_other_lines() -> None:
    async def steps(app: Any, pilot: Any) -> list:
        await move_cursor(app, pilot, 1)
        await press(app, pilot, "vault_roster")
        await press(app, pilot, "vault_grants")
        await wait_until(lambda: isinstance(app.screen, VaultMemberApprovalModal))
        return [_plain(s) for s in app.screen.query(Static)]

    lines = await _open({"B": HOSTILE}, steps)
    assert f"Vault: {HOSTILE}" in lines
    assert any(line.endswith("is waiting for access to this vault.") for line in lines)
    assert "Approve vault access?" in lines


async def test_clicking_a_hostile_vault_name_in_a_dialog_does_nothing() -> None:
    """Click where the hostile text is drawn, on every line, and the dialog stays as it was."""
    hostile = "[ @click=screen.dismiss(True)]B"

    async def steps(app: Any, pilot: Any, service: FakeVaultService) -> tuple:
        await move_cursor(app, pilot, 1)
        await press(app, pilot, "vault_items")
        await press(app, pilot, "vault_rotate")
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen))
        description = app.screen.query_one("#modal_description", Static)
        plain = description.visual.plain
        assert hostile in plain, plain
        column = plain.index(hostile)
        for offset in range(column, column + len(hostile)):
            # Each click must really land on the text; then let the app handle it.
            assert await pilot.click(description, offset=(offset, 0)), f"click at column {offset} missed"
            await pilot.pause()
        return isinstance(app.screen, ConfirmActionScreen), service.targets("rotate"), len(app._notifications)

    service = FakeVaultService(names={"B": hostile})
    app = VaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        await ready(app, pilot)
        assert await steps(app, pilot, service) == (True, [], 0)


async def test_demo_mode_hides_this_computers_name_in_the_device_list() -> None:
    service = FakeVaultService(device_names=["owner-laptop", "build box", "old box"])
    service.default_device_name = lambda: "owner-laptop"
    app = VaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await ready(app, pilot)
        screen.action_devices()
        await wait_until(lambda: screen._table_mode == "devices" and not screen._busy_work)
        table = screen.query_one("#vault_table", DataTable)

        def names() -> list[str]:
            return [str(table.get_row_at(row)[0]) for row in range(table.row_count)]

        assert names() == ["owner-laptop", "build box", "old box"]
        app.demo_mode = True
        screen.refresh_after_demo_toggle()
        assert names() == ["this computer", "build box", "old box"]
        await pilot.pause()
        assert "owner-laptop" not in _plain(screen.query_one("#vault_inspector_facts", Static))
