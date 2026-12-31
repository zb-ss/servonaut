"""The status line of a view names only the actions the reader's role has."""
from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import DataTable

from tests._async_bounds import wait_until
from tests.test_vault_newer_status import _NewerService, _facts, _line, _loaded
from tests.test_vault_screen import _StyledVaultHost

pytestmark = [pytest.mark.asyncio, pytest.mark.usefixtures("navigation_open")]

_ALL = "Items loaded. Use Rename key, Delete key or Delete multiple on SSH keys; press v to reveal."
_COMPARE = "Roster loaded. Compare safety numbers before approving a changed identity."


class _RoleService(_NewerService):
    """A team vault read with one role, with the permissions the service gives it."""

    def __init__(self, role: str, *, names_fail: bool = False, **options: Any) -> None:
        super().__init__(**options)
        self.role, self.names_fail = role, names_fail

    async def list_vaults(self):
        rows = await super().list_vaults()
        may = self.role != "member"
        permissions = {"write_items": may, "rotate": may, "grant": may, "manage": may, "view_exposures": may}
        return [rows[0], {**rows[1], "my_role": self.role, "permissions": permissions}]

    async def ssh_key_choices(self, **kwargs):
        if self.names_fail:
            raise RuntimeError("unreadable")
        return await super().ssh_key_choices(**kwargs)


async def _view(screen, action: str, mode: str) -> str:
    screen.query_one("#vault_table", DataTable).move_cursor(row=1)
    await wait_until(lambda: "Platform team" in _facts(screen))
    getattr(screen, action)()
    await wait_until(lambda: screen._table_mode == mode and not screen._busy_work)
    return _line(screen)


@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
@pytest.mark.parametrize(("role", "items", "members"), [
    ("owner", _ALL, _COMPARE),
    ("admin", _ALL, _COMPARE),
    ("member", "Items loaded. Press v to reveal.", "Roster loaded."),
])
async def test_each_role_reads_what_it_can_do(on, role, items, members) -> None:
    app = _StyledVaultHost(_RoleService(role, on=on))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert await _view(screen, "action_items", "items") == items
        screen.action_vaults()
        await wait_until(lambda: screen._table_mode == "vaults")
        assert await _view(screen, "action_roster", "roster") == members


@pytest.mark.parametrize(("role", "offered"), [("admin", True), ("member", False)])
async def test_unreadable_names_offer_renaming_only_to_who_can(role, offered) -> None:
    app = _StyledVaultHost(_RoleService(role, names_fail=True))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        said = await _view(screen, "action_items", "items")

        assert "key names could not be read" in said
        assert ("Rename and delete remain available" in said) is offered
