"""A reset of the vault identity that waits for its e-mail, on a computer that still works."""
from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from textual.widgets import Button, DataTable, Static

from servonaut.cli import vault, vault_words
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.pending_reset import AWAITING_RESET, with_reset_device
from tests._async_bounds import wait_until
from tests.test_cli_vault import _parser
from tests.test_vault_newer_status import _NewerService, _line, _loaded
from tests.test_vault_screen import _StyledVaultHost

_ASKED = "2026-11-30T10:15:00+00:00"
#: The request as the service names it: no device in it.
_RESET = {"requested_at": _ASKED, "expires_at": "2026-12-01T10:15:00+00:00", "reason": "lost_all_devices",
          "identity": {"status": "pending_reset", "trust_status": "pending_confirmation"}}
_WHY = "This device belongs to the waiting reset"
_SENTENCE = "A reset of your vault identity was requested on 2026-11-30 10:15 UTC."


def _device(device_id: str, status: str, created: str) -> dict[str, Any]:
    return {"device_id": device_id, "name": device_id, "status": status, "created_at": created}


_DEVICES = [_device("mine", "active", "2026-09-01T08:00:00+00:00"),
            _device("reset", "pending", "2026-11-30T10:15:01+00:00"),
            _device("other", "pending", "2026-11-30T10:16:00+00:00")]


def _statuses(rows) -> list[str]:
    return [row["status"] for row in rows]


@pytest.mark.parametrize(("reset", "expected"), [
    (_RESET, ["active", AWAITING_RESET, "pending"]),
    ({**_RESET, "device_id": "other"}, ["active", "pending", AWAITING_RESET]),
    (None, ["active", "pending", "pending"]),
    ({**_RESET, "requested_at": "not a time"}, ["active", "pending", "pending"]),
], ids=["by time", "by name", "no reset", "unreadable"])
def test_the_reset_device_is_told_apart(reset, expected) -> None:
    assert _statuses(with_reset_device(_DEVICES, {"pending_reset": reset})) == expected


def _listing(reset: Any) -> SimpleNamespace:
    return SimpleNamespace(identity=SimpleNamespace(
        list_devices=AsyncMock(return_value=[dict(row) for row in _DEVICES]),
        status=AsyncMock(return_value={"pending_reset": reset})))


class _Service(_NewerService):
    def __init__(self, *, devices: list, **options: Any) -> None:
        super().__init__(**options)
        self.devices = devices
        self.facade = SimpleNamespace(identity=SimpleNamespace(
            list_devices=AsyncMock(return_value=devices), status=AsyncMock(return_value={"pending_reset": _RESET})))

    async def status(self):
        status = await super().status()
        status["remote"].update(pending_reset=_RESET, devices=self.devices)
        return status

    async def list_devices(self):
        return await VaultCommandService.list_devices(self.facade)


def _next(screen) -> str:
    line = screen.query_one("#vault_next_step", Static)
    return str(line.render()) if line.has_class("-shown") else ""


@pytest.mark.asyncio
@pytest.mark.usefixtures("navigation_open")
@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
@pytest.mark.parametrize("second", [False, True], ids=["alone", "beside a second device"])
async def test_the_screen_says_it_and_offers_no_approval_for_the_reset(on, second) -> None:
    app = _StyledVaultHost(_Service(devices=_DEVICES if second else _DEVICES[:2], on=on))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        told: list[str] = []
        app.notify = lambda message, **_options: told.append(str(message))
        assert _line(screen).startswith(_SENTENCE) and "cancel it with the link" in _line(screen)
        assert (_next(screen) == "Next: Approve device in Devices") is (second and on)

        screen.action_devices()
        await wait_until(lambda: screen._table_mode == "devices" and not screen._busy_work)
        table, approve = screen.query_one("#vault_table", DataTable), screen.query_one("#vault_approve", Button)
        assert "Waiting for the reset" in " ".join(str(cell) for cell in table.get_row_at(1))
        assert (_WHY in _line(screen)) is not second  # the only one waiting: say why right away
        table.move_cursor(row=1)
        await wait_until(lambda: not approve.display and approve.has_class("-nothing-to-approve"))
        assert _next(screen) != "Next: Approve device"

        table.focus()
        await pilot.press("y")
        await wait_until(lambda: any(_WHY in said for said in told))
        assert app.screen is screen and not screen._busy_work

        table.move_cursor(row=2 if second else 0)
        await wait_until(lambda: approve.display)
        if second:
            assert not approve.disabled and _next(screen) == "Next: Approve device"

        table.move_cursor(row=1)
        await wait_until(lambda: not approve.display and approve.has_class("-nothing-to-approve"))
        screen.action_refresh()
        await wait_until(lambda: screen._table_mode == "vaults" and not screen._busy_work and approve.display)


def test_the_command_line_does_not_approve_the_reset_device(capsys) -> None:
    facade = _listing(_RESET)

    async def list_devices():
        return await VaultCommandService.list_devices(facade)

    service = SimpleNamespace(list_devices=list_devices, approve_device=AsyncMock())
    vault.set_vault_service_factory(lambda: service)
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", "devices", "approve", "reset"])) == 1
    finally:
        vault.set_vault_service_factory(None)

    assert "the link in the e-mail finishes the reset" in capsys.readouterr().err
    service.approve_device.assert_not_awaited()


def test_vault_status_names_the_reset_device_as_waiting_for_the_reset() -> None:
    said = "\n".join(vault_words.status({"remote": {"pending_reset": _RESET, "devices": _DEVICES[:2]}}))

    assert "cancel it with the link in the e-mail" in said
    assert "reset: Waiting for the reset" in said


def test_the_json_list_keeps_the_service_status_and_marks_the_reset_device(capsys) -> None:
    facade = _listing(_RESET)

    async def list_devices():
        return await VaultCommandService.list_devices(facade)

    vault.set_vault_service_factory(lambda: SimpleNamespace(list_devices=list_devices))
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", "devices", "list", "--json"])) == 0
    finally:
        vault.set_vault_service_factory(None)

    rows = json.loads(capsys.readouterr().out)
    assert _statuses(rows) == ["active", "pending", "pending"]
    assert [row["device_id"] for row in rows if row.get("waiting_for_reset")] == ["reset"]
