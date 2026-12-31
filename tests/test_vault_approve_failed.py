"""After an approval that did not go through, the screen shows where the device stands now."""
from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import DataTable, Static

from servonaut.services.vault.device_approver import NOT_CONFIRMED_CODE
from servonaut.services.vault.errors import VaultDeviceRejected, VaultUserError
from tests._async_bounds import wait_until
from tests.test_vault_screen_progress import _Host, _Service, _busy, _press, _settled, _status

pytestmark = [pytest.mark.asyncio, pytest.mark.usefixtures("navigation_open")]

_ASKS = "To approve a pending device"
_NOT_ADDED = ("The device was not added: its safety number was not confirmed. "
              "Nothing was handed over to it.")


class _ApprovingService(_Service):
    """One device waits; approving it raises *failure*, after which the service lists it so."""

    def __init__(self, failure: Exception, *, after: str = "rejected", unreadable: bool = False) -> None:
        super().__init__()
        self.failure, self.after, self.unreadable = failure, after, unreadable
        self.state, self.tried = "pending", False

    async def list_devices(self):
        if self.tried and self.unreadable:
            raise RuntimeError("unreachable")
        return [{"device_id": "d-1", "name": "laptop", "status": "active"},
                {"device_id": "d-2", "name": "workstation", "status": self.state}]

    async def approve_device(self, *, device_id: str, confirmation: Any):
        self.tried, self.state = True, self.after
        raise self.failure


async def _approve(app, service) -> tuple[Any, list[str]]:
    screen = await _settled(app, "Identity fingerprint")
    _press(screen, "vault_devices")
    await wait_until(lambda: _ASKS in _status(screen))
    screen.query_one("#vault_table", DataTable).move_cursor(row=1)
    await wait_until(lambda: _next(screen) == "Next: Approve device")
    told: list[str] = []
    app.notify = lambda message, **_kwargs: told.append(str(message))
    await screen._approve_device("d-2", lambda _code: False)
    await wait_until(lambda: _busy(screen) is None)
    return screen, told


def _next(screen) -> str:
    line = screen.query_one("#vault_next_step", Static)
    return str(line.render()) if line.has_class("-shown") else ""


def _device(screen) -> tuple[str, str]:
    row = screen._selected_row(screen._devices)
    return row["device_id"], row["status"]


async def test_a_number_the_person_did_not_confirm_is_said_on_the_status_line() -> None:
    service = _ApprovingService(VaultDeviceRejected(NOT_CONFIRMED_CODE))
    app = _Host(service)
    async with app.run_test(size=(160, 50)):
        screen, told = await _approve(app, service)

        assert _status(screen) == _NOT_ADDED and told == []
        assert _device(screen) == ("d-2", "rejected")
        assert _next(screen) != "Next: Approve device"


async def test_a_device_the_service_refused_is_not_asked_to_be_approved() -> None:
    service = _ApprovingService(VaultUserError("the approval window expired"), after="expired")
    app = _Host(service)
    async with app.run_test(size=(160, 50)):
        screen, told = await _approve(app, service)

        assert _status(screen) == "The device is not waiting for approval any more."
        assert len(told) == 1 and "Device approval failed" in told[0]
        assert _device(screen) == ("d-2", "expired")
        assert _next(screen) != "Next: Approve device"


async def test_a_device_that_still_waits_keeps_its_next_step() -> None:
    service = _ApprovingService(ConnectionError("unreachable"), after="pending")
    app = _Host(service)
    async with app.run_test(size=(160, 50)):
        screen, told = await _approve(app, service)

        assert _ASKS in _status(screen) and len(told) == 1
        assert _device(screen) == ("d-2", "pending")
        assert _next(screen) == "Next: Approve device"


@pytest.mark.parametrize("refused", [True, False], ids=["by the person", "by a failure"])
async def test_an_unreadable_list_after_a_failure_stays_as_it_was(refused) -> None:
    failure = VaultDeviceRejected(NOT_CONFIRMED_CODE) if refused else ConnectionError("unreachable")
    service = _ApprovingService(failure, unreadable=True)
    app = _Host(service)
    async with app.run_test(size=(160, 50)):
        screen, told = await _approve(app, service)

        assert _device(screen) == ("d-2", "pending")  # nothing says it was let in
        assert (_status(screen) == _NOT_ADDED) is refused
        assert len(told) == (0 if refused else 1)
