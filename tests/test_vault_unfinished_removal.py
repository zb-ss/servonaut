"""A removal of the personal vault that got no answer is named until it is finished."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import vault
from servonaut.services.vault.removal import StartOverFlow
from tests._async_bounds import wait_until
from tests.test_cli_vault import _parser
from tests.test_vault_newer_status import _NewerService, _line
from tests.test_vault_screen import _StyledVaultHost

_COMMAND = "run `servonaut vault start-over`"


def _service(**more) -> SimpleNamespace:
    return SimpleNamespace(
        start_over_unsettled=lambda: True, status=AsyncMock(return_value={}),
        list_vaults=AsyncMock(return_value=[]), finish_pending_start_over=AsyncMock(), **more)


def _run(service, *command: str) -> int:
    vault.set_vault_service_factory(lambda: service)
    try:
        return vault.handle_vault_command(_parser().parse_args(["vault", *command]))
    finally:
        vault.set_vault_service_factory(None)


@pytest.mark.parametrize("command", [["status"], ["list"]], ids=["status", "list"])
def test_status_and_list_name_what_is_left(command, capsys) -> None:
    assert _run(_service(), *command) == 0

    assert _COMMAND in capsys.readouterr().err


def test_a_dry_run_only_says_that_a_removal_has_to_be_finished(capsys) -> None:
    service = _service(start_over_owes_finishing=AsyncMock(return_value=True))

    assert _run(service, "start-over", "--dry-run") == 0

    said = capsys.readouterr().out
    assert _COMMAND in said and "Nothing was changed." in said
    service.finish_pending_start_over.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(("gone", "owed"), [(True, True), (False, False)], ids=["gone", "still there"])
async def test_asking_whether_a_removal_is_owed_changes_nothing(gone, owed) -> None:
    state = SimpleNamespace(start_over_note=lambda _user: {"vault_id": "v-1", "last_sent_at": 0})
    flow = StartOverFlow(SimpleNamespace(
        start_over_unsettled=lambda: True, _user_id=AsyncMock(return_value=7), state=state,
        store=SimpleNamespace(identity=SimpleNamespace(user_id=7))))
    flow._is_gone = AsyncMock(return_value=gone)

    assert await flow.owes_finishing() is owed


@pytest.mark.asyncio
@pytest.mark.usefixtures("navigation_open")
@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
async def test_the_screen_says_when_the_load_could_not_finish(on) -> None:
    service = _NewerService(on=on)
    service.start_over_unsettled = lambda: True
    service.finish_pending_start_over = AsyncMock(return_value=None)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)):
        await wait_until(lambda: "An earlier removal of your personal vault" in _line(app.screen))
        assert "Refresh (r)" in _line(app.screen)
