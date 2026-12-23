"""The fleet screen with a server of an unrecognised provider in the list.

It is shown under its own label (or "Unknown"), counted under no provider
chip, and connected to over plain SSH without asking AWS anything.
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from textual.worker import WorkerState

from servonaut.screens.instance_list import FleetChip, InstanceListScreen
from servonaut.widgets.instance_table import InstanceTable
from tests.test_workflow_polish_regressions import _make_offline_app

EC2_ROW = {
    "id": "i-0123456789abcdef0", "name": "app-1", "state": "running",
    "public_ip": "10.0.0.1", "region": "us-east-1",
}
LABELLED_ROW = {
    "id": "srv-1", "name": "box-1", "state": "stopped",
    "public_ip": "10.0.0.2", "provider": "examplecloud",
}
UNLABELLED_ROW = {"id": "srv-2", "name": "box-2", "public_ip": "10.0.0.3"}
ROWS = [EC2_ROW, LABELLED_ROW, UNLABELLED_ROW]


def _app(tmp_path, aws_service=None):
    return _make_offline_app(
        tmp_path, instances=[dict(row) for row in ROWS], aws_service=aws_service,
    )


@pytest.mark.asyncio
async def test_an_unknown_row_is_not_listed_or_counted_as_aws(tmp_path):
    app = _app(tmp_path)
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, InstanceListScreen)
        table = screen.query_one(InstanceTable)
        column = {
            row["name"]: table._row_cells(0, row)["provider"].plain
            for row in table._filtered_instances
        }
        assert column == {"app-1": "AWS", "box-1": "examplecloud", "box-2": "Unknown"}

        chips = {
            chip.value: chip.label.plain
            for chip in screen.query(FleetChip)
            if chip.group == "provider" and chip.display
        }
        assert chips == {"aws": "AWS 1"}

        screen._begin_load("aws")
        screen._record_load_outcome(SimpleNamespace(
            worker=SimpleNamespace(name="background_refresh", error=None), state=WorkerState.SUCCESS,
        ))
        assert screen._load.providers["aws"].count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("row", [LABELLED_ROW, UNLABELLED_ROW], ids=["labelled", "unlabelled"])
async def test_quick_ssh_on_an_unknown_row_is_generic_and_asks_aws_nothing(tmp_path, row):
    aws_service = MagicMock()
    app = _app(tmp_path, aws_service=aws_service)
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        table = screen.query_one(InstanceTable)
        table.move_cursor(row=[r["name"] for r in table._filtered_instances].index(row["name"]))
        app.terminal_service = MagicMock()
        app.terminal_service.launch_ssh_in_terminal.return_value = True
        aws_service.reset_mock()

        build = app.ssh_service.build_ssh_command
        with patch.object(app.ssh_service, "build_ssh_command", wraps=build) as built:
            screen.action_ssh_connect()
            await pilot.pause()

        kwargs = built.call_args.kwargs
        assert kwargs["host"] == row["public_ip"]
        assert kwargs["username"] == app.config_manager.get().default_username
        assert kwargs["port"] is None
        app.terminal_service.launch_ssh_in_terminal.assert_called_once()
        assert aws_service.mock_calls == []
