"""Smoke tests for the fleet DB-credential scan TUI (Layer B3).

Mounts :class:`DbFleetScanScreen` on a host app with mocked
``servonaut_tools`` + ``config_manager`` and drives a scan + commit-all,
asserting the review table populates and bulk commit runs.
"""
from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest
from textual.app import App
from textual.widgets import DataTable, Static

from servonaut.styles import CSS_FILES
from servonaut.config.schema import AppConfig, DBProfile
from servonaut.screens.db_fleet_scan import DbFleetScanScreen
from servonaut.services.redaction_service import RedactionService

from tests._async_bounds import wait_until
from tests._native_actions import click_action


def _candidate(token="dbstg_x"):
    return {
        "token": token, "engine": "mysql", "user": "app", "host": "127.0.0.1",
        "port": 3306, "database": "appdb", "password_preview": "****xyz",
        "source": "/var/www/.env",
    }


class _WrapperApp(App):
    CSS_PATH = CSS_FILES

    def __init__(self, *, tools, config_manager, instances, **kwargs):
        super().__init__(**kwargs)
        self.demo_mode = False
        self.redaction_service = None
        self.servonaut_tools = tools
        self.config_manager = config_manager
        self._instances = instances

    def on_mount(self) -> None:
        self.push_screen(DbFleetScanScreen(self._instances))


def _cm(vaulted=()):
    cfg = AppConfig()
    cfg.db_profiles = [DBProfile(instance=i, password_secret=f"db/{i}") for i in vaulted]
    cm = MagicMock()
    cm.get.return_value = cfg
    return cm


def _rendered(app):
    out = []
    for s in app.screen.query(Static):
        try:
            r = s.render()
            if r is not None:
                out.append(str(r))
        except Exception:  # noqa: BLE001
            continue
    return "\n".join(out)


@pytest.mark.asyncio
async def test_scan_populates_table_with_vaulted_column():
    tools = MagicMock()
    tools.db_scan_stage = AsyncMock(
        return_value={"error": None, "candidates": [_candidate()]}
    )
    instances = [{"id": "a", "name": "a"}, {"id": "b", "name": "b"}]
    app = _WrapperApp(tools=tools, config_manager=_cm(vaulted=["b"]), instances=instances)
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.pause(0.05)
        table = app.screen.query_one("#fleet_db_table", DataTable)
        assert table.row_count == 2
        text = _rendered(app)
    # 'b' was already vaulted → never probed.
    probed = {c.args[0] for c in tools.db_scan_stage.call_args_list}
    assert probed == {"a"}
    assert "already vaulted" in text


@pytest.mark.asyncio
async def test_commit_all_runs_bulk_save():
    tools = MagicMock()
    tools.db_scan_stage = AsyncMock(
        return_value={"error": None, "candidates": [_candidate("t1")]}
    )
    tools.db_setup_save = AsyncMock(return_value="Saved db_profile for a")
    instances = [{"id": "a", "name": "a"}, {"id": "c", "name": "c"}]
    app = _WrapperApp(tools=tools, config_manager=_cm(), instances=instances)
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.pause(0.05)
        await click_action(pilot, "#fleet_commit_all")
        await pilot.pause(0.05)
        text = _rendered(app)
    assert tools.db_setup_save.await_count == 2
    assert "Committed 2" in text


_REFUSED = "ssh_error: ssh: connect to host 10.0.0.8 port 22: Connection refused"


def _fleet_app(**app_fields):
    """Server a has a credential, b refuses the connection, c has nothing."""
    results = {
        "a": {"error": None, "candidates": [_candidate()]},
        "b": {"error": _REFUSED, "candidates": []},
        "c": {"error": None, "candidates": []},
    }
    tools = MagicMock()

    async def scan(instance_id, **_kwargs):
        return results[instance_id]

    tools.db_scan_stage = AsyncMock(side_effect=scan)
    app = _WrapperApp(
        tools=tools, config_manager=_cm(),
        instances=[{"id": i, "name": f"web-{i}"} for i in results],
    )
    for name, value in app_fields.items():
        setattr(app, name, value)
    return app


async def _scanned(app):
    screen = app.screen_stack[-1]
    table = screen.query_one("#fleet_db_table", DataTable)
    await wait_until(lambda: table.row_count == 3)
    return screen, table


def _statuses(table):
    return [str(table.get_row_at(index)[-1]) for index in range(table.row_count)]


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(80, 24), (100, 30), (160, 50)])
async def test_a_server_that_was_not_scanned_says_why_below_the_table(size):
    app = _fleet_app()
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        screen, table = await _scanned(app)
        reason = screen.query_one("#fleet_db_reason", Static)
        assert _statuses(table) == ["1 found", "not scanned", "none found"]
        assert "1 not scanned" in str(screen.query_one("#fleet_db_status", Static).render())
        await wait_until(lambda: not reason.display)

        table.move_cursor(row=1)
        await wait_until(lambda: reason.display and reason.region.height > 0)
        # In the server's own words, without the code in front of them.
        assert str(reason.render()) == (
            "web-b: ssh: connect to host 10.0.0.8 port 22: Connection refused"
        )
        assert reason.region.y >= table.region.bottom

        table.move_cursor(row=2)
        await wait_until(lambda: not reason.display)


@pytest.mark.asyncio
async def test_the_arrow_keys_reach_the_reason_without_a_click():
    app = _fleet_app()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        screen, table = await _scanned(app)
        assert app.focused is table
        await pilot.press("down")
        await wait_until(lambda: table.cursor_row == 1)
        await wait_until(lambda: screen.query_one("#fleet_db_reason", Static).display)


@pytest.mark.asyncio
async def test_no_reason_line_while_the_scan_runs():
    app = _fleet_app()
    held = asyncio.Event()

    async def wait_for_it(instance_id, **_kwargs):
        await held.wait()
        return {"error": None, "candidates": []}

    app.servonaut_tools.db_scan_stage.side_effect = wait_for_it
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        assert not app.screen.query_one("#fleet_db_reason", Static).display
        held.set()
        await _scanned(app)


@pytest.mark.asyncio
async def test_demo_mode_hides_the_server_in_the_reason():
    app = _fleet_app(demo_mode=True, redaction_service=RedactionService())
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen, table = await _scanned(app)
        table.move_cursor(row=1)
        reason = screen.query_one("#fleet_db_reason", Static)
        await wait_until(lambda: reason.display)
        shown = str(reason.render())
        assert "Connection refused" in shown
        assert "web-b" not in shown and "10.0.0.8" not in shown


@pytest.mark.asyncio
async def test_a_scan_without_failures_does_not_mention_them():
    app = _fleet_app()
    app.servonaut_tools.db_scan_stage.side_effect = None
    app.servonaut_tools.db_scan_stage.return_value = {"error": None, "candidates": []}
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        screen, table = await _scanned(app)
        assert _statuses(table) == ["none found"] * 3
        status = screen.query_one("#fleet_db_status", Static)
        await wait_until(lambda: "Done." in str(status.render()))
        assert "not scanned" not in str(status.render())
