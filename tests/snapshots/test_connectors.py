"""Screenshot tests: every state of the Connectors pages at 160x50 and 100x30."""

from __future__ import annotations

import threading
import time
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest
from textual.widgets import Button

from servonaut.connectors import trust_root
from servonaut.connectors.market import gate
from servonaut.connectors.market.service import (
    ConnectorMarket,
    ListProblem,
    MarketError,
)
from servonaut.screens.connectors import ConnectorsScreen, page, progress
from servonaut.widgets.busy_indicator import BusyIndicator
from tests.connectors.market import test_service as market_world

from . import _harness

sizes = pytest.mark.parametrize("size", list(_harness.SIZES))


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch, tmp_path):
    monkeypatch.setattr(trust_root, "RECOVERY_KEYS", MappingProxyType({"test": b"0" * 32}))
    monkeypatch.setattr(gate, "reader_settings", lambda: market_world._SETTINGS)
    monkeypatch.setattr(time, "time", lambda: market_world._NOW)
    monkeypatch.setattr(progress, "time", SimpleNamespace(monotonic=lambda: 0.0))
    monkeypatch.setattr(ConnectorMarket, "refresh", lambda _self: None)
    gate._reads.clear()
    made = market_world._World(tmp_path / "fake")
    monkeypatch.setattr(page, "ConnectorMarket", lambda _manager: made.market)
    yield made
    gate._reads.clear()


def _install(world) -> None:
    market_world._publish("1.0.0")
    world.install()
    market_world._save_account(panel="https://panel.example.test")
    world.market._manager.load()


async def _open(pilot: Any) -> Any:
    await _harness.wait_for_fleet(pilot)
    pilot.app.switch_screen(ConnectorsScreen())
    screen = await _harness.wait_for_screen(pilot, "ConnectorsScreen")
    await _harness.wait_until(pilot, lambda: screen._loaded, "the list to be read")
    await _harness.wait_until(
        pilot, lambda: not pilot.app.workers._workers, "the page's work to end",
    )
    return screen


async def _screen(pilot: Any, key: str, name: str) -> Any:
    await pilot.press(key)
    screen = await _harness.wait_for_screen(pilot, name)
    await pilot.pause()
    return screen


def _shot(screen_snapshot: Any, size: str, scenario) -> None:
    async def run(pilot: Any) -> None:
        await scenario(pilot)
        await pilot.pause()
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(_harness.SnapshotApp(), _harness.SIZES[size], run)


# -- the page -----------------------------------------------------------------------


@sizes
def test_page_not_installed(screen_snapshot: Any, world, size: str) -> None:
    market_world._publish("1.0.0")
    _shot(screen_snapshot, size, _open)


@sizes
def test_page_update_waiting(screen_snapshot: Any, world, size: str) -> None:
    _install(world)
    market_world._publish("1.0.0", "1.1.0")
    _shot(screen_snapshot, size, _open)


@sizes
def test_page_blocked(screen_snapshot: Any, world, size: str) -> None:
    _install(world)
    market_world._publish("1.0.0", blocked=("1.0.0",))
    _shot(screen_snapshot, size, _open)


@sizes
def test_page_not_listed(screen_snapshot: Any, world, size: str) -> None:
    _install(world)
    market_world._publish(other=("1.0.0",))
    _shot(screen_snapshot, size, _open)


@sizes
def test_page_needs_a_newer_app(
    screen_snapshot: Any, world, monkeypatch: pytest.MonkeyPatch, size: str,
) -> None:
    real = market_world._version
    monkeypatch.setattr(
        market_world, "_version",
        lambda *args: {**real(*args), "min_app_version": "99.0.0"},
    )
    market_world._publish("1.0.0")
    _shot(screen_snapshot, size, _open)


@sizes
def test_page_list_ran_out(
    screen_snapshot: Any, world, monkeypatch: pytest.MonkeyPatch, size: str,
) -> None:
    market_world._publish("1.0.0")
    monkeypatch.setattr(time, "time", lambda: market_world._NOW + 400 * 86400)
    _shot(screen_snapshot, size, _open)


@sizes
def test_page_no_network(
    screen_snapshot: Any, world, monkeypatch: pytest.MonkeyPatch, size: str,
) -> None:
    market_world._publish("1.0.0")
    monkeypatch.setattr(ConnectorMarket, "refresh", lambda _self: ListProblem(
        "unreachable", "no connection", False, "connectors.example.test", "/x", "/x",
        "2027-01-20T09:00:00Z", "2027-02-03T09:00:00Z", True,
    ))
    _shot(screen_snapshot, size, _open)


@sizes
def test_page_list_ran_out_blocked(
    screen_snapshot: Any, world, monkeypatch: pytest.MonkeyPatch, size: str,
) -> None:
    _install(world)
    market_world._publish("1.0.0", blocked=("1.0.0",))
    monkeypatch.setattr(time, "time", lambda: market_world._NOW + 400 * 86400)
    monkeypatch.setattr(ConnectorMarket, "refresh", lambda _self: ListProblem(
        "unreachable", "no connection", False, "connectors.example.test", "/x", "/x",
        "2027-01-20T09:00:00Z", "2027-02-03T09:00:00Z", True,
    ))
    _shot(screen_snapshot, size, _open)


@sizes
def test_page_no_list(screen_snapshot: Any, world, size: str) -> None:
    _shot(screen_snapshot, size, _open)


@sizes
def test_page_nothing_matches(screen_snapshot: Any, world, size: str) -> None:
    market_world._publish("1.0.0")

    async def scenario(pilot: Any) -> None:
        screen = await _open(pilot)
        await pilot.press("slash", "z", "z")
        await _harness.wait_until(
            pilot, lambda: not screen.query_one("#connectors_list").option_count,
            "no row to be left",
        )

    _shot(screen_snapshot, size, scenario)


@sizes
def test_page_not_open(
    screen_snapshot: Any, world, monkeypatch: pytest.MonkeyPatch, size: str,
) -> None:
    monkeypatch.setattr(trust_root, "RECOVERY_KEYS", MappingProxyType({}))

    async def scenario(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        pilot.app.switch_screen(ConnectorsScreen())
        await _harness.wait_for_screen(pilot, "ConnectorsScreen")

    _shot(screen_snapshot, size, scenario)


# -- the other screens ----------------------------------------------------------------


@sizes
def test_details(screen_snapshot: Any, world, size: str) -> None:
    market_world._publish("1.0.0")

    async def scenario(pilot: Any) -> None:
        await _open(pilot)
        await _screen(pilot, "enter", "ConnectorDetailsScreen")

    _shot(screen_snapshot, size, scenario)


@sizes
def test_details_blocked(screen_snapshot: Any, world, size: str) -> None:
    _install(world)
    market_world._publish("1.0.0", blocked=("1.0.0",))

    async def scenario(pilot: Any) -> None:
        await _open(pilot)
        await _screen(pilot, "enter", "ConnectorDetailsScreen")

    _shot(screen_snapshot, size, scenario)


@sizes
def test_install_question(screen_snapshot: Any, world, size: str) -> None:
    market_world._publish("1.0.0")

    async def scenario(pilot: Any) -> None:
        await _open(pilot)
        await _screen(pilot, "i", "ConnectorAskScreen")

    _shot(screen_snapshot, size, scenario)


@sizes
def test_update_question(screen_snapshot: Any, world, size: str) -> None:
    _install(world)
    market_world._publish("1.0.0", "1.1.0")

    async def scenario(pilot: Any) -> None:
        await _open(pilot)
        await _screen(pilot, "u", "ConnectorAskScreen")

    _shot(screen_snapshot, size, scenario)


@sizes
def test_update_question_with_changes(
    screen_snapshot: Any, world, monkeypatch: pytest.MonkeyPatch, size: str,
) -> None:
    _install(world)
    real = market_world._version

    def wider(connector_id: str, number: str) -> dict:
        made = real(connector_id, number)
        if number == "1.1.0":
            made["tools"] = [{"name": "look", "effect": "read"}, {"name": "tidy", "effect": "write"}]
            made["hosts"] = ["api.example.test", "{panel}", "logs.example.test"]
        return made

    monkeypatch.setattr(market_world, "_version", wider)
    market_world._publish("1.0.0", "1.1.0")

    async def scenario(pilot: Any) -> None:
        await _open(pilot)
        await _screen(pilot, "u", "ConnectorAskScreen")

    _shot(screen_snapshot, size, scenario)


async def _say_yes(pilot: Any) -> Any:
    await _open(pilot)
    await _screen(pilot, "i", "ConnectorAskScreen")
    pilot.app.screen.query_one("#connectors_ask_yes", Button).press()
    return await _harness.wait_for_screen(pilot, "ConnectorProgressScreen")


@sizes
def test_progress_running(screen_snapshot: Any, world, size: str) -> None:
    market_world._publish("1.0.0")
    reached, go_on = threading.Event(), threading.Event()

    def wait() -> None:
        reached.set()
        go_on.wait(10)

    world.during_fetch = wait

    async def run(pilot: Any) -> None:
        screen = await _say_yes(pilot)
        await _harness.wait_until(pilot, reached.is_set, "the download to start")
        await pilot.pause()
        busy = screen.query_one("#connectors_working", BusyIndicator)
        busy._timer.pause()  # a spinner never settles
        busy._frame = 0  # and it may have turned before it was stopped
        busy._draw()
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(
        _harness.SnapshotApp(), _harness.SIZES[size], run, check=lambda _pilot: go_on.set(),
    )


@sizes
def test_progress_installed(screen_snapshot: Any, world, size: str) -> None:
    market_world._publish("1.0.0")

    async def scenario(pilot: Any) -> None:
        screen = await _say_yes(pilot)
        await _harness.wait_until(pilot, lambda: not screen._at_work, "the install to end")

    _shot(screen_snapshot, size, scenario)


@sizes
def test_progress_failed(screen_snapshot: Any, world, size: str) -> None:
    market_world._publish("1.0.0")

    def lose_the_connection() -> None:
        raise MarketError("unreachable", "no connection")

    world.during_fetch = lose_the_connection

    async def scenario(pilot: Any) -> None:
        screen = await _say_yes(pilot)
        await _harness.wait_until(pilot, lambda: not screen._at_work, "the install to end")

    _shot(screen_snapshot, size, scenario)


@sizes
def test_remove_question(screen_snapshot: Any, world, size: str) -> None:
    _install(world)

    async def scenario(pilot: Any) -> None:
        await _open(pilot)
        await _screen(pilot, "d", "ConfirmActionScreen")

    _shot(screen_snapshot, size, scenario)


# -- the settings page of a connector from the list ------------------------------


@sizes
def test_details_installed(screen_snapshot: Any, world, size: str) -> None:
    _install(world)

    async def scenario(pilot: Any) -> None:
        await _open(pilot)
        await _screen(pilot, "enter", "ConnectorDetailsScreen")

    _shot(screen_snapshot, size, scenario)


async def _open_settings(pilot: Any) -> None:
    from servonaut.screens.settings.panels.connector import ConnectorPanel

    await _open(pilot)
    pilot.app.open_settings_screen("connector_madecloud")
    screen = await _harness.wait_for_screen(pilot, "SettingsScreen")

    def read() -> bool:
        found = screen.query(ConnectorPanel)
        return bool(found) and found.first()._loaded and not found.first()._reading

    await _harness.wait_until(pilot, read, "the settings page")
    await _harness.wait_until(
        pilot, lambda: not pilot.app.workers._workers, "the page's work to end",
    )


@sizes
def test_settings_page(screen_snapshot: Any, world, size: str) -> None:
    # No account: listing one would start the stand-in's program.
    market_world._publish("1.0.0")
    world.install()
    _shot(screen_snapshot, size, _open_settings)


@sizes
def test_settings_page_update_waiting(screen_snapshot: Any, world, size: str) -> None:
    # No account: listing one would start the stand-in's program.
    market_world._publish("1.0.0")
    world.install()
    market_world._publish("1.0.0", "1.1.0")
    _shot(screen_snapshot, size, _open_settings)


@sizes
def test_settings_page_blocked(screen_snapshot: Any, world, size: str) -> None:
    _install(world)
    market_world._publish("1.0.0", blocked=("1.0.0",))
    _shot(screen_snapshot, size, _open_settings)
