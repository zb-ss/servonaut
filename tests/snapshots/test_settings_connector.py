"""Screenshot tests: the settings page of a connector.

A made-up connector is added the way ``connector run --keep`` adds one, with
two accounts whose listings are seeded, so nothing is started. A connection
test is answered by a stand-in. Captured at both terminal sizes (see
``test_screens.py``).
"""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Awaitable, Callable, Iterator, Optional

import pytest
from textual.widgets import Button, DataTable, OptionList

from servonaut.config.schema import ConnectorAccount, ConnectorProviderConfig
from servonaut.connectors import host as host_module
from servonaut.connectors import registration
from servonaut.connectors.store import ConnectorStore, Record, default_root
from servonaut.screens.settings import connector_accounts
from servonaut.providers.contract import ErrorCode, ProviderError, ServerListing, ServerRecord
from servonaut.providers.rows import record_to_row

from . import _harness

Scenario = Callable[[Any], Awaitable[None]]

sizes = pytest.mark.parametrize("size", list(_harness.SIZES))

_FAMILY = "examplecloud"
_P = f"connector_{_FAMILY}"
_MANIFEST = """
contract = 1
id = "acme/examplecloud"
family = "examplecloud"
title = "ExampleCloud"
version = "0.3.0"
summary = "A made-up provider."
license = "MIT"
source = "https://example.test/x"
capabilities = ["list"]
hosts = ["api.example.test"]

[runtime]
python = ">=3.10"
module = "examplecloud"

[[settings]]
key = "api_url"
label = "API address"
kind = "url"
env = "EXAMPLE_URL"
required = true
help = "The address of your ExampleCloud API."

[[settings]]
key = "token"
label = "API token"
kind = "secret"
env = "EXAMPLE_TOKEN"
required = true

[[settings]]
key = "region"
label = "Region"
kind = "choice"
env = "EXAMPLE_REGION"
choices = ["eu-1", "us-1"]

[[settings]]
key = "projects"
label = "Projects"
kind = "list"
env = "EXAMPLE_PROJECTS"

[[settings]]
key = "stopped"
label = "Include stopped"
kind = "bool"
env = "EXAMPLE_STOPPED"

[[settings]]
key = "ca"
label = "CA file"
kind = "file"
env = "EXAMPLE_CA"

[[settings]]
key = "key"
label = "Extra key"
kind = "secret"
env = "EXAMPLE_KEY"
"""


@pytest.fixture(autouse=True)
def _forget_connector() -> Iterator[None]:
    """What this module registered must not reach the next screenshot."""
    yield
    from servonaut.config.schema import AppConfig

    off = AppConfig()
    off.connectors.enabled = False
    registration.sync(off)


def _install(title: str = "ExampleCloud") -> Path:
    """Add the connector from a folder below the home; return the folder."""
    folder = Path.home() / "src" / "examplecloud"
    folder.mkdir(parents=True)
    manifest = folder / "connector.toml"
    manifest.write_text(_MANIFEST.replace('"ExampleCloud"', f'"{title}"'), encoding="utf-8")
    python = folder / "python"
    python.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    python.chmod(0o755)
    ConnectorStore(default_root(), 5).add(Record(
        family=_FAMILY, id=f"acme/{_FAMILY}", title=title, version="0.3.0",
        origin="folder", path=str(folder), python=str(python), module=_FAMILY,
        manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
        added_at="2026-01-01T00:00:00Z",
    ))
    return folder


def _add_accounts(app: Any) -> None:
    manager = app.config_manager
    config = manager.get()
    config.connectors.providers = [ConnectorProviderConfig(family=_FAMILY, accounts=[
        ConnectorAccount(
            uid=f"{number:032x}", label=label,
            secrets={"token": "made-up", "key": "made-up"},
            settings={"api_url": address, "region": "eu-1", "projects": ["web", "shop"]},
        )
        for number, (label, address) in enumerate((
            ("lab", "https://api.example.test"),
            ("office", "http://cloud.example.test"),
        ), 1)
    ])]
    manager.save(config)
    app.rebuild_accounts()


def _seed_listings(app: Any) -> None:
    """One account listed two minutes ago, the other one refused."""
    fleet = app.provider_inventory(_FAMILY)
    rows = [
        record_to_row(_FAMILY, ServerRecord(id=f"srv-{n}", name=f"web-{n}", state="running"))
        for n in range(12)
    ]
    fleet.binding("lab").service._save_cache(
        rows, datetime.now() - timedelta(minutes=2), None,
    )
    office = fleet.binding("office").service
    office.last_fetch_exception = ProviderError(ErrorCode.AUTH_FAILED, "The token expired.")
    office.last_fetch_error = "The token expired."


class _SlowHost:
    """A test that is still running."""

    async def probe(self, spec: Any) -> Any:
        await asyncio.Event().wait()


class _Host:
    """Answers a test of an account without starting anything."""

    async def probe(self, spec: Any) -> Any:
        listing = ServerListing(tuple(
            ServerRecord(id=f"srv-{n}", name=f"web-{n}", state="running") for n in range(12)
        ), True, ())
        return host_module.ProbeReport(None, None, listing, 0.1, ())


def _page(
    *, accounts: bool = True, edit_row: Optional[int] = None, add: bool = False,
    test: bool = False, show: str = "", changed: bool = False,
) -> Scenario:
    async def scenario(pilot: Any) -> None:
        app = pilot.app
        folder = _install()
        if accounts:
            _add_accounts(app)
            _seed_listings(app)
        if changed:
            manifest = folder / "connector.toml"
            manifest.write_text(_MANIFEST.replace("0.3.0", "0.4.0"), encoding="utf-8")
        app.open_settings_screen(_P)
        screen = await _harness.wait_for_screen(pilot, "SettingsScreen")
        await _harness.wait_until(
            pilot, lambda: screen.query_one(f"#panel_{_P}").display, "the connector page",
        )
        table = screen.query_one(f"#{_P}_accounts_table", DataTable)
        await _harness.wait_until(
            pilot, lambda: table.row_count > 0 or not accounts, "the accounts table",
        )
        await pilot.pause()
        body = screen.query_one(f"#panel_{_P} .panel-body")
        target = None
        if edit_row is not None:
            table.move_cursor(row=edit_row)
            screen.query_one(f"#btn_{_P}_account_edit", Button).press()
            target = screen.query_one(f"#{_P}_form")
        if add:
            screen.query_one(f"#btn_{_P}_account_add", Button).press()
            await pilot.pause()
            screen.query_one(f"#btn_{_P}_account_save", Button).press()
        if test:
            table.move_cursor(row=0)
            screen.query_one(f"#btn_{_P}_account_test", Button).press()
            await pilot.pause()
            await app.workers.wait_for_complete()
            target = screen.query_one(f"#{_P}_test_result")
        await pilot.pause()
        if show:
            target = screen.query_one(show)
        if target is not None:
            body.scroll_to_widget(target, animate=False, top=True, immediate=True)
        await pilot.pause()

    return scenario


def _capture(screen_snapshot: Any, size: str, scenario: Scenario) -> None:
    async def run_before(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        await scenario(pilot)
        await pilot.pause()
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(_harness.SnapshotApp(), _harness.SIZES[size], run_before)


@sizes
def test_connector_accounts(screen_snapshot, size: str) -> None:
    """One account that was listed and one whose sign-in failed."""
    _capture(screen_snapshot, size, _page(show=f"#{_P}_accounts"))


@sizes
def test_connector_page_top(screen_snapshot, size: str) -> None:
    """Where it came from, what it can do, and its switch."""
    _capture(screen_snapshot, size, _page())


@sizes
def test_connector_account_form(screen_snapshot, size: str) -> None:
    """Editing an account whose address is not encrypted."""
    _capture(screen_snapshot, size, _page(edit_row=1))


@sizes
def test_connector_account_form_end(screen_snapshot, size: str) -> None:
    """The rest of that form, down to its buttons."""
    _capture(screen_snapshot, size, _page(edit_row=1, show=f"#{_P}_form_actions"))


@sizes
def test_connector_account_wrong_field(screen_snapshot, size: str) -> None:
    """Saving an empty form marks its first field and says why."""
    _capture(screen_snapshot, size, _page(add=True))


@sizes
def test_connector_connection_test(
    screen_snapshot, size: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The result of a test that worked."""
    monkeypatch.setattr(host_module, "get_host", lambda limits: _Host())
    _capture(screen_snapshot, size, _page(test=True))


@sizes
def test_connector_test_running(
    screen_snapshot, size: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A test started from the list can be cancelled where it shows."""
    monkeypatch.setattr(host_module, "get_host", lambda limits: _SlowHost())
    # The seconds shown stay at zero however long the capture takes.
    monkeypatch.setattr(connector_accounts, "time", SimpleNamespace(monotonic=lambda: 0.0))

    async def scenario(pilot: Any) -> None:
        await _page()(pilot)
        screen = pilot.app.screen
        screen.query_one(f"#{_P}_accounts_table", DataTable).focus()
        await pilot.press("t")
        cancel = screen.query_one(f"#btn_{_P}_account_test_cancel", Button)
        await _harness.wait_until(
            pilot, lambda: cancel.display and pilot.app.focused is cancel, "Cancel",
        )
        area = screen.query_one(f"#{_P}_test_result")
        screen.query_one(f"#panel_{_P} .panel-body").scroll_to_widget(
            area, animate=False, top=True, immediate=True,
        )

    _capture(screen_snapshot, size, scenario)


@sizes
def test_connector_saved_value_to_remove(screen_snapshot, size: str) -> None:
    """An optional secret that is saved, about to be removed."""

    async def scenario(pilot: Any) -> None:
        await _page(edit_row=0)(pilot)
        drop = pilot.app.screen.query_one(f"#{_P}_drop_key", Button)
        drop.focus(scroll_visible=False)
        drop.press()
        await pilot.pause()
        pilot.app.screen.query_one(f"#panel_{_P} .panel-body").scroll_to_widget(
            pilot.app.screen.query_one(f"#{_P}_form_actions"), animate=False, immediate=True,
        )

    _capture(screen_snapshot, size, scenario)


@sizes
def test_connector_in_the_command_palette(screen_snapshot, size: str) -> None:
    """A title with markup in it is listed as it is, and opens its page."""
    title = "[b]Acme[/b] [red]Cloud"

    async def scenario(pilot: Any) -> None:
        app = pilot.app
        _install(title)
        _add_accounts(app)

        def names() -> list:
            options = app.screen.query_one(OptionList)
            return [
                str(options.get_option_at_index(i).prompt).split("\n")[0]
                for i in range(options.option_count)
            ]

        app.action_command_palette()
        await _harness.wait_for_screen(pilot, "CommandPalette")
        name = f"Settings: {title}"
        await _harness.wait_until(pilot, lambda: name in names(), "the page in the opening list")
        # Fewer lines than the opening list: the search has answered.
        opening = len(names())
        await pilot.press(*"acme")
        await _harness.wait_until(
            pilot, lambda: len(names()) < opening and names()[0] == name,
            "the page first in the search result",
        )

    _capture(screen_snapshot, size, scenario)


@sizes
def test_connector_changed_on_disk(screen_snapshot, size: str) -> None:
    """A connector that changed since it was added: why, and what to do."""
    _capture(screen_snapshot, size, _page(changed=True))
