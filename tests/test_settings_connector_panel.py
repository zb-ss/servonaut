"""The settings page of a connector: its form, its accounts and the test.

Each test mounts the real page over a real ConfigManager in a temporary
directory, with a connector added to the store as ``connector run --keep``
adds one. The test of an account starts a real process: the hostile connector
of the connector tests.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any, List, Optional
from unittest.mock import MagicMock

import pytest
from textual.app import App
from textual.widgets import Button, DataTable, Input, Select, Static, Switch
from textual.widgets._tooltip import Tooltip

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import (
    AppConfig,
    ConnectorAccount,
    ConnectorProviderConfig,
    ConnectorsConfig,
)
from servonaut.connectors import host as host_module
from servonaut.connectors import registration
from servonaut.connectors.store import ConnectorStore, Record, default_root
from servonaut.screens.settings.panels.connector import ConnectorPanel
from servonaut.screens.settings import SettingsScreen
from servonaut.screens.settings.registry import PANELS, with_connector_pages
from servonaut.services.redaction_service import RedactionService
from servonaut.styles import CSS_FILES
from tests._async_bounds import wait_until
from tests.connectors.session_setup import hostile_environment
from tests.test_sidebar_presentation import _SidebarHost

_SECRET = "made-up-token-value"
# Markup, a long text and a right-to-left one: all have to show as they are.
_HOSTILE_LABEL = "[red]Zone[/red] [@click=app.quit]x[/] \u0639\u0631\u0628\u064a"
_HOSTILE_HELP = "[b]bold[/b] \u05e2\u05d1\u05e8\u05d9\u05ea " + "very long help " * 10
_HOSTILE_CHOICE = "[link=http://example.test]eu[/link]"

_MANIFEST = f"""
contract = 1
id = "acme/hostile"
family = "hostile"
title = "Hostile"
version = "1.0.0"
summary = "Misbehaves."
license = "MIT"
source = "https://example.test/x"
capabilities = ["list", "state", "power.start", "power.stop", "power.reboot"]
hosts = ["example.test"]

[runtime]
python = ">=3.10"
module = "hostile"

[[settings]]
key = "api_url"
label = "API address"
kind = "url"
env = "HOSTILE_URL"
required = true

[[settings]]
key = "token"
label = "Token"
kind = "secret"
env = "HOSTILE_TOKEN"
required = true

[[settings]]
key = "project"
label = {json.dumps(_HOSTILE_LABEL)}
kind = "text"
env = "HOSTILE_PROJECT"
help = {json.dumps(_HOSTILE_HELP[:200].strip())}

[[settings]]
key = "region"
label = "Region"
kind = "choice"
env = "HOSTILE_REGION"
choices = ["eu-1", {json.dumps(_HOSTILE_CHOICE)}]

[[settings]]
key = "projects"
label = "Projects"
kind = "list"
env = "HOSTILE_PROJECTS"

[[settings]]
key = "stopped"
label = "Include stopped"
kind = "bool"
env = "HOSTILE_STOPPED"

[[settings]]
key = "ca"
label = "CA file"
kind = "file"
env = "HOSTILE_CA"
"""

_P = "connector_hostile"


@pytest.fixture(autouse=True)
def _clean():
    """No host, record or registered connector before or after a test."""
    _forget()
    yield
    _forget()


def _forget() -> None:
    host_module.shutdown_host()
    off = AppConfig()
    off.connectors.enabled = False
    shutil.rmtree(default_root(), ignore_errors=True)
    registration.sync(off)


def _install(tmp_path: Path, case: str = "good", manifest: str = _MANIFEST) -> Path:
    folder = tmp_path / "hostile-src"
    folder.mkdir()
    (folder / "connector.toml").write_text(manifest, encoding="utf-8")
    python = hostile_environment(tmp_path / "env", case, str(tmp_path / "starts"))
    ConnectorStore(default_root(), 5).add(Record(
        family="hostile", id="acme/hostile", title="Hostile", version="1.0.0",
        origin="folder", path=str(folder), python=python, module="hostile",
        manifest_sha256=hashlib.sha256(
            (folder / "connector.toml").read_bytes()
        ).hexdigest(),
        added_at="2026-01-01T00:00:00Z",
    ))
    return folder


def _account(label: str = "lab", number: int = 1, **changes: Any) -> ConnectorAccount:
    values: dict = dict(
        uid=f"{number:032x}", label=label, secrets={"token": _SECRET},
        settings={"api_url": "https://api.example.test"},
    )
    values.update(changes)
    return ConnectorAccount(**values)


class Host(App):
    CSS_PATH = CSS_FILES

    def __init__(self, manager: ConfigManager, *, demo: bool = False) -> None:
        super().__init__()
        self.config_manager = manager
        self.accounts = MagicMock()
        self.accounts.unavailable = {}
        self.rebuilds = 0
        self.demo_mode = demo
        self.redaction_service = RedactionService()
        self.notes: List[str] = []
        self.panel: Optional[ConnectorPanel] = None

    def rebuild_accounts(self) -> None:
        self.rebuilds += 1

    def provider_inventory(self, provider: str):
        return None

    def notify(self, message: str, **kwargs: Any) -> None:
        self.notes.append(str(message))

    def on_mount(self) -> None:
        entry = registration.installed(self.config_manager.get())[0]
        self.panel = ConnectorPanel(entry)
        self.mount(self.panel)


def _manager(tmp_path: Path, *accounts: ConnectorAccount, **section: Any) -> ConfigManager:
    manager = ConfigManager(config_path=tmp_path / "config.json")
    providers = [ConnectorProviderConfig(
        family="hostile", accounts=list(accounts), **section,
    )] if accounts or section else []
    manager.save(AppConfig(connectors=ConnectorsConfig(providers=providers)))
    manager.load()
    return manager


def _saved(tmp_path: Path) -> List[ConnectorAccount]:
    config = ConfigManager(config_path=tmp_path / "config.json").load()
    return [a for s in config.connectors.providers for a in s.accounts]


async def _ready(app: Host, pilot: Any) -> ConnectorPanel:
    await wait_until(lambda: app.panel is not None and app.panel._loaded)
    await pilot.pause()
    return app.panel


def _press(panel: ConnectorPanel, name: str) -> None:
    panel.query_one(f"#btn_{_P}_account_{name}", Button).press()


async def _open(pilot: Any, panel: ConnectorPanel, row: Optional[int] = None) -> None:
    if row is None:
        _press(panel, "add")
    else:
        panel.query_one(DataTable).move_cursor(row=row)
        _press(panel, "edit")
    await wait_until(lambda: panel.query_one(f"#{_P}_form").display)
    await pilot.pause()


def _input(panel: ConnectorPanel, key: str) -> Input:
    name = f"{_P}_account_label" if key == "label" else f"{_P}_field_{key}"
    return panel.query_one(f"#{name}", Input)


def _fill(panel: ConnectorPanel, **values: str) -> None:
    for key, value in values.items():
        _input(panel, key).value = value


def _fill_required(panel: ConnectorPanel, **more: str) -> None:
    values = dict(label="lab", api_url="https://api.example.test", token=_SECRET)
    values.update(more)
    _fill(panel, **values)


def _text(panel: ConnectorPanel, selector: str) -> str:
    return str(panel.query_one(selector, Static).render())


def _rows(panel: ConnectorPanel) -> List[List[str]]:
    table = panel.query_one(DataTable)
    return [[str(cell) for cell in table.get_row_at(i)] for i in range(table.row_count)]


def _shown_text(panel: ConnectorPanel) -> str:
    """All that the page's texts, fields and table draw."""
    parts = [str(widget.render()) for widget in panel.query(Static)]
    parts += [widget.value for widget in panel.query(Input) if not widget.password]
    parts += [cell for row in _rows(panel) for cell in row]
    return "\n".join(parts)


# -- the pages of Settings ----------------------------------------------------


def test_every_added_connector_gets_a_page_after_the_built_in_providers(tmp_path):
    app = MagicMock()
    app.config_manager = _manager(tmp_path)
    assert with_connector_pages(PANELS, app) == PANELS

    _install(tmp_path)
    specs = with_connector_pages(PANELS, app)
    ids = [spec.id for spec in specs]
    assert ids.index(_P) == ids.index("azure") + 1
    page = specs[ids.index(_P)]
    assert page.title == "Hostile" and page.group == specs[ids.index("azure")].group
    assert isinstance(page.factory()(), ConnectorPanel)


def test_without_connectors_nothing_of_them_is_read(tmp_path, monkeypatch):
    # The command palette asks for the pages every time it opens.
    def unexpected(*_args: Any) -> None:
        raise AssertionError("the connectors were read")

    monkeypatch.setattr(registration, "_usable", unexpected)
    monkeypatch.setattr(registration, "_state", unexpected)
    app = MagicMock()
    app.config_manager = _manager(tmp_path)
    assert with_connector_pages(PANELS, app) == PANELS


def test_connectors_switched_off_as_a_whole_have_no_page(tmp_path):
    _install(tmp_path)
    manager = ConfigManager(config_path=tmp_path / "config.json")
    manager.save(AppConfig(connectors=ConnectorsConfig(enabled=False)))
    app = MagicMock()
    app.config_manager = manager
    assert with_connector_pages(PANELS, app) == PANELS


class _SettingsHost(_SidebarHost):
    """The whole Settings screen, opened on the page of the added connector."""

    def __init__(self, manager: ConfigManager) -> None:
        super().__init__(all_providers=False)
        self.config_manager = manager

    def on_mount(self, event) -> None:
        event.prevent_default()
        self.push_screen(SettingsScreen(_P))


@pytest.mark.asyncio
async def test_the_tooltip_of_the_list_draws_a_title_with_brackets_and_the_mark(tmp_path):
    _install(tmp_path, manifest=_MANIFEST.replace(
        'title = "Hostile"', 'title = "Acme [EU] cloud"',
    ))
    app = _SettingsHost(_manager(tmp_path))
    async with app.run_test(size=(160, 50), tooltips=True) as pilot:
        await wait_until(lambda: bool(app.screen.query(f"#navbtn_{_P}")))
        await wait_until(lambda: app.screen.query_one(f"#navbtn_{_P}").region.height > 0)
        await pilot.hover(f"#navbtn_{_P}")
        tooltip = app.screen.query_one(Tooltip)
        await wait_until(lambda: tooltip.display and tooltip.region.height > 0)
        await pilot.pause()

        def drawn() -> str:
            area = tooltip.region
            rows = [
                "".join(segment.text for segment in strip)
                for strip in app.screen._compositor.render_strips()
            ]
            return " ".join(" ".join(
                row[area.x:area.right] for row in rows[area.y:area.bottom]
            ).split())

        await wait_until(lambda: "Acme [EU] cloud (unreviewed)" in drawn())


# -- the form -----------------------------------------------------------------


@pytest.mark.asyncio
async def test_nothing_is_saved_for_a_connector_that_was_removed(tmp_path):
    _install(tmp_path)
    app = Host(_manager(tmp_path))
    async with app.run_test(size=(120, 60)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel)
        _fill_required(panel)
        ConnectorStore(default_root(), 5).remove("hostile")  # in a terminal
        _press(panel, "save")
        await wait_until(lambda: "This connector is not installed any more." in (
            _text(panel, f"#{_P}_form_error")
        ))
        assert _saved(tmp_path) == [] and app.rebuilds == 0
        assert panel.query_one(f"#{_P}_form").display
        assert _input(panel, "label").value == "lab"


@pytest.mark.asyncio
@pytest.mark.parametrize("what", ["save", "enabled"])
async def test_nothing_is_written_over_settings_that_cannot_be_read(tmp_path, what):
    _install(tmp_path)
    app = Host(_manager(tmp_path, _account("lab")))
    path = tmp_path / "config.json"
    async with app.run_test(size=(120, 60)) as pilot:
        panel = await _ready(app, pilot)
        if what == "save":
            await _open(pilot, panel, row=0)
        path.write_text('{"half saved', encoding="utf-8")
        if what == "save":
            _press(panel, "save")
        else:
            panel.query_one(f"#{_P}_enabled", Switch).value = False
            panel.query_one(f"#save_{_P}", Button).press()
        await wait_until(lambda: any("settings file can't be read" in n for n in app.notes))
        assert app.rebuilds == 0
        assert path.read_text(encoding="utf-8") == '{"half saved'
        saved = app.config_manager.get().connectors.providers
        assert [a.label for s in saved for a in s.accounts] == ["lab"]


@pytest.mark.asyncio
@pytest.mark.parametrize("accounts", [0, 1])
async def test_closing_the_form_for_demo_mode_leaves_the_keys_working(tmp_path, accounts):
    _install(tmp_path)
    app = Host(_manager(tmp_path, *[_account("lab")][:accounts]))
    async with app.run_test(size=(120, 60)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel)
        _input(panel, "label").focus()
        await pilot.pause()
        app.demo_mode = True
        panel.refresh_after_demo_toggle()
        add = f"btn_{_P}_account_add"
        wanted = lambda: app.focused is not None and (
            app.focused is panel.query_one(DataTable) if accounts else app.focused.id == add
        )
        await wait_until(wanted)
        app.demo_mode = False
        panel.refresh_after_demo_toggle()
        await pilot.press("n")
        await wait_until(lambda: panel.query_one(f"#{_P}_form").display)


@pytest.mark.asyncio
async def test_demo_mode_says_that_it_closed_the_form(tmp_path):
    _install(tmp_path)
    app = Host(_manager(tmp_path, _account("lab")))
    said = "The account form was closed for demo mode. Nothing was saved."
    async with app.run_test(size=(120, 60)) as pilot:
        panel = await _ready(app, pilot)
        app.demo_mode = True
        panel.refresh_after_demo_toggle()  # no form was open
        app.demo_mode = False
        panel.refresh_after_demo_toggle()
        await pilot.pause()
        assert said not in app.notes
        for row in (None, 0):  # a new account, and the form of a saved one
            app.notes.clear()
            await _open(pilot, panel, row=row)
            app.demo_mode = True
            panel.refresh_after_demo_toggle()
            await pilot.pause()
            assert app.notes == [said]
            assert not panel.query_one(f"#{_P}_form").display
            app.demo_mode = False
            panel.refresh_after_demo_toggle()


@pytest.mark.asyncio
async def test_a_new_account_of_all_kinds_is_saved_and_its_secret_not_shown(tmp_path):
    _install(tmp_path)
    ca = tmp_path / "ca.pem"
    ca.write_text("made up")
    app = Host(_manager(tmp_path))
    async with app.run_test(size=(120, 60)) as pilot:
        panel = await _ready(app, pilot)
        assert panel.TITLE == "Hostile (unreviewed)"
        assert not panel.query_one(DataTable).display
        assert not panel.query_one(f"#btn_{_P}_account_remove", Button).display
        await _open(pilot, panel)
        assert _input(panel, "token").password
        _fill_required(
            panel, project=" shop ", projects="web, shop,, ", ca=str(ca),
        )
        panel.query_one(f"#{_P}_field_region", Select).value = _HOSTILE_CHOICE
        panel.query_one(f"#{_P}_field_stopped", Switch).value = True
        _press(panel, "save")
        await wait_until(lambda: app.rebuilds == 1)
        await pilot.pause()

        [account] = _saved(tmp_path)
        assert account.label == "lab" and len(account.uid) == 32
        assert account.secrets == {"token": _SECRET}
        assert account.paths == {"ca": str(ca)}
        assert account.settings == {
            "api_url": "https://api.example.test", "project": "shop",
            "region": _HOSTILE_CHOICE, "projects": ["web", "shop"], "stopped": True,
        }
        assert _rows(panel)[0][0] == "lab"
        assert not panel.query_one(f"#{_P}_form").display
        assert _SECRET not in _shown_text(panel) + "".join(app.notes)
        assert _input(panel, "token").value == ""


@pytest.mark.parametrize("key, value, message", [
    ("label", "", "An account label is required."),
    ("api_url", "", "API address is needed."),
    ("api_url", "ftp://example.test", "has to be an address like"),
    ("api_url", "https://me:pw@example.test", "can't hold a user name or password"),  # leak-guard:allow, made-up address
    ("api_url", "https://example.test:port", "has to be an address like"),
    ("token", "", "Token is needed."),
    ("token", "file:/no/such/file", "there is no file at that path"),
    ("projects", ",".join(["p"] * 1001), "has too many items"),
    ("ca", "certs/ca.pem", "has to be a full path"),
    ("ca", "/no/such/ca.pem", "there is no file at that path"),
])
@pytest.mark.asyncio
async def test_a_wrong_value_is_named_and_its_field_focused(tmp_path, key, value, message):
    _install(tmp_path)
    app = Host(_manager(tmp_path))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel)
        _fill_required(panel, **{key: value})
        _press(panel, "save")
        await wait_until(lambda: panel.query_one(f"#{_P}_form_error").display)
        await wait_until(lambda: app.focused is _input(panel, key))
        assert message in _text(panel, f"#{_P}_form_error")
        assert _input(panel, key).has_class("field-error")
        assert _saved(tmp_path) == [] and app.rebuilds == 0


@pytest.mark.asyncio
async def test_editing_keeps_the_saved_secret_and_what_the_manifest_dropped(tmp_path):
    _install(tmp_path)
    old = _account(settings={
        "api_url": "http://api.example.test", "project": "old", "gone": "kept",
    })
    app = Host(_manager(tmp_path, old))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel, 0)
        token = _input(panel, "token")
        assert token.value == "" and token.placeholder.endswith("saved")
        assert panel.query_one(f"#{_P}_warning_api_url").display
        _fill(panel, project="")
        _press(panel, "save")
        await wait_until(lambda: app.rebuilds == 1)

        [account] = _saved(tmp_path)
        assert account.uid == old.uid and account.secrets == {"token": _SECRET}
        assert account.settings == {
            "api_url": "http://api.example.test", "gone": "kept", "stopped": False,
        }
        assert any(note.startswith("Not encrypted") for note in app.notes)


@pytest.mark.asyncio
async def test_a_label_another_account_has_is_refused(tmp_path):
    _install(tmp_path)
    app = Host(_manager(tmp_path, _account()))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel)
        _fill_required(panel, label="LAB")
        _press(panel, "save")
        await wait_until(lambda: panel.query_one(f"#{_P}_form_error").display)
        assert "already used" in _text(panel, f"#{_P}_form_error")
        assert len(_saved(tmp_path)) == 1


@pytest.mark.asyncio
async def test_escape_closes_the_form_and_saves_nothing(tmp_path):
    _install(tmp_path)
    app = Host(_manager(tmp_path))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel)
        _fill_required(panel)
        assert panel.close_open_form()
        await pilot.pause()
        assert not panel.query_one(f"#{_P}_form").display
        assert _input(panel, "token").value == ""
        assert not panel.close_open_form() and _saved(tmp_path) == []


@pytest.mark.asyncio
async def test_hostile_manifest_texts_are_shown_as_they_are(tmp_path):
    _install(tmp_path)
    app = Host(_manager(tmp_path, _account(label="lab")))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel)
        texts = _shown_text(panel)
        assert _HOSTILE_LABEL in texts
        assert _HOSTILE_HELP[:200].strip() in texts
        choices = panel.query_one(f"#{_P}_field_region", Select)._options
        assert [str(prompt) for prompt, value in choices if isinstance(value, str)] == [
            "eu-1", _HOSTILE_CHOICE,
        ]


# -- removal and the switch ---------------------------------------------------


@pytest.mark.asyncio
async def test_removing_asks_first_and_starts_on_no(tmp_path):
    _install(tmp_path)
    app = Host(_manager(tmp_path, _account(), _account("office", 2)))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        _press(panel, "remove")
        await wait_until(lambda: app.screen.query("#confirm_no_btn"))
        await wait_until(lambda: getattr(app.focused, "id", None) == "confirm_no_btn")
        await pilot.press("enter")
        await wait_until(lambda: not app.screen.query("#confirm_no_btn"))
        assert len(_saved(tmp_path)) == 2

        _press(panel, "remove")
        await wait_until(lambda: app.screen.query("#confirm_yes_btn"))
        app.screen.query_one("#confirm_yes_btn", Button).press()
        await wait_until(lambda: app.rebuilds == 1)
        assert [a.label for a in _saved(tmp_path)] == ["office"]
        assert [row[0] for row in _rows(panel)] == ["office"]


@pytest.mark.asyncio
async def test_the_switch_is_saved_by_the_page(tmp_path):
    _install(tmp_path)
    app = Host(_manager(tmp_path, _account()))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        switch = panel.query_one(f"#{_P}_enabled", Switch)
        assert switch.value and not panel.has_unsaved_changes()
        switch.value = False
        await pilot.pause()
        assert panel.has_unsaved_changes()
        panel.query_one(f"#save_{_P}", Button).press()
        await wait_until(lambda: app.rebuilds == 1)
        config = ConfigManager(config_path=tmp_path / "config.json").load()
        assert config.connectors.providers[0].enabled is False
        assert _rows(panel)[0][-1] == "off"


# -- a connector that can't be used -------------------------------------------


@pytest.mark.parametrize("damage, why", [
    ("changed", "It has changed on disk"),
    ("missing", "can't be read"),
])
@pytest.mark.asyncio
async def test_a_connector_that_cannot_be_used_says_why(tmp_path, damage, why):
    folder = _install(tmp_path)
    manifest = folder / "connector.toml"
    if damage == "changed":
        manifest.write_text(manifest.read_text().replace("1.0.0", "1.0.1"))
    else:
        shutil.rmtree(folder)
    app = Host(_manager(tmp_path, _account()))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        state = _text(panel, ".connector-state")
        assert why in state and "add" in state
        assert [b.id for b in panel.query(".accounts-action") if b.display] == [
            f"btn_{_P}_account_remove",
        ]
        assert not panel.query_one(f"#panel_save_dock_{_P}").display
        assert not panel.query(Switch)
        assert _rows(panel)[0][-1] == "unavailable"
        assert panel.TITLE == "Hostile (unreviewed)"


@pytest.mark.asyncio
async def test_without_its_python_nothing_that_starts_it_is_offered(tmp_path):
    _install(tmp_path)
    shutil.rmtree(tmp_path / "env")
    app = Host(_manager(tmp_path, _account()))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        assert "Python that runs it is missing" in _text(panel, ".connector-state")
        for name in ("add", "edit", "test"):
            assert not panel.query(f"#btn_{_P}_account_{name}")


# -- a saved secret that can be cleared ---------------------------------------


_OPTIONAL = _MANIFEST + """
[[settings]]
key = "key"
label = "Extra key"
kind = "secret"
env = "HOSTILE_KEY"
"""


def _drop(panel: ConnectorPanel) -> Button:
    return panel.query_one(f"#{_P}_drop_key", Button)


@pytest.mark.asyncio
async def test_a_saved_optional_secret_can_be_removed_or_kept(tmp_path):
    _install(tmp_path, manifest=_OPTIONAL)
    saved = _account(secrets={"token": _SECRET, "key": "made-up-key"})
    app = Host(_manager(tmp_path, saved))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel, 0)
        removal = panel.query_one(f"#{_P}_removal_key")
        assert not panel.query(f"#{_P}_drop_token")
        assert str(_drop(panel).label) == "Remove the saved value" and not removal.display

        _drop(panel).press()
        await wait_until(lambda: removal.display)
        assert str(_drop(panel).label) == "Keep it"
        _drop(panel).press()
        await wait_until(lambda: not removal.display)

        # Typing a new value takes the removal back.
        _drop(panel).press()
        await wait_until(lambda: removal.display)
        _fill(panel, key="new-made-up-key")
        await wait_until(lambda: not removal.display)
        _fill(panel, key="")

        _drop(panel).press()
        await wait_until(lambda: removal.display)
        _press(panel, "save")
        await wait_until(lambda: app.rebuilds == 1)
        assert _saved(tmp_path)[0].secrets == {"token": _SECRET}

        await _open(pilot, panel, 0)
        assert not panel.query_one(f"#{_P}_saved_key").display


# -- the test of an account ---------------------------------------------------


async def _tested(pilot: Any, panel: ConnectorPanel) -> str:
    """The result of the test that was just asked for."""
    loading = panel.query_one(f"#{_P}_test_loading")
    await wait_until(
        lambda: panel.query_one(f"#{_P}_test_result").display and not loading.display,
        timeout=60,
    )
    await pilot.pause()
    return _text(panel, f"#{_P}_test_text")


@pytest.mark.asyncio
async def test_a_test_of_the_form_saves_nothing(tmp_path):
    _install(tmp_path)
    app = Host(_manager(tmp_path))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel)
        _fill_required(panel)
        _press(panel, "form_test")
        assert await _tested(pilot, panel) == "✓ Connected. 1 server on the first page."
        assert _saved(tmp_path) == [] and app.rebuilds == 0
        assert not (default_root() / "homes").exists()
        assert _input(panel, "token").value == _SECRET
        await wait_until(lambda: not host_module.get_host(_limits(app)).states())


@pytest.mark.asyncio
async def test_a_failed_test_of_a_saved_account_says_why(tmp_path):
    _install(tmp_path, case="crash")
    app = Host(_manager(tmp_path, _account()))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        _press(panel, "test")
        result = await _tested(pilot, panel)
        assert result.startswith("✗ No answer: ") and _SECRET not in result


@pytest.mark.asyncio
async def test_a_test_from_the_list_has_a_cancel_button(tmp_path):
    _install(tmp_path, case="hang")
    app = Host(_manager(tmp_path, _account()))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        cancel = panel.query_one(f"#btn_{_P}_account_test_cancel", Button)
        table = panel.query_one(DataTable)
        assert not cancel.display
        table.focus()
        await pilot.press("t")
        await wait_until(lambda: cancel.display and app.focused is cancel)
        await pilot.press("enter")
        await wait_until(lambda: not cancel.display and app.focused is table)
        assert _text(panel, f"#{_P}_test_text") == "The test was cancelled."
        await wait_until(
            lambda: host_module.host_if_started() is None
            or not host_module.host_if_started()._all, timeout=30,
        )


@pytest.mark.parametrize("demo", [False, True])
@pytest.mark.asyncio
async def test_demo_mode_shows_no_notice_that_names_the_account(tmp_path, monkeypatch, demo):
    # A proxy with a password is not passed on, and the notice names the account.
    monkeypatch.setenv("HTTPS_PROXY", "http://me:pw@proxy.example.test:3128")  # leak-guard:allow, made-up address
    _install(tmp_path)
    app = Host(_manager(tmp_path, _account("secretlab")), demo=demo)
    app.redaction_service.register_account_labels(["secretlab"])
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        _press(panel, "test")
        result = await _tested(pilot, panel)
        assert result.startswith("✓ Connected.")
        assert ("'secretlab' started without it" in result) is not demo
        assert ("secretlab" in _shown_text(panel)) is not demo


@pytest.mark.asyncio
async def test_escape_cancels_a_test_and_its_process_ends(tmp_path):
    _install(tmp_path, case="hang")
    app = Host(_manager(tmp_path, _account()))
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        _press(panel, "test")
        host = None

        def running() -> bool:
            nonlocal host
            host = host_module.host_if_started()
            return (tmp_path / "starts").exists()

        await wait_until(running, timeout=30)
        assert "Testing the connection…" in _text(panel, f"#{_P}_test_text")
        assert all(
            panel.query_one(f"#btn_{_P}_account_{name}", Button).disabled
            for name in ("add", "edit", "test", "remove")
        )
        began = len(host._all)
        assert panel.close_open_form()
        await pilot.pause()
        assert _text(panel, f"#{_P}_test_text") == "The test was cancelled."
        assert not panel.query_one(f"#btn_{_P}_account_test", Button).disabled
        assert began <= 1
        await wait_until(lambda: not host._all, timeout=30)
        if sys.platform != "linux":
            pytest.skip("Only Linux lists processes under /proc to check that it ended")
        await wait_until(lambda: not _connector_processes(), timeout=30)


def _connector_processes() -> List[int]:
    """The hostile connector's processes that are still alive (Linux)."""
    found = []
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            words = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if b"hostile" in words and b"-m" in words:
            found.append(int(entry.name))
    return found


def _limits(app: Host):
    from servonaut.connectors.limits import limits_from

    return limits_from(app.config_manager.get())


# -- demo mode ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_demo_mode_refuses_the_form_and_shows_no_label_or_address(tmp_path):
    folder = _install(tmp_path)
    app = Host(_manager(tmp_path, _account("secretlab")), demo=True)
    app.redaction_service.register_account_labels(["secretlab"])
    async with app.run_test(size=(120, 40)) as pilot:
        panel = await _ready(app, pilot)
        for name in ("add", "edit"):
            _press(panel, name)
            await pilot.pause()
            assert not panel.query_one(f"#{_P}_form").display
        assert all("demo mode" in note for note in app.notes) and len(app.notes) == 2
        shown = _shown_text(panel)
        assert "secretlab" not in shown and "api.example.test" not in shown
        assert str(folder) not in shown and folder.name not in shown
