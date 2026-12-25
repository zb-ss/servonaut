"""The Google Cloud settings panel: the switch, the accounts and the test.

Each test mounts the real panel over a real ConfigManager in a temp
directory and drives it as a user would. The sign-in library is reported as
installed (or not) by patching, and a connection test talks to a stand-in
backend, so nothing here reaches Google.
"""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path
from typing import Any, List, Optional
from unittest.mock import MagicMock

import pytest
from textual import events
from textual.app import App
from textual.widgets import Button, DataTable, Input, LoadingIndicator, Select, Static, Switch

from servonaut.app import ServonautApp
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig, AWSAccount, AWSConfig, GCPAccount, GCPConfig
from servonaut.screens.settings import gcp_accounts as gcp_settings
from servonaut.screens.settings.accounts import label_error
from servonaut.screens.settings.gcp_accounts import Facts, reason_sentence, report_lines
from servonaut.screens.settings.panels.gcp import GcpPanel
from servonaut.screens.settings.shell import SettingsScreen
from servonaut.screens.settings.widgets import StringListEditor
from servonaut.services.gcp import accounts as gcp_service_accounts
from servonaut.services.cache_service import CacheService
from servonaut.services.gcp import auth
from servonaut.services.gcp.check import ConnectionReport, ProjectCheck
from servonaut.services.gcp.errors import GcpReason
from servonaut.services.redaction_service import RedactionService
from servonaut.styles import CSS_FILES
from tests._async_bounds import wait_until

SIZES = [(160, 50), (100, 30)]


@pytest.fixture(autouse=True)
def _library_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "sign_in_available", lambda: True)


class Backend:
    """A stand-in for the account backend: a test answers when allowed to."""

    def __init__(self, report: ConnectionReport, *, held: bool = False) -> None:
        self.report = report
        self.gate = asyncio.Event()
        if not held:
            self.gate.set()
        self.asked: List[str] = []

    async def check(self) -> ConnectionReport:
        await self.gate.wait()
        return self.report


def _report(*projects: ProjectCheck, **extra: Any) -> ConnectionReport:
    values = dict(
        sign_in_kind="machine", identity="", reason=None, message="", projects=projects,
    )
    values.update(extra)
    return ConnectionReport(**values)


def _ok(project: str, servers: int = 2, power: Optional[bool] = True) -> ProjectCheck:
    return ProjectCheck(project, servers, power, None, "")


def _bad(project: str, reason: GcpReason, **detail: str) -> ProjectCheck:
    return ProjectCheck(project, None, None, reason, "Google said no.", detail)


def _use_backend(monkeypatch: pytest.MonkeyPatch, backend: Backend) -> None:
    def backend_for(settings: Any, config: Any) -> Backend:
        backend.asked.append(settings.ref.label)
        return backend

    monkeypatch.setattr(gcp_service_accounts, "backend_for", backend_for)


class Inventory:
    def __init__(self) -> None:
        self.fetches = 0
        self.last_fetch_error = None
        self.duplicate_accounts: dict = {}
        self.refs = [object()]

    def get_cached_instances(self) -> list:
        return []

    async def fetch_instances_cached(self, force_refresh: bool = False) -> list:
        self.fetches += 1
        return []


class Host(App):
    CSS_PATH = CSS_FILES

    def __init__(self, manager: ConfigManager, *, demo: bool = False) -> None:
        super().__init__()
        self.config_manager = manager
        self.accounts = MagicMock()
        self.accounts.unavailable = {}
        self.rebuilds = 0
        self.inventory = Inventory()
        self.instances: list = []
        self._instances_pristine: list = []
        self.demo_mode = demo
        self.redaction_service = RedactionService()
        self.auth_service = MagicMock(is_authenticated=False)
        self.notes: List[str] = []
        self.panel: Optional[GcpPanel] = None

    def rebuild_accounts(self) -> None:
        self.rebuilds += 1

    def provider_inventory(self, provider: str):
        return self.inventory

    def notify(self, message: str, **kwargs: Any) -> None:
        self.notes.append(str(message))

    def on_mount(self) -> None:
        self.panel = GcpPanel()
        self.mount(self.panel)


def _manager(tmp_path: Path, gcp: Optional[GCPConfig] = None, **config: Any) -> ConfigManager:
    manager = ConfigManager(config_path=tmp_path / "config.json")
    manager.save(AppConfig(gcp=gcp or GCPConfig(), **config))
    manager.load()
    return manager


def _two_accounts(**first: Any) -> GCPConfig:
    values = dict(
        enabled=True, project_ids=["example-shop", "example-lab"], default_username="deploy",
        accounts=[GCPAccount(
            label="lab", project_ids=["example-tools"], sign_in="key_file",
            credentials_path="~/keys/lab-reader.json", zones=["europe-west1-b"],
        )],
    )
    values.update(first)
    return GCPConfig(**values)


def _saved(tmp_path: Path) -> GCPConfig:
    return ConfigManager(config_path=tmp_path / "config.json").load().gcp


async def _ready(app: Host, pilot: Any) -> GcpPanel:
    await wait_until(lambda: app.panel is not None and app.panel._loaded)
    await pilot.pause()
    return app.panel


def _table(panel: GcpPanel) -> DataTable:
    return panel.query_one("#gcp_accounts_table", DataTable)


def _rows(panel: GcpPanel) -> List[List[str]]:
    table = _table(panel)
    return [[str(cell) for cell in table.get_row_at(i)] for i in range(table.row_count)]


def _text(panel: Any, selector: str) -> str:
    return str(panel.query_one(selector, Static).render())


def _press(panel: GcpPanel, button_id: str) -> None:
    panel.query_one(f"#{button_id}", Button).press()


async def _open(pilot: Any, panel: GcpPanel, row: Optional[int]) -> None:
    if row is None:
        _press(panel, "btn_gcp_account_add")
    else:
        _table(panel).move_cursor(row=row)
        _press(panel, "btn_gcp_account_edit")
    await wait_until(lambda: panel.query_one("#gcp_account_form").display)
    await pilot.pause()


async def _fill(
    pilot: Any, panel: GcpPanel, *, label: Optional[str] = None,
    sign_in: Optional[str] = None, key_file: Optional[str] = None,
    projects: Optional[List[str]] = None, zones: Optional[str] = None,
    user: Optional[str] = None,
) -> None:
    if sign_in is not None:
        panel.query_one("#gcp_account_sign_in", Select).value = sign_in
    for field_id, value in (
        ("gcp_account_label", label), ("gcp_account_key_file", key_file),
        ("gcp_account_zones", zones), ("gcp_account_ssh_user", user),
    ):
        if value is not None:
            panel.query_one(f"#{field_id}", Input).value = value
    if projects is not None:
        editor = panel.query_one("#gcp_account_projects", StringListEditor)
        editor.set_values(projects)
    await pilot.pause()


async def _save_form(pilot: Any, panel: GcpPanel) -> None:
    _press(panel, "btn_gcp_account_save")
    await pilot.pause()


# ---------------------------------------------------------------------------
# Table and switch
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_table_shows_each_account_without_paths(tmp_path: Path) -> None:
    app = Host(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        assert _rows(panel) == [
            ["gcp", "primary", "This machine", "2", "deploy"],
            ["lab", "active", "Key file", "1", "default"],
        ]
        assert not panel.query_one("#gcp_accounts_hint").display


@pytest.mark.asyncio
async def test_a_first_account_without_projects_shows_a_hint(tmp_path: Path) -> None:
    app = Host(_manager(tmp_path))
    async with app.run_test(size=(100, 30)) as pilot:
        panel = await _ready(app, pilot)
        assert panel.query_one("#gcp_accounts_hint").display
        assert _rows(panel)[0][1:4] == ["provider off", "This machine", "none"]


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [True, False])
async def test_saving_the_switch_reloads_accounts_and_fleet(
    tmp_path: Path, enabled: bool,
) -> None:
    app = Host(_manager(tmp_path, _two_accounts(enabled=not enabled)))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        panel.query_one("#gcp_enabled", Switch).value = enabled
        await pilot.pause()
        assert panel.is_dirty()
        _press(panel, "save_gcp")
        await wait_until(lambda: app.inventory.fetches == 1)
        assert app.rebuilds == 1
        assert _saved(tmp_path).enabled is enabled
        assert _saved(tmp_path).accounts[0].label == "lab"
        assert any(f"switched {'on' if enabled else 'off'}" in note for note in app.notes)
        assert not panel.is_dirty()


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_add_edit_and_remove_an_account(tmp_path: Path) -> None:
    app = Host(_manager(tmp_path, GCPConfig(enabled=True, project_ids=["example-shop"])))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel, None)
        await _fill(
            pilot, panel, label="lab", sign_in="key_file", key_file=" ~/keys/lab.json ",
            projects=["example-tools"], zones="Europe-West1-b, us-central1-a",
            user="deploy",
        )
        await _save_form(pilot, panel)
        assert not panel.query_one("#gcp_account_form").display
        assert _saved(tmp_path).accounts == [GCPAccount(
            label="lab", project_ids=["example-tools"], sign_in="key_file",
            credentials_path="~/keys/lab.json",
            zones=["europe-west1-b", "us-central1-a"], default_username="deploy",
        )]
        assert app.rebuilds == 1
        await wait_until(lambda: app.inventory.fetches == 1)

        await _open(pilot, panel, 1)
        assert panel.query_one("#gcp_account_key_file", Input).value == "~/keys/lab.json"
        await _fill(pilot, panel, sign_in="machine", zones="")
        await _save_form(pilot, panel)
        [extra] = _saved(tmp_path).accounts
        assert (extra.sign_in, extra.credentials_path, extra.zones) == ("machine", "", [])
        assert app.rebuilds == 2

        _table(panel).move_cursor(row=1)
        _press(panel, "btn_gcp_account_remove")
        await wait_until(lambda: app.screen is not panel.screen)
        await pilot.press("y")
        await wait_until(lambda: not _saved(tmp_path).accounts)
        assert app.rebuilds == 3


@pytest.mark.asyncio
async def test_editing_the_first_account_keeps_the_other_settings(tmp_path: Path) -> None:
    app = Host(_manager(tmp_path, _two_accounts(page_size=7)))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel, 0)
        assert panel.query_one("#gcp_account_label", Input).value == ""
        assert "first account" in _text(panel, "#gcp_account_form_hint")
        await _fill(pilot, panel, projects=["example-web"])
        await _save_form(pilot, panel)
        block = _saved(tmp_path)
        assert block.project_ids == ["example-web"]
        assert block.enabled and block.page_size == 7
        assert [extra.label for extra in block.accounts] == ["lab"]


@pytest.mark.asyncio
async def test_the_first_account_cannot_be_removed(tmp_path: Path) -> None:
    app = Host(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        _press(panel, "btn_gcp_account_remove")
        await pilot.pause()
        assert any("cannot be removed" in note for note in app.notes)


@pytest.mark.asyncio
async def test_an_id_typed_but_not_added_is_saved(tmp_path: Path) -> None:
    app = Host(_manager(tmp_path))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel, 0)
        panel.query_one("#gcp_account_projects .list-new", Input).value = "example-shop"
        await _save_form(pilot, panel)
        assert _saved(tmp_path).project_ids == ["example-shop"]


@pytest.mark.asyncio
async def test_the_key_file_row_follows_the_sign_in(tmp_path: Path) -> None:
    app = Host(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=(100, 30)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel, 0)
        row = panel.query_one("#gcp_account_key_file_row")
        assert not row.display
        assert "gcloud auth application-default login" in _text(panel, "#gcp_account_form_hint")
        await _fill(pilot, panel, sign_in="key_file")
        assert row.display
        assert "only read" in _text(panel, "#gcp_account_form_hint")
        await _fill(pilot, panel, sign_in="machine")
        assert not row.display


ERRORS = [
    (dict(label="bad label"), "gcp_account_label", "Account label"),
    (dict(label="main"), "gcp_account_label", "already used by AWS"),
    (dict(sign_in="key_file", key_file=""), "gcp_account_key_file", "Choose a key file"),
    (dict(projects=[]), "gcp_account_projects", "at least one project ID"),
    (dict(projects=["My Project"]), "gcp_account_projects", "Project entry 1 is not a project ID"),
    (dict(projects=["example-shop"]), "gcp_account_projects", "already listed by the account gcp"),
    (dict(zones="europe_west"), "gcp_account_zones", "europe_west is not a zone name"),
    (dict(user="not valid!"), "gcp_account_ssh_user", "not a valid SSH user name"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("values,field_id,message", ERRORS)
async def test_each_form_error_names_its_field_and_saves_nothing(
    tmp_path: Path, values: dict, field_id: str, message: str,
) -> None:
    manager = _manager(
        tmp_path, GCPConfig(enabled=True, project_ids=["example-shop"]),
        aws=AWSConfig(label="main"),
    )
    app = Host(manager)
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel, None)
        good = dict(label="lab", projects=["example-tools"])
        good.update(values)
        await _fill(pilot, panel, **good)
        if good["projects"] == []:
            await wait_until(
                lambda: not panel.query_one("#gcp_account_projects", StringListEditor).get_values()
            )
        await _save_form(pilot, panel)
        error = panel.query_one("#gcp_account_form_error", Static)
        assert error.display and message.lower() in str(error.render()).lower()
        assert panel.query_one(f"#{field_id}").has_class("field-error")
        assert panel.query_one("#gcp_account_form").display
        assert _saved(tmp_path).accounts == []
        assert app.rebuilds == 0


@pytest.mark.asyncio
async def test_google_labels_are_taken_only_while_it_is_on_or_edited(tmp_path: Path) -> None:
    off = _two_accounts(enabled=False)
    on = _two_accounts()
    assert label_error(AppConfig(gcp=off), "aws", "lab") is None
    assert "Google Cloud" in str(label_error(AppConfig(gcp=on), "aws", "lab"))
    assert "Google Cloud" in str(label_error(AppConfig(gcp=off), "gcp", "lab", index=1))
    assert label_error(AppConfig(gcp=off), "gcp", "lab", index=0) is None


# ---------------------------------------------------------------------------
# Keyboard, in the real Settings screen
# ---------------------------------------------------------------------------


class Shell(ServonautApp):
    def __init__(self, manager: ConfigManager) -> None:
        super().__init__()
        self.config_manager = manager
        self.workspace_state.navigation_visible = True

    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(SettingsScreen("gcp"))

    async def on_unmount(self, event: events.Unmount) -> None:
        event.prevent_default()


async def _shell_panel(app: Shell, pilot: Any) -> GcpPanel:
    await wait_until(lambda: isinstance(app.screen, SettingsScreen))
    await wait_until(lambda: app.screen._current_panel() is not None)
    panel = app.screen._current_panel()
    await wait_until(lambda: panel._loaded and not panel._settling)
    # The page puts the focus in its first field itself. A test that moves the
    # focus before that loses it again, and its keys go to that field.
    await wait_until(lambda: app.focused is not None and panel in app.focused.ancestors)
    await pilot.pause()
    return panel


async def _tab_until(pilot: Any, app: Any, selector: str) -> None:
    for _ in range(40):
        focused = app.focused
        if focused is not None and focused in app.screen.query(selector):
            return
        await pilot.press("tab")
    raise AssertionError(f"Tab never reached {selector}")


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_the_account_form_works_with_the_keyboard_alone(
    tmp_path: Path, size: tuple,
) -> None:
    app = Shell(_manager(tmp_path))
    async with app.run_test(size=size) as pilot:
        panel = await _shell_panel(app, pilot)
        _table(panel).focus()
        await pilot.press("e")
        await wait_until(lambda: app.focused is panel.query_one("#gcp_account_label"))
        await _tab_until(pilot, app, "#gcp_account_projects .list-new")
        await pilot.press(*"example-shop")
        await pilot.press("tab", "enter")  # "+ Add"
        editor = panel.query_one("#gcp_account_projects", StringListEditor)
        await wait_until(lambda: editor.get_values() == ["example-shop"])
        await _tab_until(pilot, app, "#gcp_account_ssh_user")
        await pilot.press(*"deploy")
        # Ctrl+S saves the open form, not the panel's switch.
        await pilot.press("ctrl+s")
        await wait_until(lambda: _saved(tmp_path).project_ids == ["example-shop"])
        assert _saved(tmp_path).default_username == "deploy"
        assert not panel.query_one("#gcp_account_form").display

        await pilot.press("e")
        await wait_until(lambda: panel.query_one("#gcp_account_form").display)
        await pilot.press("escape")
        await wait_until(lambda: not panel.query_one("#gcp_account_form").display)
        assert isinstance(app.screen, SettingsScreen)


@pytest.mark.asyncio
async def test_ctrl_s_saves_the_open_form_from_outside_it(tmp_path: Path) -> None:
    app = Shell(_manager(tmp_path))
    async with app.run_test(size=SIZES[0]) as pilot:
        panel = await _shell_panel(app, pilot)
        _table(panel).focus()
        await pilot.press("e")
        await wait_until(lambda: app.focused is panel.query_one("#gcp_account_label"))
        panel.query_one("#gcp_account_projects", StringListEditor).set_values(["example-shop"])
        panel.query_one("#gcp_account_ssh_user", Input).value = "deploy"
        app.screen.query_one("#settings-search", Input).focus()
        await pilot.press("ctrl+s")
        await wait_until(lambda: _saved(tmp_path).default_username == "deploy")
        assert not panel.query_one("#gcp_account_form").display


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_every_form_button_can_be_reached(tmp_path: Path, size: tuple) -> None:
    app = Shell(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=size) as pilot:
        panel = await _shell_panel(app, pilot)
        _table(panel).focus()
        for button_id in ("add", "edit", "remove", "test"):
            await _tab_until(pilot, app, f"#btn_gcp_account_{button_id}")
        _table(panel).focus()
        await pilot.press("e")
        await wait_until(lambda: panel.query_one("#gcp_account_form").display)
        for button_id in ("save", "cancel"):
            await _tab_until(pilot, app, f"#btn_gcp_account_{button_id}")
            await pilot.pause()
            button = app.focused
            assert button is not None
            assert app.screen.region.contains_region(button.region)
            assert button.label.plain.split()[0] in ("Save", "Cancel")


def _is_drawn(app: App, widget: Any) -> bool:
    """Whether the screen draws the first and the last line of *widget*."""
    region = widget.region
    if not region.height or not app.screen.region.contains_region(region):
        return False
    return all(
        app.get_widget_at(region.x, y)[0] in (widget, *widget.walk_children())
        for y in (region.y, region.bottom - 1)
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("key", ["e", "n"])
async def test_the_form_opens_in_view(tmp_path: Path, size: tuple, key: str) -> None:
    app = Shell(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=size) as pilot:
        panel = await _shell_panel(app, pilot)
        _table(panel).focus()
        await pilot.press(key)
        await wait_until(lambda: _is_drawn(app, panel.query_one("#gcp_account_form_title")))
        await wait_until(lambda: _is_drawn(app, panel.query_one("#gcp_account_label")))


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("values,field_id", [
    (dict(label="bad label"), "gcp_account_label"),
    (dict(projects=["My Project"]), "gcp_account_projects"),
    (dict(user="not valid!"), "gcp_account_ssh_user"),
])
async def test_the_reason_of_a_refused_save_is_drawn_below_its_field(
    tmp_path: Path, size: tuple, values: dict, field_id: str,
) -> None:
    app = Shell(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=size) as pilot:
        panel = await _shell_panel(app, pilot)
        await _open(pilot, panel, None)
        await _fill(pilot, panel, **{**dict(label="third", projects=["example-other"]), **values})
        await pilot.press("ctrl+s")
        error = panel.query_one("#gcp_account_form_error", Static)
        await wait_until(lambda: error.display and _is_drawn(app, error))
        field = panel.query_one(f"#{field_id}")
        assert _is_drawn(app, field)
        assert error.region.y >= field.region.bottom
        assert [span.style for span in error.content.spans] == ["$text-error"]
        rows = list(panel.query_one("#gcp_account_form").children)
        assert rows.index(error) == rows.index(field.parent) + 1


@pytest.mark.asyncio
async def test_the_keys_n_d_and_t_press_their_buttons(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = Backend(_report(_ok("example-shop")))
    _use_backend(monkeypatch, backend)
    app = Host(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        _table(panel).focus()
        await pilot.press("t")
        await wait_until(lambda: backend.asked == ["gcp"])
        await pilot.press("d")
        await wait_until(lambda: any("cannot be removed" in note for note in app.notes))
        await pilot.press("n")
        await wait_until(lambda: panel.query_one("#gcp_account_form").display)
        assert "Add a Google Cloud account" in _text(panel, "#gcp_account_form_title")


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_letters_typed_after_add_do_not_replace_the_form(
    tmp_path: Path, size: tuple,
) -> None:
    app = Shell(_manager(tmp_path))
    async with app.run_test(size=size) as pilot:
        panel = await _shell_panel(app, pilot)
        _table(panel).focus()
        await pilot.press("e")
        await wait_until(lambda: app.focused is panel.query_one("#gcp_account_label"))
        editor = panel.query_one("#gcp_account_projects", StringListEditor)
        new = editor.query_one(".list-new", Input)
        await _tab_until(pilot, app, "#gcp_account_projects .list-new")
        await pilot.press(*"example-shop", "tab", "enter")  # "+ Add" by keyboard
        await wait_until(lambda: app.focused is new)
        await pilot.press(*"nebula-prod")
        assert new.value == "nebula-prod"
        add = editor.query_one(".list-add", Button)
        add.scroll_visible(animate=False, immediate=True)
        await pilot.pause()
        await pilot.click(add)
        await wait_until(lambda: editor.get_values() == ["example-shop", "nebula-prod"])
        await wait_until(lambda: app.focused is new)
        assert "Edit the Google Cloud account" in _text(panel, "#gcp_account_form_title")


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_the_letter_keys_do_nothing_from_a_menu_or_button_of_the_form(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: tuple,
) -> None:
    backend = Backend(_report(_ok("example-shop")))
    _use_backend(monkeypatch, backend)
    app = Shell(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=size) as pilot:
        panel = await _shell_panel(app, pilot)
        _table(panel).focus()
        await pilot.press("e")
        await wait_until(lambda: app.focused is panel.query_one("#gcp_account_label"))
        user = panel.query_one("#gcp_account_ssh_user", Input)
        user.value = "kept"
        for selector in ("#gcp_account_sign_in", "#btn_gcp_account_save"):
            panel.query_one(selector).focus()
            await wait_until(lambda: app.focused is panel.query_one(selector))
            for key in "nedt":
                await pilot.press(key)
                await pilot.pause()
        assert app.screen is app.screen_stack[-1] and isinstance(app.screen, SettingsScreen)
        assert "Edit the Google Cloud account" in _text(panel, "#gcp_account_form_title")
        assert user.value == "kept" and backend.asked == []
        # From the table the same keys still work.
        _table(panel).focus()
        await pilot.press("n")
        await wait_until(
            lambda: "Add a Google Cloud account" in _text(panel, "#gcp_account_form_title")
        )


# ---------------------------------------------------------------------------
# The first account's label, and what demo mode says
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_an_empty_first_label_saves_beside_an_account_named_gcp(tmp_path: Path) -> None:
    aws = AWSConfig(accounts=[AWSAccount(label="gcp", profile="second")])
    app = Host(_manager(tmp_path, _two_accounts(), aws=aws))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel, 0)
        assert "show it as gcp-2." in _text(panel, "#gcp_account_form_hint")
        await _fill(pilot, panel, user="ops")
        await _save_form(pilot, panel)
        await wait_until(lambda: _saved(tmp_path).default_username == "ops")
        assert _saved(tmp_path).label == ""


@pytest.mark.asyncio
async def test_each_demo_refusal_is_one_translated_sentence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gcp_settings, "tr", lambda text, **values: f"<{text}>")
    app = Host(_manager(tmp_path, _two_accounts()), demo=True)
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        for button_id, verb in (("add", "Adding"), ("edit", "Editing")):
            app.notes.clear()
            _press(panel, f"btn_gcp_account_{button_id}")
            await wait_until(lambda: app.notes)
            assert app.notes == [
                f"<{verb} accounts is disabled in demo mode — the form would show the "
                "real account names. Press ctrl+shift+d to turn demo mode off.>"
            ]


# ---------------------------------------------------------------------------
# What stays cached after an account or project goes
# ---------------------------------------------------------------------------


def _cache(directory: Path, name: str) -> Path:
    path = directory / name
    rows = [
        {"id": project, "native_id": project, "tags": {"gcp-project": project}}
        for project in ("example-shop", "example-lab", "example-tools")
    ]
    path.write_text(json.dumps({"timestamp": "2026-01-01T00:00:00", "instances": rows}))
    return path


@pytest.mark.asyncio
async def test_saving_and_removing_forget_what_is_cached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(CacheService, "CACHE_PATH", tmp_path / "cache.json")
    first = _cache(tmp_path, "gcp_cache.gcp.json")
    lab = _cache(tmp_path, "gcp_cache.lab.json")
    app = Host(_manager(tmp_path, _two_accounts()))
    at_rebuild: List[tuple] = []
    app.rebuild_accounts = lambda: at_rebuild.append(
        (len(json.loads(first.read_text())["instances"]), lab.exists())
    )
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel, 0)
        panel.query_one("#gcp_account_projects", StringListEditor).set_values(["example-shop"])
        await pilot.pause()
        await _save_form(pilot, panel)
        await wait_until(lambda: len(at_rebuild) == 1)
        _table(panel).move_cursor(row=1)
        _press(panel, "btn_gcp_account_remove")
        await wait_until(lambda: app.screen.query("#confirm_yes_btn"))
        app.screen.query_one("#confirm_yes_btn", Button).press()
        await wait_until(lambda: len(at_rebuild) == 2)
    # Both were done before the accounts were rebuilt.
    assert at_rebuild == [(2, True), (2, False)]


# ---------------------------------------------------------------------------
# Connection test
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_test_shows_a_loading_state_then_the_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = Backend(_report(_ok("example-tools", 3)), held=True)
    _use_backend(monkeypatch, backend)
    app = Host(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=(100, 30)) as pilot:
        panel = await _ready(app, pilot)
        assert not panel.query_one("#gcp_test_result").display
        _table(panel).move_cursor(row=1)
        _press(panel, "btn_gcp_account_test")
        await wait_until(lambda: backend.asked == ["lab"])
        loading = panel.query_one("#gcp_test_loading", LoadingIndicator)
        assert panel.query_one("#gcp_test_result").display and loading.display
        assert _text(panel, "#gcp_test_text") == "Testing the connection of lab…"
        backend.gate.set()
        await wait_until(lambda: not loading.display)
        assert _text(panel, "#gcp_test_title") == "Connection test: lab"
        assert _text(panel, "#gcp_test_text").splitlines() == [
            "Signed in with this machine's Google login.",
            "example-tools: 3 servers.",
            "Start, stop and reset are allowed.",
        ]


@pytest.mark.asyncio
async def test_a_second_press_replaces_the_first_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = Backend(_report(_ok("example-shop", 9)), held=True)
    second = Backend(_report(_ok("example-shop", 1)))
    runs = [first, second]
    monkeypatch.setattr(
        gcp_service_accounts, "backend_for", lambda settings, config: runs.pop(0),
    )
    app = Host(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        _press(panel, "btn_gcp_account_test")
        await wait_until(lambda: len(runs) == 1)
        _press(panel, "btn_gcp_account_test")
        await wait_until(lambda: "1 server." in _text(panel, "#gcp_test_text"))
        first.gate.set()
        await pilot.pause()
        assert "9 servers" not in _text(panel, "#gcp_test_text")


@pytest.mark.asyncio
async def test_a_key_file_others_can_read_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = tmp_path / "reader.json"
    key.write_text("{}", encoding="utf-8")
    _use_backend(monkeypatch, Backend(_report(_ok("example-shop"), sign_in_kind="key_file")))
    gcp = GCPConfig(
        enabled=True, project_ids=["example-shop"], sign_in="key_file",
        credentials_path=str(key),
    )
    app = Host(_manager(tmp_path, gcp))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        for mode, warned in ((0o644, True), (0o600, False)):
            key.chmod(mode)
            _press(panel, "btn_gcp_account_test")
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert ("chmod 600" in _text(panel, "#gcp_test_text")) is warned
            assert str(key) not in _text(panel, "#gcp_test_text")


def test_failures_come_first_and_the_fine_projects_share_one_line() -> None:
    lines = report_lines(MagicMock(demo_mode=False), AppConfig(), _report(
        _ok("example-shop", 4),
        _bad("example-lab", GcpReason.API_DISABLED),
        _ok("example-web", 1, power=False),
    ))
    assert lines[0] == "Signed in with this machine's Google login."
    assert lines[1].startswith("example-lab: the Compute Engine API is not enabled.")
    assert lines[2].startswith("example-web: 1 server. Start, stop and reset are not allowed")
    assert lines[3] == "2 projects are fine. Servers found: 5."
    assert len(lines) == 4


@pytest.mark.parametrize("demo", [False, True])
def test_a_rejected_id_is_named_by_its_place_in_the_result(demo: bool) -> None:
    app = MagicMock(demo_mode=demo, redaction_service=RedactionService())
    row = ProjectCheck(
        "Project entry 2", None, None, GcpReason.PROJECT_NOT_FOUND, "", entry=2,
    )

    lines = report_lines(app, AppConfig(), _report(row))

    assert any(line.startswith("Project entry 2: no such project") for line in lines)


@pytest.mark.asyncio
async def test_the_form_does_not_repeat_a_rejected_id(tmp_path: Path) -> None:
    secret = "Zz9~made.up-secret_value/not=an+id"
    app = Host(_manager(tmp_path, GCPConfig(enabled=True)))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel, None)
        await _fill(pilot, panel, label="lab", projects=["example-tools", secret])
        await _save_form(pilot, panel)
        shown = str(panel.query_one("#gcp_account_form_error", Static).render())

        assert "Project entry 2 is not a project ID" in shown
        assert secret not in shown


@pytest.mark.parametrize("report,expected", [
    (
        _report(sign_in_kind="key_file", identity="reader@example.com"),
        ["Signed in with the key file of reader@example.com."],
    ),
    (_report(sign_in_kind="key_file"), ["Signed in with a key file."]),
    (
        _report(
            reason=GcpReason.NO_PROJECTS, message="", suggested_project="example-shop",
        ),
        [
            "Signed in with this machine's Google login.",
            "No project ID is set for this account.",
            "This login belongs to the project example-shop. Add it to the account to "
            "list its servers.",
        ],
    ),
    (
        _report(reason=GcpReason.KEY_FILE_TYPE, message="", detail={"kind": "external"}),
        [
            "This kind of key file (external) is not accepted here. Use a service account "
            "key or a gcloud login file, or sign in with this machine's Google login.",
        ],
    ),
    (
        _report(_bad("example-lab", GcpReason.PERMISSION_MISSING,
                     permission="compute.instances.list")),
        [
            "Signed in with this machine's Google login.",
            "example-lab: this login may not list servers. It needs the permission "
            "compute.instances.list.",
        ],
    ),
    (
        _report(_bad("example-lab", GcpReason.UNREACHABLE)),
        [
            "Signed in with this machine's Google login.",
            "example-lab: Google Cloud did not answer. Check the network connection and "
            "test again.",
        ],
    ),
    (
        _report(_bad("example-lab", GcpReason.OTHER)),
        ["Signed in with this machine's Google login.", "example-lab: Google said no."],
    ),
])
def test_report_sentences(report: ConnectionReport, expected: List[str]) -> None:
    assert report_lines(MagicMock(demo_mode=False), AppConfig(), report) == expected


@pytest.mark.parametrize("reason", list(GcpReason))
def test_every_reason_has_a_sentence(reason: GcpReason) -> None:
    facts = Facts(
        project="example-shop", message="Google said no.", permission="compute.x",
        kind="external", command="pip install example",
    )
    sentence = reason_sentence(reason, facts)
    assert sentence and "{" not in sentence
    assert reason_sentence(reason, Facts(message="Google said no.")).strip(": ")


@pytest.mark.parametrize("reason", [GcpReason.NO_LOGIN, GcpReason.LOGIN_EXPIRED])
def test_a_login_named_by_the_environment_gets_no_command_or_path(
    reason: GcpReason, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    assert "gcloud auth application-default login" in reason_sentence(reason, Facts())
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/srv/keys/reader.json")
    sentence = reason_sentence(reason, Facts())
    assert sentence == (
        "The Google login named by GOOGLE_APPLICATION_CREDENTIALS cannot be used."
    )


# ---------------------------------------------------------------------------
# Without the sign-in library
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_without_the_library_the_command_is_shown_and_no_test_offered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    release = threading.Event()
    threads: List[threading.Thread] = []

    def install_hint() -> str:
        threads.append(threading.current_thread())
        release.wait(5)
        return "pip install 'servonaut[gcp]'"

    monkeypatch.setattr(auth, "sign_in_available", lambda: False)
    monkeypatch.setattr(auth, "install_hint", install_hint)
    app = Host(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=(100, 30)) as pilot:
        panel = await _ready(app, pilot)
        loading = panel.query_one("#gcp_package_loading", LoadingIndicator)
        assert loading.display
        release.set()
        await wait_until(lambda: not loading.display)
        assert _text(panel, "#gcp_package_warning") == (
            "Google sign-in support is not installed. Install it with "
            "pip install 'servonaut[gcp]', then restart Servonaut."
        )
        assert threads and threads[0] is not threading.main_thread()
        assert not panel.query("#btn_gcp_account_test")
        assert not panel.query("#gcp_intro")
        _table(panel).focus()
        await pilot.press("t")
        assert not panel.query_one("#gcp_test_result").display


# ---------------------------------------------------------------------------
# Demo mode
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_demo_mode_shows_no_real_names_and_refuses_the_form(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = _report(
        _ok("acme-shop-prod"),
        ProjectCheck("acme-lab-prod", None, None, GcpReason.OTHER, "No acme-lab-prod here."),
        sign_in_kind="key_file", identity="reader@example.com",
    )
    _use_backend(monkeypatch, Backend(report))
    gcp = GCPConfig(
        enabled=True, label="acme-main", project_ids=["acme-shop-prod", "acme-lab-prod"],
        sign_in="key_file", credentials_path="~/keys/acme.json", default_username="acmeops",
        accounts=[GCPAccount(label="acme-lab", project_ids=["acme-tools-prod"])],
    )
    app = Host(_manager(tmp_path, gcp), demo=True)
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        _press(panel, "btn_gcp_account_test")
        await wait_until(lambda: "Signed in" in _text(panel, "#gcp_test_text"))
        shown = " ".join(
            [_text(panel, "#gcp_test_text"), _text(panel, "#gcp_test_title"),
             *(cell for row in _rows(panel) for cell in row)]
        )
        assert "acme" not in shown and "reader@example.com" not in shown
        for button_id in ("btn_gcp_account_add", "btn_gcp_account_edit"):
            app.notes.clear()
            _press(panel, button_id)
            await pilot.pause()
            assert any("demo mode" in note for note in app.notes)
            assert not panel.query_one("#gcp_account_form").display


@pytest.mark.asyncio
async def test_switching_demo_mode_closes_the_form_and_drops_the_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_backend(monkeypatch, Backend(_report(_ok("example-shop"))))
    app = Host(_manager(tmp_path, _two_accounts()))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        _press(panel, "btn_gcp_account_test")
        await wait_until(lambda: "Signed in" in _text(panel, "#gcp_test_text"))
        await _open(pilot, panel, 1)
        app.demo_mode = True
        panel.refresh_after_demo_toggle()
        await pilot.pause()
        assert not panel.query_one("#gcp_account_form").display
        assert panel.query_one("#gcp_account_key_file", Input).value == ""
        assert not panel.query_one("#gcp_test_result").display


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.asyncio
async def test_saving_an_account_while_google_cloud_is_off_says_so(
    tmp_path: Path, enabled: bool,
) -> None:
    app = Host(_manager(tmp_path, GCPConfig(enabled=enabled, project_ids=["example-shop"])))
    async with app.run_test(size=(160, 50)) as pilot:
        panel = await _ready(app, pilot)
        await _open(pilot, panel, 0)
        await _save_form(pilot, panel)

        [note] = [note for note in app.notes if note.startswith("Saved the Google Cloud")]
        assert ("switched off. Switch it on to list its servers." in note) is not enabled
