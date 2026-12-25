"""Screenshot tests: the main screens, drawn by the real app and stylesheet.

Each test drives :class:`_harness.SnapshotApp` to one state and compares the
rendered terminal with the SVG stored under ``__snapshots__``. A layout or
styling change shows up as a failed comparison; ``pytest --update-snapshots``
accepts the new rendering (see CONTRIBUTING.md).

Every screen is captured at two terminal sizes.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable

import pytest
from textual.widgets import Button, DataTable, Select, Static, Tree

from servonaut.screens.settings.registry import PANELS

from . import _harness, _snapshot

Scenario = Callable[[Any], Awaitable[None]]

sizes = pytest.mark.parametrize("size", list(_harness.SIZES))

# Typed into the command palette; it matches a single command.
_PALETTE_QUERY = "settings"


def _run(scenario: Scenario) -> Callable[[Any], Awaitable[None]]:
    """Wrap *scenario*: start from a loaded fleet, finish with steady cursors."""

    async def run_before(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        await scenario(pilot)
        await pilot.pause()
        _harness.freeze_cursors(pilot.app)

    return run_before


def _capture(
    screen_snapshot: Any, size: str, scenario: Scenario, *, demo: bool = False,
    check: _snapshot.Check | None = None,
) -> None:
    screen_snapshot(_harness.SnapshotApp(demo=demo), _harness.SIZES[size], _run(scenario), check=check)


async def _navigate(pilot: Any, nav_id: str, screen: str) -> Any:
    """Press a sidebar entry, as a click on it would, and wait for *screen*."""
    pilot.app.screen.query_one(f"#{nav_id}", Button).press()
    return await _harness.wait_for_screen(pilot, screen)


async def _open_focus_server(pilot: Any, key: str, screen: str) -> Any:
    """Select the seeded server in the fleet table and press *key*."""
    return await _open_server(pilot, _harness.FOCUS_SERVER["name"], key, screen)


async def _open_server(pilot: Any, name: str, key: str, screen: str) -> Any:
    """Select the server called *name* in the fleet table and press *key*."""
    await _harness.select_fleet_row(pilot, name)
    await pilot.press(key)
    return await _harness.wait_for_screen(pilot, screen)


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


async def _fleet(pilot: Any) -> None:
    del pilot


async def _fleet_selected_stopped(pilot: Any) -> None:
    """A stopped server selected: the inspector shows its state and address."""
    await _harness.select_fleet_row(pilot, "db-1")


async def _fleet_memory_banner(pilot: Any) -> None:
    """No server has memory yet: the fleet shows its one-line memory hint."""
    app = pilot.app
    app.memory_service.list_all = lambda: []
    app.screen._sync_memory_banner()
    banner = app.screen.query_one("#memory_discover_banner")
    await _harness.wait_until(pilot, lambda: banner.display, "the memory hint")


async def _fleet_search(pilot: Any) -> None:
    await pilot.press("slash", *"web")
    table = pilot.app.screen.query_one("InstanceTable")
    await _harness.wait_until(pilot, lambda: table.row_count == 1, "the filtered fleet")


def _server_actions_of(name: str) -> Scenario:
    async def scenario(pilot: Any) -> None:
        screen = await _open_server(pilot, name, "o", "ServerActionsScreen")
        # The screen focuses its first action as it opens, which may or may not
        # scroll the action rail past its first heading, depending on timing.
        # Start from the top of the rail, as the screen is laid out.
        screen.query_one("#action_buttons").scroll_home(animate=False, immediate=True)

    return scenario


_server_actions = _server_actions_of(_harness.FOCUS_SERVER["name"])


async def _memory(pilot: Any) -> None:
    screen = await _open_focus_server(pilot, "m", "MemoryScreen")
    table = screen.query_one("#memory-table", DataTable)
    await _harness.wait_until(pilot, lambda: table.row_count > 0, "the memory table")


async def _memory_empty(pilot: Any) -> None:
    """A server with no memory yet: the probe button above the empty panels."""
    screen = await _open_server(pilot, "web-1", "m", "MemoryScreen")
    probe = screen.query_one("#btn_empty_probe", Button)
    await _harness.wait_until(
        pilot, lambda: probe.region.height > 0 and screen.focused is probe, "the probe button",
    )


async def _memory_authored(pilot: Any) -> None:
    """The notes and agent findings panels, scrolled into view."""
    _harness.seed_authored(pilot.app.memory_service)
    screen = await _open_focus_server(pilot, "m", "MemoryScreen")
    findings = screen.query_one("#memory-findings-table", DataTable)
    await _harness.wait_until(pilot, lambda: findings.row_count == 2, "the findings")
    container = screen.query_one("#memory-container")
    container.scroll_to_widget(screen.query_one("#memory-authored"), animate=False, top=True)
    await _harness.wait_until(pilot, lambda: container.scroll_y > 0, "the panels in view")
    findings.focus(scroll_visible=False)


def _settings(panel_id: str) -> Scenario:
    async def scenario(pilot: Any) -> None:
        pilot.app.open_settings_screen(panel_id)
        screen = await _harness.wait_for_screen(pilot, "SettingsScreen")
        await _harness.wait_until(
            pilot,
            lambda: screen.query_one(f"#panel_{panel_id}").display,
            f"the {panel_id} settings panel",
        )

    return scenario


async def _power_prompt(pilot: Any) -> None:
    screen = await _navigate(pilot, "nav_aws_manage", "AWSManagerScreen")
    table = screen.query_one("#aws_mgr_table", DataTable)
    await _harness.wait_until(
        pilot, lambda: table.row_count == len(_harness.AWS_ROWS), "the EC2 table"
    )
    table.focus()
    table.move_cursor(row=0)  # app-1, running
    await pilot.pause()
    await pilot.press("t")
    await _harness.wait_for_screen(pilot, "PowerActionConfirmModal")


def _manager_of(nav_id: str, screen_name: str, table_id: str, rows: int, row: int) -> Scenario:
    """A provider manager with the *row*-th server selected."""

    async def scenario(pilot: Any) -> None:
        screen = await _navigate(pilot, nav_id, screen_name)
        table = screen.query_one(f"#{table_id}", DataTable)
        await _harness.wait_until(pilot, lambda: table.row_count == rows, "the server table")
        table.move_cursor(row=row)
        await pilot.pause()

    return scenario


async def _dialog_over_fleet(pilot: Any) -> None:
    from servonaut.screens.confirm_action import ConfirmActionScreen

    await _harness.select_fleet_row(pilot, "web-1")
    pilot.app.push_screen(
        ConfirmActionScreen(
            title="Reinstall server",
            description="Reinstall [bold]web-1[/bold] from its base image?",
            consequences=["Every file on the server is erased"],
            confirm_text="web-1",
            action_label="Reinstall",
        )
    )
    await _harness.wait_for_screen(pilot, "ConfirmActionScreen")


async def _help(pilot: Any) -> None:
    # From the fleet table: in the search box, "?" is typed as text.
    await _harness.select_fleet_row(pilot, _harness.FOCUS_SERVER["name"])
    await pilot.press("question_mark")
    await _harness.wait_for_screen(pilot, "HelpScreen")


async def _command_palette(pilot: Any) -> None:
    from textual.command import CommandList, CommandPalette

    await pilot.press("ctrl+p")
    screen = await _harness.wait_for_screen(pilot, "CommandPalette")
    await pilot.press(*_PALETTE_QUERY)
    commands = screen.query_one(CommandList)

    def search_finished() -> bool:
        searching = any(
            worker.group == CommandPalette._GATHER_COMMANDS_GROUP and not worker.is_finished
            for worker in pilot.app.workers
        )
        return not searching and commands.option_count > 0

    await _harness.wait_until(pilot, search_finished, "the command palette search")


async def _custom_servers(pilot: Any) -> None:
    await _navigate(pilot, "nav_custom_servers", "CustomServersScreen")


async def _ip_ban(pilot: Any) -> None:
    await _navigate(pilot, "nav_ip_ban", "IPBanScreen")


async def _ip_ban_configured(pilot: Any) -> None:
    from servonaut.config.schema import IPBanConfig

    pilot.app.config_manager.get().ip_ban_configs.append(
        IPBanConfig(name="edge-waf", method="waf", region="us-east-1")
    )
    await _navigate(pilot, "nav_ip_ban", "IPBanScreen")


async def _cloudtrail(pilot: Any) -> None:
    await _navigate(pilot, "nav_cloudtrail", "CloudTrailBrowserScreen")


async def _cloudwatch(pilot: Any) -> None:
    await _navigate(pilot, "nav_cloudwatch", "CloudWatchBrowserScreen")


async def _cloudwatch_top_ips(pilot: Any) -> None:
    app = pilot.app

    async def log_groups(prefix: str = "", region: str = "") -> list:
        del prefix, region
        return [{"name": _harness.CLOUDWATCH_GROUP}]

    async def log_events(**_kwargs: Any) -> list:
        return _harness.cloudwatch_events()

    app.cloudwatch_service.list_log_groups = log_groups
    app.cloudwatch_service.get_log_events = log_events
    screen = await _navigate(pilot, "nav_cloudwatch", "CloudWatchBrowserScreen")
    screen.query_one("#cw_select_region", Select).value = _harness.CLOUDWATCH_REGION
    groups = screen.query_one("#cw_select_log_group", Select)
    await _harness.wait_until(
        pilot, lambda: groups.prompt == "Select log group", "the log group list"
    )
    groups.value = _harness.CLOUDWATCH_GROUP
    await pilot.pause()
    screen.action_fetch()
    ips = screen.query_one("#cloudwatch_ips_table", DataTable)
    await _harness.wait_until(pilot, lambda: ips.row_count > 0, "the Top IPs table")
    ips.focus()
    app.clear_notifications()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@sizes
def test_fleet_table(screen_snapshot, size: str) -> None:
    """The fleet table with AWS, custom, OVH and Hetzner servers."""
    _capture(screen_snapshot, size, _fleet)


@sizes
def test_fleet_selected_stopped_server(screen_snapshot, size: str) -> None:
    """The fleet with a stopped server selected; the inspector follows the cursor."""
    _capture(screen_snapshot, size, _fleet_selected_stopped)


@sizes
def test_fleet_memory_banner(screen_snapshot, size: str) -> None:
    """The memory hint takes one row, so the fleet keeps its rows."""
    _capture(screen_snapshot, size, _fleet_memory_banner)


@sizes
def test_fleet_search(screen_snapshot, size: str) -> None:
    """The fleet filtered from the search box; the footer keeps the shortcuts, greyed."""
    _capture(screen_snapshot, size, _fleet_search)


@sizes
def test_fleet_table_demo_mode(screen_snapshot, size: str) -> None:
    """The same fleet with demo mode on: every identifier is a stand-in."""
    _capture(screen_snapshot, size, _fleet, demo=True)


def _capture_multi_account(
    screen_snapshot: Any, size: str, scenario: Scenario, *, demo: bool = False,
) -> None:
    async def run_before(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot, rows=_harness.MULTI_ACCOUNT_FLEET_SIZE)
        await scenario(pilot)
        await pilot.pause()
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(
        _harness.MultiAccountSnapshotApp(demo=demo), _harness.SIZES[size], run_before,
    )


@sizes
def test_fleet_table_two_hetzner_projects(screen_snapshot, size: str) -> None:
    """A provider with two accounts lists its servers as account/name."""
    _capture_multi_account(screen_snapshot, size, _fleet)


@sizes
def test_fleet_table_two_hetzner_projects_demo_mode(screen_snapshot, size: str) -> None:
    """Demo mode also stands in for the account label."""
    _capture_multi_account(screen_snapshot, size, _fleet, demo=True)


@sizes
def test_server_actions(screen_snapshot, size: str) -> None:
    """The actions screen of an AWS server with cached memory."""
    _capture(screen_snapshot, size, _server_actions)


@sizes
def test_server_actions_custom_server(screen_snapshot, size: str) -> None:
    """The actions screen of a custom server with no memory yet."""
    _capture(screen_snapshot, size, _server_actions_of(_harness.CUSTOM_SERVERS[0].name))


@sizes
def test_server_actions_ovh(screen_snapshot, size: str) -> None:
    """The actions screen of an OVH VPS, with its extra maintenance actions."""
    _capture(screen_snapshot, size, _server_actions_of(_harness.OVH_ROWS[0]["name"]))


@sizes
def test_settings_general(screen_snapshot, size: str) -> None:
    """Settings, General panel."""
    _capture(screen_snapshot, size, _settings("general"))


@sizes
def test_settings_hetzner(screen_snapshot, size: str) -> None:
    """Settings, Hetzner Cloud panel."""
    _capture(screen_snapshot, size, _settings("hetzner"))


# The other Settings panels, at the narrow size, where each label sits above
# its field. Left out: panels whose content depends on the machine running
# the tests (whether the Bitwarden CLI or the voice packages are installed,
# or how Servonaut itself was installed — Updates is covered with pinned
# install states in test_settings_updates.py).
_MACHINE_DEPENDENT_PANELS = {"bw_ssh", "voice", "updates"}
_NARROW_PANELS = [
    spec.id
    for spec in PANELS
    # Google Cloud has its own file: what it shows depends on an optional library.
    if spec.id not in {"general", "hetzner", "gcp"} | _MACHINE_DEPENDENT_PANELS
]


@pytest.mark.parametrize("panel_id", _NARROW_PANELS)
def test_settings_panel_narrow(screen_snapshot, panel_id: str) -> None:
    """A Settings panel on the narrow terminal."""
    _capture(screen_snapshot, "100x30", _settings(panel_id))


@sizes
def test_server_memory(screen_snapshot, size: str) -> None:
    """The memory screen of a server with four cached modules."""
    _capture(screen_snapshot, size, _memory)


@sizes
def test_server_memory_empty(screen_snapshot, size: str) -> None:
    """The memory screen of a server never probed: the probe button is visible."""
    _capture(screen_snapshot, size, _memory_empty)


@sizes
def test_server_memory_notes_and_findings(screen_snapshot, size: str) -> None:
    """The memory screen's notes and agent findings (one superseded, hidden)."""
    _capture(screen_snapshot, size, _memory_authored)


@sizes
def test_power_action_prompt(screen_snapshot, size: str) -> None:
    """The yes/no question before stopping an EC2 instance."""
    _capture(screen_snapshot, size, _power_prompt)


@sizes
def test_dialog_over_fleet(screen_snapshot, size: str) -> None:
    """A confirmation dialog dims the fleet table behind it instead of hiding it."""
    _capture(screen_snapshot, size, _dialog_over_fleet)


@sizes
def test_help(screen_snapshot, size: str) -> None:
    """The keyboard help screen."""
    def check(pilot: Any) -> None:
        tree = pilot.app.screen.query_one("#help_topics Tree", Tree)
        assert tree.max_scroll_x == 0, "the topic list scrolls sideways"

    _capture(screen_snapshot, size, _help, check=check)


@sizes
def test_command_palette(screen_snapshot, size: str) -> None:
    """The command palette, filtered by a query."""
    _capture(screen_snapshot, size, _command_palette)


@sizes
def test_custom_servers(screen_snapshot, size: str) -> None:
    """The custom servers screen with one server."""
    _capture(screen_snapshot, size, _custom_servers)


@sizes
def test_ip_ban(screen_snapshot, size: str) -> None:
    """The IP ban manager with nothing configured: a hint points to Settings."""
    def check(pilot: Any) -> None:
        hint = pilot.app.screen.query_one("#ip_ban_empty_hint", Static)
        assert "Settings → IP ban" in hint.visual.plain

    _capture(screen_snapshot, size, _ip_ban, check=check if size == "100x30" else None)


def test_ip_ban_configured(screen_snapshot) -> None:
    """The IP ban manager once a ban method exists: no hint."""
    _capture(screen_snapshot, "100x30", _ip_ban_configured)


@sizes
def test_cloudtrail_empty(screen_snapshot, size: str) -> None:
    """The CloudTrail browser before a fetch: every filter reads on one line."""
    _capture(screen_snapshot, size, _cloudtrail)


@sizes
def test_cloudwatch_empty(screen_snapshot, size: str) -> None:
    """The CloudWatch browser before a log group is chosen."""
    _capture(screen_snapshot, size, _cloudwatch)


@sizes
def test_cloudwatch_top_ips(screen_snapshot, size: str) -> None:
    """The CloudWatch browser after fetching WAF logs, Top IPs focused."""
    _capture(screen_snapshot, size, _cloudwatch_top_ips)


@sizes
def test_manager_aws(screen_snapshot, size: str) -> None:
    """The EC2 manager with a stopped instance selected: Start is the live action."""
    _capture(screen_snapshot, size, _manager_of(
        "nav_aws_manage", "AWSManagerScreen", "aws_mgr_table", len(_harness.AWS_ROWS), 1,
    ))


@sizes
def test_manager_ovh(screen_snapshot, size: str) -> None:
    """The OVH manager with a running VPS selected (a VPS cannot be deleted here)."""
    _capture(screen_snapshot, size, _manager_of(
        "nav_ovh_manage", "OVHManagerScreen", "ovh_mgr_table", len(_harness.OVH_ROWS), 0,
    ))


@sizes
def test_manager_hetzner(screen_snapshot, size: str) -> None:
    """The Hetzner manager with a running server selected."""
    _capture(screen_snapshot, size, _manager_of(
        "nav_hetzner_manage", "HetznerManagerScreen", "hetzner_mgr_table", len(_harness.HETZNER_ROWS), 0,
    ))


# ---------------------------------------------------------------------------
# Files and Console
# ---------------------------------------------------------------------------
#
# Both screens are drawn by the real app and stylesheet. Only what would reach
# a server is replaced: the shared connection pool, the transfer manager, the
# remote file operations and the Console's stream controller. Every number and
# date on screen is fixed here: file times are set with os.utime and read in
# UTC (see _pin_time_zone), and progress, speed and durations are plain values.

_SHOWN_SERVER = "web-1"
_LOCAL_FILES = (
    # (name, size in bytes, modified as 'YYYY-MM-DD HH:MM' UTC)
    ("report.txt", 1536, "2026-02-26 14:05"),
    ("data.bin", 2_411_724, "2026-02-27 08:30"),
    ("archive.tar.gz", 52_428_800, "2026-02-20 17:45"),
)
_LOCAL_FOLDER_TIME = "2026-02-18 11:00"


def _epoch(text: str) -> float:
    """Seconds since the epoch of *text* read as UTC."""
    import calendar
    import time

    return float(calendar.timegm(time.strptime(text, "%Y-%m-%d %H:%M")))


def _remote_tree() -> dict:
    from tests.test_files_screen import remote_entry

    def folder(name: str) -> dict:
        return dict(remote_entry(name, "directory"), permissions="drwxr-xr-x")

    return {
        "/srv": [
            remote_entry("app.log", size="2097152"),
            remote_entry("notes.txt", size="12288"),
            remote_entry("report.txt", size="1024"),
            folder("backups"),
            folder("site"),
        ],
        "/srv/backups": [],
        "/srv/site": [],
    }


def _fake_transfer_items() -> list:
    """One done, one running, one queued and one failed transfer."""
    from servonaut.services.transfer_queue import TransferItem

    instance = {"id": "web-1", "name": _SHOWN_SERVER}

    def item(number: int, direction: str, name: str, **fields: Any) -> TransferItem:
        upload = direction == "upload"
        return TransferItem(
            id=f"t-{number}", direction=direction, instance=instance,
            server_name=_SHOWN_SERVER,
            source=f"~/Downloads/{name}" if upload else f"/srv/{name}",
            destination_dir="/srv" if upload else "~/Downloads", name=name, is_dir=False, **fields,
        )

    return [
        item(1, "upload", "notes.txt", total_bytes=12288, bytes_done=12288, state="done"),
        item(2, "download", "app.log", total_bytes=2_097_152, bytes_done=1_048_576,
             speed_bps=1_258_291.0, state="running"),
        item(3, "upload", "data.bin", total_bytes=2_411_724, state="queued"),
        item(4, "upload", "archive.tar.gz", total_bytes=52_428_800, state="failed",
             error="Permission denied", error_details="scp: /srv/archive.tar.gz: Permission denied"),
    ]


def _files_app_class() -> type:
    from tests.test_files_screen import FakeManager, FakePool

    class _Pool(FakePool):
        async def close_all(self) -> None:
            return None

    class _Manager(FakeManager):
        def __init__(self) -> None:
            super().__init__()
            self.items = _fake_transfer_items()

        async def shutdown(self) -> None:
            return None

    class FilesSnapshotApp(_harness.SnapshotApp):
        """The snapshot app with a fake pool and a manager holding fixed transfers."""

        def _init_services(self) -> None:
            super()._init_services()
            self.server_connections = _Pool()
            self.transfer_manager = _Manager()

    return FilesSnapshotApp


def _fake_remote(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fixed remote folders and a no-op folder resolver instead of SSH."""
    from types import SimpleNamespace

    from servonaut.services import remote_file_ops
    from tests import test_files_screen

    async def resolve_folder(conn: Any, path: str) -> str:
        return path.rstrip("/") or "/"

    tree = _remote_tree()

    def conn_init(self: Any, name: str = _SHOWN_SERVER) -> None:
        self.tree = tree
        self.session = SimpleNamespace(instance={"id": f"id-{name}", "name": name})
        self.listing = SimpleNamespace(list_async=self._list)

    monkeypatch.setattr(remote_file_ops, "resolve_folder", resolve_folder)
    monkeypatch.setattr(test_files_screen.FakeConn, "__init__", conn_init)


def _make_local_files(home: Any) -> None:
    """Create ~/Downloads with fixed files and modification times."""
    import os

    downloads = home / "Downloads"
    (downloads / "photos").mkdir(parents=True)
    for name, size, stamp in _LOCAL_FILES:
        path = downloads / name
        path.write_bytes(b"x" * size)
        os.utime(path, (_epoch(stamp), _epoch(stamp)))
    folder = _epoch(_LOCAL_FOLDER_TIME)
    os.utime(downloads / "photos", (folder, folder))
    os.utime(downloads, (folder, folder))


def _server_row(pilot: Any) -> dict:
    return next(row for row in pilot.app.instances if row.get("name") == _SHOWN_SERVER)


def _pin_time_zone(monkeypatch: pytest.MonkeyPatch) -> None:
    """Show every 'Modified' time in UTC, whatever the machine's zone is."""
    import time

    monkeypatch.setenv("TZ", "UTC")
    time.tzset()


async def _open_files(pilot: Any) -> Any:
    from servonaut.screens.files import FilesScreen

    screen = FilesScreen(_server_row(pilot), remote_path="/srv")
    await pilot.app.push_screen(screen)
    await _harness.wait_for_screen(pilot, "FilesScreen")
    local, remote = screen._pane("local"), screen._pane("remote")
    await _harness.wait_until(
        pilot, lambda: screen._ends["remote"].conn is not None and local.entries and remote.entries,
        "both Files panes",
    )
    await pilot.pause()
    return screen


def _mark_local(screen: Any, *names: str) -> None:
    from servonaut.widgets.file_pane import FilePane

    pane = screen._pane("local")
    pane.marked = {e["path"] for e in pane.entries if e["name"] in names}
    pane.post_message(FilePane.Changed(pane))
    pane.start_listing(pane.path, keep_cursor=True)


def _capture_files(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, home: Any, size: str, after: Scenario,
) -> None:
    """Files open for web-1 with one marked local file; *after* adds a dialog."""
    _pin_time_zone(monkeypatch)
    _fake_remote(monkeypatch)
    _make_local_files(home)

    async def scenario(pilot: Any) -> None:
        screen = await _open_files(pilot)
        _mark_local(screen, "report.txt")
        await pilot.pause()
        await after(pilot)

    screen_snapshot(_files_app_class()(), _harness.SIZES[size], _run(scenario))


async def _nothing(pilot: Any) -> None:
    del pilot


@sizes
def test_files_screen(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, empty_home: Any, size: str,
) -> None:
    """Files for web-1: both panes, one marked file, a queue in all four states."""
    _capture_files(screen_snapshot, monkeypatch, empty_home, size, _nothing)


@sizes
def test_files_copy_conflict(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, empty_home: Any, size: str,
) -> None:
    """The compare dialog: two files exist on the server, one is new."""
    from servonaut.screens.files_dialogs import CompareRow, CopyConflictModal

    async def after(pilot: Any) -> None:
        rows = [
            CompareRow("report.txt", "1.5 KB · 2026-02-26 14:05", "1.0 KB · 2026-02-20 09:00", "here"),
            CompareRow("data.bin", "2.3 MB · 2026-02-27 08:30", "2.3 MB · 2026-02-28 10:15", "there"),
        ]
        modal = CopyConflictModal(f"Copy 3 items to {_SHOWN_SERVER}?", rows, ["archive.tar.gz"])
        await pilot.app.push_screen(modal)
        await _harness.wait_for_screen(pilot, "CopyConflictModal")

    _capture_files(screen_snapshot, monkeypatch, empty_home, size, after)


@sizes
def test_files_delete_confirm(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, empty_home: Any, size: str,
) -> None:
    """The delete dialog: one folder and one file on the server, Cancel focused."""
    from servonaut.screens.files_dialogs import DeleteConfirmModal, DeleteRow

    async def after(pilot: Any) -> None:
        rows = [
            DeleteRow("/srv/backups", "folder · 41 files · 212.0 MB"),
            DeleteRow("/srv/notes.txt", "12.0 KB"),
        ]
        await pilot.app.push_screen(DeleteConfirmModal(rows, _SHOWN_SERVER))
        await _harness.wait_for_screen(pilot, "DeleteConfirmModal")

    _capture_files(screen_snapshot, monkeypatch, empty_home, size, after)


@sizes
def test_files_name_prompt(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, empty_home: Any, size: str,
) -> None:
    """The rename prompt, showing the full resulting path."""
    from servonaut.screens.files_dialogs import NameInputModal

    async def after(pilot: Any) -> None:
        modal = NameInputModal("Rename", initial="notes-2026.txt", parent="/srv")
        await pilot.app.push_screen(modal)
        await _harness.wait_for_screen(pilot, "NameInputModal")

    _capture_files(screen_snapshot, monkeypatch, empty_home, size, after)


# --- Console ---------------------------------------------------------------

_SYSLOG = [
    "Mar  2 09:29:41 web-1 CRON[2210]: (root) CMD (run-parts /etc/cron.hourly)",
    "Mar  2 09:29:58 web-1 systemd[1]: Started Daily apt download activities.",
    "Mar  2 09:30:00 web-1 systemd[1]: Reached target Timer Units.",
]
_AUTH_LOG = ["Mar  2 09:28:12 web-1 sshd[411]: Accepted publickey for deploy"]
_APP_LOG = [
    "2026-03-02 09:29:01 INFO  request served in 12 ms",
    "2026-03-02 09:29:07 ERROR upstream timed out after 30 s",
    "2026-03-02 09:29:15 INFO  request served in 9 ms",
    "2026-03-02 09:29:44 error: cache miss storm on /api/items",
    "2026-03-02 09:30:00 INFO  request served in 14 ms",
]
_LOG_PATHS = ("/var/log/syslog", "/var/log/auth.log", "/var/log/app.log")


def _console_script(command: str) -> dict:
    """What the fake stream prints for the remote command *command*."""
    if "pwd" in command:
        return {"lines": ["/srv/app"]}
    if "uptime" in command:
        return {"lines": [" 09:30:00 up 3 days,  2:11,  1 user,  load average: 0.10, 0.08, 0.05"]}
    if "cat missing.txt" in command:
        return {"returncode": 1, "stderr": "cat: missing.txt: No such file or directory"}
    for path, lines in zip(_LOG_PATHS, (_SYSLOG, _AUTH_LOG, _APP_LOG)):
        if path in command:
            return {"ended": False, "lines": lines}
    if "ls" in command:
        return {"lines": ["current  releases  shared"]}
    return {}


async def _open_console_screen(pilot: Any) -> tuple:
    """Console for web-1 on a fake stream factory; returns (screen, factory)."""
    from servonaut.screens.console import ConsoleScreen
    from tests.test_console_screen import Factory, FakeHistory, FakeLogs

    app = pilot.app
    app.log_viewer_service = FakeLogs()
    app.command_history = FakeHistory()
    app.vault_command_service = None
    app.vault_lease_cache = None
    app.bw_ssh_keys = None
    factory = Factory(_console_script)
    screen = ConsoleScreen(_server_row(pilot), stream_factory=factory)
    await app.push_screen(screen)
    await _harness.wait_for_screen(pilot, "ConsoleScreen")
    await _harness.wait_until(pilot, lambda: screen.query("#console_input"), "the command input")
    return screen, factory


async def _run_command(pilot: Any, screen: Any, command: str, lines_before: int) -> None:
    """Type *command*, press Enter and wait until its output has been written."""
    from textual.widgets import Input

    from servonaut.screens.console import RUN_TAB_ID

    run = screen._panes[RUN_TAB_ID]
    field = screen.query_one("#console_input", Input)
    field.focus()
    field.value = command
    await pilot.press("enter")
    await _harness.wait_until(
        pilot, lambda: len(run.lines) > lines_before and not screen._run_busy,
        f"the output of {command!r}",
    )


async def _console_run(pilot: Any) -> None:
    from servonaut.screens.console import RUN_TAB_ID

    screen, _factory = await _open_console_screen(pilot)
    run = screen._panes[RUN_TAB_ID]
    for command in ("uptime", "cd /srv/app", "ls", "cat missing.txt"):
        await _run_command(pilot, screen, command, len(run.lines))
    await pilot.pause()


@sizes
def test_console_run(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, empty_home: Any, size: str,
) -> None:
    """The Run tab after four commands, with exit lines and a changed folder."""
    del empty_home
    _pin_time_zone(monkeypatch)
    _capture(screen_snapshot, size, _console_run)


async def _console_log_tab_filtered(pilot: Any) -> None:
    screen, factory = await _open_console_screen(pilot)
    panes = []
    for path in _LOG_PATHS:
        screen.apply_request(follow_path=path)
        await _harness.wait_until(
            pilot,
            lambda: path in screen._follow_tabs
            and screen._active_tab_id() == screen._follow_tabs[path],
            f"the tab of {path}",
        )
        pane = screen._panes[screen._follow_tabs[path]]
        await _harness.wait_until(pilot, lambda: bool(pane.lines), f"the lines of {path}")
        panes.append(pane)
    syslog, auth, app_log = panes
    # The syslog tab is paused; the auth tab gets new lines in the background.
    syslog.toggle_pause()
    factory.created[1].push(*[f"Mar  2 09:30:0{i} web-1 sshd[420]: session {i}" for i in range(7)])
    await _harness.wait_until(pilot, lambda: auth.unread == 7, "the badge of the auth tab")
    await _harness.wait_until(pilot, lambda: syslog.paused, "the paused syslog tab")
    # Drive the filter bar's own widgets, as typing and clicking would.
    from textual.widgets import Checkbox, Input

    app_log.open_filter()
    app_log.query_one(".console-filter-input", Input).value = "error"
    app_log.query_one(".console-filter-only", Checkbox).value = True
    await _harness.wait_until(
        pilot, lambda: app_log.visible_text().count("\n") == 1, "the filtered lines",
    )
    await pilot.pause()


@sizes
def test_console_log_tab_filtered(
    screen_snapshot: Any, monkeypatch: pytest.MonkeyPatch, empty_home: Any, size: str,
) -> None:
    """A filtered log tab ('only matching lines'), a tab with a badge and a paused tab."""
    del empty_home
    _pin_time_zone(monkeypatch)
    _capture(screen_snapshot, size, _console_log_tab_filtered)
