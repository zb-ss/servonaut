"""The server page's actions: fixed names, one definition for the key and the button."""

from __future__ import annotations

import ast
import inspect
import re
from contextlib import asynccontextmanager
from typing import Any

import pytest
from textual.widgets import Button, Input

from servonaut.providers import descriptor_for
from servonaut.providers.descriptors import ProviderDescriptor
from servonaut.screens._power_adapter import (
    _ACTION_LABELS, POWER_ACTIONS, ContractPowerAdapter, EC2PowerAdapter, HetznerPowerAdapter,
)
from servonaut.screens._server_page_actions import (
    KEY_ORDER, POWER_NAMES, SERVER_ACTIONS, SERVER_BLOCKS, ServerState, action_of_button,
    available_actions, provider_card, server_action, server_bindings,
)
from servonaut.screens.server_actions import ServerActionsScreen
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.widgets.action_button import ActionButton, label_words
from tests._async_bounds import wait_until
from tests.contract_fakes import CAPABILITIES, fake_provider, record, use_private_caches
from tests.test_workflow_navigation_bridges import _make_cloud_host

pytestmark = pytest.mark.usefixtures("navigation_open")

AWS = {
    "id": "i-1", "name": "web-1", "type": "t3.micro", "state": "running", "region": "us-east-1",
    "public_ip": "1.1.1.1", "private_ip": "10.0.0.5", "key_name": "ops",
}
STOPPED = {**AWS, "state": "stopped"}
TERMINATED = {**AWS, "state": "terminated"}
HETZNER = {
    "id": "101", "name": "hz-1", "type": "cx22", "state": "running", "region": "fsn1",
    "public_ip": "9.9.9.9", "is_hetzner": True, "provider": "hetzner",
}
OVH = {
    "id": "proj-1/inst-1", "name": "ovh-1", "type": "d2-2", "state": "running", "region": "GRA7",
    "public_ip": "8.8.8.8", "is_ovh": True, "provider_type": "cloud", "provider": "OVH",
}
BY_HAND = {
    "id": "custom-1", "name": "hand-1", "is_custom": True, "provider": "custom", "state": "unknown",
    "public_ip": "9.9.9.9", "port": 22, "username": "root",
}
SHARED = {
    "id": "5", "name": "app-1", "is_shared": True, "team_name": "Ops", "team_slug": "ops",
    "provider": "Team Ops", "state": "shared", "public_ip": "9.9.9.9",
}
ROWS = {
    "aws": AWS, "stopped": STOPPED, "terminated": TERMINATED, "hetzner": HETZNER, "ovh": OVH,
    "by_hand": BY_HAND, "shared": SHARED,
}

# The actions every server has.
EVERYWHERE = {
    "go_back", "open_files", "open_console", "connect_ssh", "copy_summary", "set_bitwarden_key",
    "verify_ssh", "toggle_monitoring", "refresh_stats", "open_memory", "open_findings", "follow_log",
    "open_ai_analysis", "open_keyword_scan", "scan_database", "ban_ip", "show_help",
}
OWN = {"copy_id", "bind_vault_key", "set_local_key"}
POWER = {"start_server", "stop_server", "reboot_server"}
OVH_ONLY = {"resize_server", "open_snapshots", "open_firewall", "reinstall_server"}


def test_the_names_are_fixed() -> None:
    """A name stands for one action for good: add names here, never rename or reuse one."""
    assert [action.id for action in SERVER_ACTIONS] == [
        "go_back", "open_files", "open_console", "connect_ssh",
        "copy_id", "copy_summary", "edit_server", "share_with_team",
        "bind_vault_key", "set_bitwarden_key", "set_local_key", "verify_ssh",
        "toggle_monitoring", "refresh_stats", "open_memory", "open_findings",
        "follow_log", "open_ai_analysis", "open_keyword_scan", "scan_database", "ban_ip",
        "start_server", "stop_server", "reboot_server", "create_snapshot", "resize_server",
        "open_snapshots", "open_firewall", "reinstall_server", "show_help",
    ]
    assert all(re.fullmatch(r"[a-z][a-z0-9_]*", action.id) for action in SERVER_ACTIONS)


# The page's actions written out, so that a change of the table is noticed here:
# the button, the method, the words, the short words, the key on the button, the colour.
_ACTIONS = {
    "go_back": ("btn_back", "back", "← Fleet", "← Fleet", "esc", "default"),
    "open_files": ("btn_files", "action_1", "Files", "", "b", "default"),
    "open_console": ("btn_console", "action_2", "Console", "", "c", "default"),
    "connect_ssh": ("btn_ssh", "action_3", "SSH connect", "", "s", "primary"),
    "copy_id": ("btn_copy_id", "copy_instance_id", "Copy instance ID", "Copy ID", "i", "default"),
    "copy_summary": ("btn_copy_summary", "copy_summary", "Copy summary", "Summary", "y", "default"),
    "edit_server": ("btn_edit_server_details", "edit_custom_server", "Edit server…", "Edit", "e", "default"),
    "share_with_team": ("btn_share_team", "share_with_team", "Share with team", "Share", "S", "default"),
    "bind_vault_key": ("btn_use_vault_key", "use_vault_key", "Use vault key", "Vault key", "u", "default"),
    "set_bitwarden_key": ("btn_manage_ssh_ref", "manage_ssh_ref", "Bitwarden key", "BW key", "r", "default"),
    "set_local_key": ("btn_local_key", "local_key", "Local key…", "Local", "L", "default"),
    "verify_ssh": ("btn_verify_ssh", "verify_ssh", "Verify SSH", "Verify", "v", "default"),
    "toggle_monitoring": ("btn_live", "toggle_live", "Start monitoring", "", "w", "default"),
    "refresh_stats": ("btn_live_refresh", "refresh_live", "Refresh", "", "", "default"),
    "open_memory": ("btn_memory", "open_memory", "Open memory", "Memory", "m", "default"),
    "open_findings": ("btn_findings", "open_findings", "Findings", "", "f", "default"),
    "follow_log": ("btn_logs", "action_6", "Follow log", "Logs", "l", "default"),
    "open_ai_analysis": ("btn_ai_analysis", "action_7", "AI log analysis", "AI analysis", "7", "default"),
    "open_keyword_scan": ("btn_scan", "action_5", "Keyword scan", "Scan", "5", "default"),
    "scan_database": ("btn_db_creds", "scan_db_creds", "Scan DB", "", "d", "default"),
    "ban_ip": ("btn_ban_ip", "action_8", "Ban IP…", "", "8", "error"),
    "start_server": ("btn_power_start", "start_server", "Start", "", "g", "primary"),
    "stop_server": ("btn_power_stop", "stop_server", "Stop", "", "x", "warning"),
    "reboot_server": ("btn_power_reboot", "reboot_server", "Reboot", "", "X", "default"),
    "create_snapshot": ("btn_hetzner_snapshot_create", "create_snapshot", "Create snapshot", "", "", "default"),
    "resize_server": ("btn_ovh_resize", "resize_server", "Resize / upgrade", "Resize", "z", "default"),
    "open_snapshots": ("btn_ovh_snapshots", "open_snapshots", "Snapshots", "", "n", "default"),
    "open_firewall": ("btn_ovh_firewall", "open_firewall", "Firewall", "", "F", "default"),
    "reinstall_server": ("btn_ovh_reinstall", "reinstall_server", "Reinstall OS", "", "I", "error"),
}
# How the tooltip of each button starts; Start, Stop and Reboot take theirs from the state.
_TOOLTIPS = {
    "go_back": "Return to the instance",
    "open_files": "Browse this computer and",
    "open_console": "Run commands and follow",
    "connect_ssh": "Open a full SSH",
    "copy_id": "Copy this server's instance",
    "copy_summary": "Copy the identity and",
    "edit_server": "Edit this custom server's",
    "share_with_team": "Share this server with",
    "bind_vault_key": "Bind a verified native-vault",
    "set_bitwarden_key": "Choose, edit, or remove",
    "set_local_key": "Set or inspect the",
    "verify_ssh": "Run a local SSH",
    "toggle_monitoring": "Start or stop live",
    "refresh_stats": "Take one CPU, memory,",
    "open_memory": "Build / view the",
    "open_findings": "Open this server's findings",
    "follow_log": "Follow a log file",
    "open_ai_analysis": "Analyze log text with",
    "open_keyword_scan": "View keyword scan results",
    "scan_database": "Scan this server for",
    "ban_ip": "Ban or unban an",
    "create_snapshot": "Create a billed snapshot",
    "resize_server": "Change the VPS model",
    "open_snapshots": "Create, restore, or delete",
    "open_firewall": "Manage VPS firewall rules.",
    "reinstall_server": "Reinstall this OVH server",
}
# Every shortcut, in the order of the footer and the key help: what it runs and its words there.
_SHORTCUTS = [
    ("s", "action_3", "SSH"),
    ("c", "action_2", "Console"),
    ("b", "action_1", "Files"),
    ("t", "action_1", "Files"),
    ("1", "action_1", "Files"),
    ("2", "action_2", "Console"),
    ("3", "action_3", "SSH"),
    ("4", "action_1", "Files"),
    ("5", "action_5", "Keyword scan"),
    ("6", "action_6", "Logs"),
    ("7", "action_7", "AI analysis"),
    ("8", "action_8", "Ban IP"),
    ("a", "action_7", "AI analysis"),
    ("k", "manage_ssh_ref", "Bitwarden key"),
    ("e", "edit_custom_server", "Edit server"),
    ("S", "share_with_team", "Share with team"),
    ("m", "open_memory", "Memory"),
    ("d", "scan_db_creds", "Scan DB"),
    ("f", "open_findings", "Findings"),
    ("l", "action_6", "Logs"),
    ("w", "toggle_live", "Monitoring"),
    ("W", "toggle_live", "Monitoring"),
    ("R", "refresh_live", "Refresh stats"),
    ("r", "manage_ssh_ref", "Bitwarden key"),
    ("v", "verify_ssh", "Verify SSH"),
    ("u", "use_vault_key", "Vault key"),
    ("question_mark", "app.show_help", "All keys"),
    ("9", "back", "Back"),
    ("escape", "back", "Back"),
    ("z", "press_button('btn_ovh_resize')", "Resize"),
    ("n", "press_button('btn_ovh_snapshots')", "Snapshots"),
    ("F", "press_button('btn_ovh_firewall')", "Firewall"),
    ("I", "press_button('btn_ovh_reinstall')", "Reinstall OS"),
    ("g", "press_button('btn_power_start')", "Start"),
    ("x", "press_button('btn_power_stop')", "Stop"),
    ("X", "press_button('btn_power_reboot')", "Reboot"),
    ("L", "press_button('btn_local_key')", "Local key"),
    ("i", "press_button('btn_copy_id')", "Copy ID"),
    ("y", "press_button('btn_copy_summary')", "Copy summary"),
]
_BLOCKS = {
    "toolbar": ("action_buttons", [["go_back", "open_files", "open_console", "connect_ssh"]]),
    "identity": ("card_identity", [["copy_id", "copy_summary", "share_with_team"], ["edit_server"]]),
    "connection": ("card_network", [
        ["bind_vault_key", "set_bitwarden_key"], ["set_local_key", "verify_ssh"],
    ]),
    "live": ("card_live", [["toggle_monitoring", "refresh_stats"]]),
    "memory": ("card_memory", [["open_memory", "open_findings"]]),
    "diagnostics": ("sa-diagnostics", [
        ["follow_log", "open_ai_analysis", "open_keyword_scan", "scan_database", "ban_ip"],
    ]),
    "provider": ("sa-provider", [[
        "start_server", "stop_server", "reboot_server", "create_snapshot",
        "resize_server", "open_snapshots", "open_firewall", "reinstall_server",
    ]]),
}


def test_each_action_keeps_its_button_method_words_key_and_colour() -> None:
    assert {
        action.id: (
            *action.buttons, action.method, action.label, action.button_short, action.cap or "", action.role,
        )
        for action in SERVER_ACTIONS if action.id != "show_help"
    } == _ACTIONS
    for name, start in _TOOLTIPS.items():
        assert server_action(name).button_tooltip.startswith(start), name
    assert {a.id for a in SERVER_ACTIONS if not a.button_tooltip} == {*POWER_NAMES, "show_help"}


def test_each_shortcut_keeps_its_place_action_and_words() -> None:
    bindings = ServerActionsScreen.BINDINGS
    assert [(b.key, b.action, b.description) for b in bindings] == _SHORTCUTS
    assert [b.key for b in bindings if b.show] == ["s", "c", "b", "question_mark"]


def test_each_block_keeps_its_widget_and_its_actions() -> None:
    assert {
        block.name: (block.widget_id, [list(row) for row in block.rows]) for block in SERVER_BLOCKS
    } == _BLOCKS


def test_the_power_actions_are_the_adapters() -> None:
    assert tuple(POWER_NAMES.values()) == POWER_ACTIONS
    for name, op in POWER_NAMES.items():
        assert server_action(name).label == _ACTION_LABELS[op]


def test_no_key_or_button_is_used_twice() -> None:
    keys = [binding.key for action in SERVER_ACTIONS for binding in action.bindings()]
    buttons = [button for action in SERVER_ACTIONS for button in action.buttons]
    assert len(set(keys)) == len(keys) and len(set(buttons)) == len(buttons)
    assert sorted(KEY_ORDER) == sorted(keys)
    assert [binding.key for binding in server_bindings()] == list(KEY_ORDER)


def test_an_action_without_a_key_binds_none() -> None:
    assert server_action("create_snapshot").bindings() == []
    assert server_action("create_snapshot").cap is None
    assert server_action("refresh_stats").cap is None


def test_every_action_has_a_method_and_a_place() -> None:
    placed = [name for block in SERVER_BLOCKS for row in block.rows for name in row]
    assert sorted(placed) == sorted(a.id for a in SERVER_ACTIONS if a.id != "show_help")
    for action in SERVER_ACTIONS:
        if not action.method.startswith("app."):
            assert callable(getattr(ServerActionsScreen, f"action_{action.method}")), action.id
        assert action.buttons or not action.only_by_button, action.id


def test_the_files_keys_share_one_action() -> None:
    assert {b.key for b in server_action("open_files").bindings()} == {"b", "t", "1", "4"}
    assert {b.action for b in server_action("open_files").bindings()} == {"action_1"}
    assert not hasattr(ServerActionsScreen, "action_action_4")


def test_the_page_imports_its_screens_by_name() -> None:
    """A packaged build collects only the modules an import statement names."""
    from servonaut.screens import server_actions

    nodes = ast.walk(ast.parse(inspect.getsource(server_actions)))
    imported = {node.module for node in nodes if isinstance(node, ast.ImportFrom)}
    assert {
        f"servonaut.screens.ovh_{name}" for name in ("resize", "snapshots", "firewall", "reinstall")
    } <= imported
    assert "import_module" not in inspect.getsource(server_actions)


def _adapter(row: dict) -> Any:
    kind = HetznerPowerAdapter if row.get("is_hetzner") else EC2PowerAdapter
    return kind(None, descriptor_for(row))


def _state(row: dict, **fields: Any) -> ServerState:
    if "power" not in fields and not any(row.get(key) for key in ("is_ovh", "is_custom", "is_shared")):
        fields["power"] = _adapter(row)
    return ServerState(row=row, real=row, **fields)


@pytest.mark.parametrize(("name", "extra"), [
    ("aws", OWN | POWER),
    ("stopped", OWN | POWER),
    ("terminated", OWN),
    ("hetzner", OWN | POWER | {"create_snapshot"}),
    ("ovh", OWN | OVH_ONLY),
    ("by_hand", OWN | {"edit_server"}),
    ("shared", {"bind_vault_key"}),
])
def test_what_each_kind_of_server_has(name: str, extra: set) -> None:
    assert set(available_actions(_state(ROWS[name]))) == EVERYWHERE | extra


def test_every_action_is_there_for_some_server() -> None:
    found = {name for row in ROWS.values() for name in available_actions(_state(row, manageable_teams=True))}
    assert found == {action.id for action in SERVER_ACTIONS}


@pytest.mark.parametrize(("row", "enabled"), [
    (AWS, {"stop_server", "reboot_server"}),
    (STOPPED, {"start_server"}),
    ({**AWS, "state": "stopping"}, set()),
])
def test_power_is_there_but_disabled_with_a_reason(row: dict, enabled: set) -> None:
    found = available_actions(_state(row))
    assert {name for name in POWER if found[name].enabled} == enabled
    assert all(found[name].tooltip for name in POWER)


@pytest.mark.parametrize("capabilities", [CAPABILITIES, frozenset(("list",))])
def test_a_connector_has_only_the_actions_it_declares(capabilities: frozenset) -> None:
    row = {"id": "101", "name": "web-1", "state": "running", "provider": "examplecloud"}
    adapter = ContractPowerAdapter(None, ProviderDescriptor("examplecloud", "ExampleCloud", capabilities))
    found = set(available_actions(ServerState(row=row, real=row, power=adapter)))
    declared = POWER if capabilities == CAPABILITIES else set()
    assert found == EVERYWHERE | OWN | declared


def test_the_checks_that_come_from_outside_the_row() -> None:
    assert "bind_vault_key" not in available_actions(_state(AWS, vault_unsupported=True))
    assert "share_with_team" in available_actions(_state(AWS, manageable_teams=True))
    assert "share_with_team" not in available_actions(_state(SHARED, manageable_teams=True))
    assert "set_local_key" not in available_actions(_state({**AWS, "ssh_key": "~/.ssh/k"}))
    assert "copy_id" not in available_actions(_state({**AWS, "id": ""}, power=None))
    real = {**AWS, "ssh_key": "~/.ssh/k"}  # demo mode shows the row without it
    assert "set_local_key" not in available_actions(ServerState(row=AWS, real=real))
    usual = server_action("refresh_stats").button_tooltip
    for fields, tooltip in (
        ({"monitoring": True}, "Monitoring is already updating"), ({"sampling": True}, usual),
    ):
        refresh = available_actions(_state(AWS, **fields))["refresh_stats"]
        assert not refresh.enabled and refresh.tooltip == tooltip
    assert available_actions(_state(AWS))["refresh_stats"].enabled


def test_the_provider_card_goes_with_the_server() -> None:
    assert provider_card(_state(OVH)) == "ovh"
    assert provider_card(_state(AWS)) == "power"
    assert provider_card(_state(TERMINATED)) is None
    assert provider_card(_state(BY_HAND)) is None


@asynccontextmanager
async def _page(row: dict, monkeypatch: pytest.MonkeyPatch):
    # The page must not read the state from a provider while a test looks at it.
    monkeypatch.setattr(ServerActionsScreen, "_maybe_sync_transitional_power_state", lambda self: None)
    host = _make_cloud_host(lambda: ServerActionsScreen(row))
    host.accounts = AccountRegistry(host.config_manager.get())
    host.instances = [row]
    host._instances_pristine = [dict(row)]
    async with host.run_test(size=(200, 60)) as pilot:
        await wait_until(
            lambda: isinstance(host.screen, ServerActionsScreen) and host.screen.is_mounted
        )
        await pilot.pause()
        yield host, host.screen, pilot


def _shown(button: ActionButton) -> bool:
    return all(node.display for node in button.ancestors_with_self if node is not button.screen)


def _cap(button: ActionButton) -> str:
    plain = button.label.plain
    return plain.rsplit("\u2590", 1)[-1].rstrip("\u258c") if "\u2590" in plain else ""


@pytest.mark.asyncio
@pytest.mark.parametrize("name", list(ROWS))
async def test_every_button_of_the_page_is_a_named_action(name: str, monkeypatch) -> None:
    async with _page(ROWS[name], monkeypatch) as (_host, screen, _pilot):
        available = screen._availability()
        seen = set()
        for button in screen.query("#sa-body ActionButton"):
            action = action_of_button(button.id)
            assert action is not None, button.id
            if not _shown(button):
                assert action.id not in available, button.id
                continue
            seen.add(action.id)
            state = available[action.id]
            assert button.disabled is not state.enabled, button.id
            assert str(button.tooltip) == state.tooltip, button.id
            assert label_words(button) == action.label, button.id
            assert _cap(button) == (action.cap or ""), button.id
            if action.id not in POWER_NAMES:
                assert str(button.tooltip) == action.button_tooltip, button.id
                assert button.variant == action.role, button.id
        assert seen == set(available) - {"show_help"}


@pytest.mark.asyncio
@pytest.mark.parametrize("unsupported", [False, True], ids=["vault", "no-vault"])
async def test_a_connector_page_shows_only_what_it_declares(
    unsupported: bool, tmp_path, monkeypatch,
) -> None:
    from servonaut.services.vault import platform_support

    # Set for both cases: native Windows has no vault, the other systems do.
    monkeypatch.setattr(platform_support, "vault_unsupported", lambda: unsupported)
    own = OWN - {"bind_vault_key"} if unsupported else OWN
    use_private_caches(monkeypatch, tmp_path)
    servers = {"prod": [record("101", "web-1", public_ip="9.9.9.9")]}
    with fake_provider(frozenset(("list", "power.reboot")), servers):
        host_config = _make_cloud_host(lambda: None).config_manager.get()
        rows = await AccountRegistry(host_config).fleet("examplecloud").fetch_instances_cached()
        async with _page(rows[0], monkeypatch) as (_host, screen, _pilot):
            await wait_until(lambda: bool(screen.query("#btn_power_reboot")))
            shown = {
                action_of_button(button.id).id
                for button in screen.query("#sa-body ActionButton") if _shown(button)
            }
            assert shown == (EVERYWHERE - {"show_help"}) | own | {"reboot_server"}
            identity = screen.query_one("#server_identity").render().plain
            assert [line.partition(":")[0] for line in identity.splitlines()[2:]] == [
                "Instance ID", "Type", "Region",
            ]


@pytest.mark.asyncio
@pytest.mark.parametrize("name", list(ROWS))
async def test_a_press_runs_the_action_even_while_typing(name: str, monkeypatch) -> None:
    ran: list[str] = []
    for action in SERVER_ACTIONS:
        if action.buttons:
            monkeypatch.setattr(
                ServerActionsScreen, f"action_{action.method}",
                lambda _self, found=action.id: ran.append(found),
            )
    async with _page(ROWS[name], monkeypatch) as (host, screen, _pilot):
        probe = Input()
        await screen.query_one("#sa-overview").mount(probe)
        probe.focus()
        await wait_until(lambda: host.focused is probe)
        for button in list(screen.query("#sa-body ActionButton")):
            if not _shown(button):
                continue
            ran.clear()
            button.disabled = False
            button.press()
            await wait_until(lambda: bool(ran))
            assert ran == [action_of_button(button.id).id], button.id


# Each key with the action it runs, on a server that has the action.
_KEY_CASES = {
    "aws": {
        "s": "connect_ssh", "3": "connect_ssh", "c": "open_console", "2": "open_console",
        "b": "open_files", "t": "open_files", "1": "open_files", "4": "open_files",
        "5": "open_keyword_scan", "6": "follow_log", "l": "follow_log", "7": "open_ai_analysis",
        "a": "open_ai_analysis", "8": "ban_ip", "k": "set_bitwarden_key", "r": "set_bitwarden_key",
        "S": "share_with_team", "m": "open_memory", "d": "scan_database", "f": "open_findings",
        "w": "toggle_monitoring", "W": "toggle_monitoring", "R": "refresh_stats", "v": "verify_ssh",
        "u": "bind_vault_key", "question_mark": "show_help", "9": "go_back", "escape": "go_back",
        "x": "stop_server", "X": "reboot_server", "L": "set_local_key", "i": "copy_id",
        "y": "copy_summary",
    },
    "stopped": {"g": "start_server"},
    "by_hand": {"e": "edit_server"},
    "ovh": {"z": "resize_server", "n": "open_snapshots", "F": "open_firewall", "I": "reinstall_server"},
}


def test_the_key_cases_cover_every_key() -> None:
    assert {key for cases in _KEY_CASES.values() for key in cases} == set(KEY_ORDER)


def _record_actions(monkeypatch: pytest.MonkeyPatch, ran: list) -> None:
    for action in SERVER_ACTIONS:
        if not action.method.startswith("app."):
            monkeypatch.setattr(
                ServerActionsScreen, f"action_{action.method}",
                lambda _self, found=action.id: ran.append(found),
            )


@pytest.mark.asyncio
@pytest.mark.parametrize("name", list(_KEY_CASES))
async def test_each_key_runs_its_action(name: str, monkeypatch) -> None:
    ran: list[str] = []
    _record_actions(monkeypatch, ran)
    async with _page(ROWS[name], monkeypatch) as (host, _screen, pilot):
        host.action_show_help = lambda: ran.append("show_help")
        for key, action in _KEY_CASES[name].items():
            ran.clear()
            await pilot.press(key)
            await wait_until(lambda: bool(ran))
            assert ran == [action], key


@pytest.mark.asyncio
@pytest.mark.parametrize(("name", "button_id", "key"), [
    ("ovh", "btn_ovh_resize", "z"), ("ovh", "btn_ovh_snapshots", "n"),
    ("ovh", "btn_ovh_firewall", "F"), ("ovh", "btn_ovh_reinstall", "I"),
    ("aws", "btn_local_key", "L"), ("aws", "btn_copy_id", "i"), ("aws", "btn_copy_summary", "y"),
])
async def test_each_button_shows_its_key_and_the_key_presses_it(
    name: str, button_id: str, key: str, monkeypatch,
) -> None:
    pressed: list[str] = []
    async with _page(ROWS[name], monkeypatch) as (_host, screen, pilot):
        assert _cap(screen.query_one(f"#{button_id}", ActionButton)) == key
        monkeypatch.setattr(screen, "on_button_pressed", lambda event: None)
        monkeypatch.setattr(Button, "press", lambda self: pressed.append(self.id))
        await pilot.press(key)
        await wait_until(lambda: bool(pressed))
        assert pressed == [button_id]


@pytest.mark.asyncio
@pytest.mark.parametrize(("name", "keys"), [
    ("aws", ("e", "g", "z", "n", "F", "I")),
    ("terminated", ("g", "x", "X")),
    ("shared", ("e", "i", "L", "g", "x", "X", "z")),
])
async def test_the_key_of_an_absent_action_does_nothing(name: str, keys: tuple, monkeypatch) -> None:
    ran: list[str] = []
    _record_actions(monkeypatch, ran)
    async with _page(ROWS[name], monkeypatch) as (host, screen, pilot):
        for key in keys:
            await pilot.press(key)
        await pilot.pause()
        assert ran == [] and host.screen is screen and host.captured_notes == []


@pytest.mark.asyncio
@pytest.mark.parametrize(("name", "key", "unsupported", "sentence"), [
    ("shared", "S", False, "This server is already a team shared server."),
    ("aws", "S", False, "Team workspaces are unavailable in this session."),
    ("aws", "u", True, ""),  # the sentence is the platform's own
])
async def test_the_key_of_an_absent_action_says_why(
    name: str, key: str, unsupported: bool, sentence: str, monkeypatch,
) -> None:
    from servonaut.screens._vault_platform_text import vault_unsupported_text
    from servonaut.services.vault import platform_support

    if unsupported:
        monkeypatch.setattr(platform_support, "vault_unsupported", lambda: True)
        sentence = vault_unsupported_text()
    async with _page(ROWS[name], monkeypatch) as (host, screen, pilot):
        if unsupported:
            assert not screen.query("#btn_use_vault_key")
        host.vault_command_service = None
        await pilot.press(key)
        await wait_until(lambda: bool(host.captured_notes))
        assert host.captured_notes[-1][0] == sentence
