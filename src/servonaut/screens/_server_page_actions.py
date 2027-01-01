"""What a user can do on the server page, each thing under one fixed name.

The shortcuts, the footer, the key help and the page's buttons all come from
:data:`SERVER_ACTIONS`; :data:`SERVER_BLOCKS` says which card holds which
button; :func:`available_actions` says which of them a server has.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Optional

from textual.binding import Binding

from servonaut.i18n import tr, trc
from servonaut.screens._action_spec import ActionSpec
from servonaut.screens._power_adapter import PowerAdapter


def _action(name: str, label: str, key: str, method: str, button: str, **fields: Any) -> ActionSpec:
    """An action of this page; only the few marked ``in_footer`` are listed there."""
    fields.setdefault("in_footer", False)
    return ActionSpec(name, label, key, method, buttons=(button,) if button else (), **fields)


SERVER_ACTIONS: tuple[ActionSpec, ...] = (
    # Toolbar
    _action(
        "go_back", tr("← Fleet"), "escape", "back", "btn_back", short_label=tr("Back"),
        button_short=tr("← Fleet"), button_tooltip=tr("Return to the instance list."),
        other_keys=("9",), shown_key="esc",
    ),
    _action(
        "open_files", tr("Files"), "b", "action_1", "btn_files", in_footer=True,
        quiet_keys=("t", "1", "4"),
        button_tooltip=tr("Browse this computer and the server side by side, and copy files between them."),
    ),
    _action(
        "open_console", tr("Console"), "c", "action_2", "btn_console", in_footer=True,
        quiet_keys=("2",), button_tooltip=tr("Run commands and follow logs on this server."),
    ),
    _action(
        "connect_ssh", tr("SSH connect"), "s", "action_3", "btn_ssh", in_footer=True,
        short_label="SSH",  # not-ui: protocol name
        role="primary", quiet_keys=("3",),
        button_tooltip=tr("Open a full SSH session in a new terminal window."),
    ),
    # Identity
    _action(
        "copy_id", tr("Copy instance ID"), "i", "copy_instance_id", "btn_copy_id",
        short_label=tr("Copy ID"), button_short=tr("Copy ID"), only_by_button=True,
        button_tooltip=tr("Copy this server's instance ID to the clipboard."),
    ),
    _action(
        "copy_summary", tr("Copy summary"), "y", "copy_summary", "btn_copy_summary",
        button_short=tr("Summary"), only_by_button=True,
        button_tooltip=tr("Copy the identity and connection details shown here."),
    ),
    _action(
        "edit_server", tr("Edit server…"), "e", "edit_custom_server", "btn_edit_server_details",
        short_label=tr("Edit server"), button_short=tr("Edit"),
        button_tooltip=tr("Edit this custom server's host, port, username, SSH key, or options."),
    ),
    _action(
        "share_with_team", tr("Share with team"), "S", "share_with_team", "btn_share_team",
        button_short=tr("Share"), button_tooltip=tr("Share this server with one of your teams."),
    ),
    # Connection
    _action(
        "bind_vault_key", tr("Use vault key"), "u", "use_vault_key", "btn_use_vault_key",
        short_label=tr("Vault key"), button_short=tr("Vault key"),
        button_tooltip=tr("Bind a verified native-vault SSH key to this server."),
    ),
    _action(
        "set_bitwarden_key", tr("Bitwarden key"), "k", "manage_ssh_ref", "btn_manage_ssh_ref",
        button_short=tr("BW key"), other_keys=("r",), shown_key="r",
        button_tooltip=tr("Choose, edit, or remove the Bitwarden SSH key for this server."),
    ),
    _action(
        "set_local_key", tr("Local key…"), "L", "local_key", "btn_local_key",
        short_label=tr("Local key"), button_short=trc("short button label", "Local"), only_by_button=True,
        button_tooltip=tr("Set or inspect the local SSH key file mapped to this server."),
    ),
    _action(
        "verify_ssh", tr("Verify SSH"), "v", "verify_ssh", "btn_verify_ssh",
        button_short=tr("Verify"), button_tooltip=tr("Run a local SSH probe and report the result."),
    ),
    # Live figures
    _action(
        "toggle_monitoring", tr("Start monitoring"), "w", "toggle_live", "btn_live",
        short_label=tr("Monitoring"), other_keys=("W",),
        button_tooltip=tr("Start or stop live CPU, memory and disk polling over SSH."),
    ),
    _action(
        "refresh_stats", tr("Refresh"), "R", "refresh_live", "btn_live_refresh",
        short_label=tr("Refresh stats"), shown_key="",
        button_tooltip=tr("Take one CPU, memory, disk and uptime sample over SSH, without starting the poll."),
    ),
    # Memory
    _action(
        "open_memory", tr("Open memory"), "m", "open_memory", "btn_memory",
        short_label=tr("Memory"), button_short=tr("Memory"),
        button_tooltip=tr("Build / view the AI-queryable fact cache, notes and agent findings for this server."),
    ),
    _action(
        "open_findings", tr("Findings"), "f", "open_findings", "btn_findings",
        button_tooltip=tr("Open this server's findings inbox: proactive monitoring findings and their triage."),
    ),
    # Diagnostics and security
    _action(
        "follow_log", tr("Follow log"), "l", "action_6", "btn_logs", short_label=tr("Logs"),
        button_short=tr("Logs"), other_keys=("6",),
        button_tooltip=tr("Follow a log file in Console ({command}).", command="tail -f"),
    ),
    _action(
        "open_ai_analysis", tr("AI log analysis"), "a", "action_7", "btn_ai_analysis",
        short_label=tr("AI analysis"), button_short=tr("AI analysis"), other_keys=("7",), shown_key="7",
        button_tooltip=tr("Analyze log text with AI (OpenAI, Anthropic, or Ollama)."),
    ),
    _action(
        "open_keyword_scan", tr("Keyword scan"), "5", "action_5", "btn_scan",
        button_short=tr("Scan"), button_tooltip=tr("View keyword scan results collected from this server."),
    ),
    _action(
        "scan_database", tr("Scan DB"), "d", "scan_db_creds", "btn_db_creds",
        button_tooltip=tr("Scan this server for DB credentials and store them in your secret vault."),
    ),
    _action(
        "ban_ip", tr("Ban IP…"), "8", "action_8", "btn_ban_ip", short_label=tr("Ban IP"), role="error",
        button_tooltip=tr("Ban or unban an offending IP address via WAF, security group, or NACL."),
    ),
    # Provider. Start, Stop and Reboot take their tooltip from the server's state.
    _action("start_server", tr("Start"), "g", "start_server", "btn_power_start",
            role="primary", only_by_button=True),
    _action("stop_server", tr("Stop"), "x", "stop_server", "btn_power_stop",
            role="warning", only_by_button=True),
    _action("reboot_server", tr("Reboot"), "X", "reboot_server", "btn_power_reboot",
            only_by_button=True),
    _action(
        "create_snapshot", tr("Create snapshot"), "", "create_snapshot", "btn_hetzner_snapshot_create",
        button_tooltip=tr("Create a billed snapshot of this server's disk."),
    ),
    _action(
        "resize_server", tr("Resize / upgrade"), "z", "resize_server", "btn_ovh_resize",
        short_label=tr("Resize"), button_short=tr("Resize"), only_by_button=True,
        button_tooltip=tr("Change the VPS model or Cloud flavor."),
    ),
    _action(
        "open_snapshots", tr("Snapshots"), "n", "open_snapshots", "btn_ovh_snapshots",
        only_by_button=True, button_tooltip=tr("Create, restore, or delete snapshots."),
    ),
    _action(
        "open_firewall", tr("Firewall"), "F", "open_firewall", "btn_ovh_firewall",
        only_by_button=True, button_tooltip=tr("Manage VPS firewall rules."),
    ),
    _action(
        "reinstall_server", tr("Reinstall OS"), "I", "reinstall_server", "btn_ovh_reinstall",
        role="error", only_by_button=True, button_tooltip=tr("Reinstall this OVH server with a new OS image."),
    ),
    # No block: the footer's own entry.
    _action("show_help", tr("All keys"), "question_mark", "app.show_help", "", in_footer=True),
)

# The footer and the key help follow the order the keys are bound in.
KEY_ORDER: tuple[str, ...] = (
    "s", "c", "b", "t", "1", "2", "3", "4", "5", "6", "7", "8", "a", "k", "e", "S", "m", "d", "f", "l",
    "w", "W", "R", "r", "v", "u", "question_mark", "9", "escape",
    # Provider cards: the key does nothing on a server whose card is not shown.
    "z", "n", "F", "I", "g", "x", "X", "L", "i", "y",
)

_BY_ID = {action.id: action for action in SERVER_ACTIONS}
_BY_BUTTON = {button: action for action in SERVER_ACTIONS for button in action.buttons}


def server_action(action_id: str) -> ActionSpec:
    """The action named *action_id*."""
    return _BY_ID[action_id]


def action_of_button(button_id: Optional[str]) -> Optional[ActionSpec]:
    """The action the button *button_id* stands for, or ``None``."""
    return _BY_BUTTON.get(button_id or "")


def server_bindings() -> list[Binding]:
    """Every shortcut of the page, in the order of :data:`KEY_ORDER`."""
    by_key = {binding.key: binding for action in SERVER_ACTIONS for binding in action.bindings()}
    return [by_key[key] for key in KEY_ORDER]


@dataclass(frozen=True)
class ServerBlock:
    """One part of the page: its widget and its rows of action names."""

    name: str
    widget_id: str
    rows: tuple[tuple[str, ...], ...]


SERVER_BLOCKS: tuple[ServerBlock, ...] = (
    ServerBlock("toolbar", "action_buttons", (("go_back", "open_files", "open_console", "connect_ssh"),)),
    ServerBlock("identity", "card_identity", (("copy_id", "copy_summary", "share_with_team"), ("edit_server",))),
    ServerBlock("connection", "card_network", (
        ("bind_vault_key", "set_bitwarden_key"), ("set_local_key", "verify_ssh"),
    )),
    ServerBlock("live", "card_live", (("toggle_monitoring", "refresh_stats"),)),
    ServerBlock("memory", "card_memory", (("open_memory", "open_findings"),)),
    ServerBlock("diagnostics", "sa-diagnostics", (
        ("follow_log", "open_ai_analysis", "open_keyword_scan", "scan_database", "ban_ip"),
    )),
    ServerBlock("provider", "sa-provider", ((
        "start_server", "stop_server", "reboot_server", "create_snapshot",
        "resize_server", "open_snapshots", "open_firewall", "reinstall_server",
    ),)),
)

_BLOCKS = {block.name: block for block in SERVER_BLOCKS}


def server_block(name: str) -> ServerBlock:
    """The block named *name*."""
    return _BLOCKS[name]


# Which power action each name stands for.
POWER_NAMES: dict[str, str] = {
    "start_server": "start", "stop_server": "stop", "reboot_server": "reboot",
}

# Actions whose button is on the page, hidden, even when the server does not have
# them. The local key's comes back when the row no longer carries a key of its own.
HIDDEN_WHEN_ABSENT: tuple[str, ...] = ("copy_id", "set_local_key")

_OVH_ACTIONS = ("resize_server", "open_snapshots", "open_firewall", "reinstall_server")

# Actions every server has.
_ALWAYS = (
    "go_back", "open_files", "open_console", "connect_ssh", "copy_summary", "set_bitwarden_key",
    "verify_ssh", "toggle_monitoring", "refresh_stats", "open_memory", "open_findings", "follow_log",
    "open_ai_analysis", "open_keyword_scan", "scan_database", "ban_ip", "show_help",
)

_LIVE_ALREADY_UPDATING = tr("Monitoring is already updating")


@dataclass(frozen=True)
class Availability:
    """An action a server has: whether it can be used now, and what its button says.

    While the action cannot be used, ``tooltip`` is the reason; only Refresh keeps
    its usual one during a single sample, which is over in a moment.
    """

    enabled: bool = True
    tooltip: str = ""


@dataclass(frozen=True)
class ServerState:
    """What decides which actions a server has.

    ``row`` is the record as displayed and ``real`` the one behind it (they
    differ in demo mode). ``manageable_teams`` arrives later than the rest.
    """

    row: Mapping[str, Any]
    real: Mapping[str, Any]
    power: Optional[PowerAdapter] = None
    vault_unsupported: bool = False
    manageable_teams: bool = False
    monitoring: bool = False
    sampling: bool = False


def can_edit_server(row: Mapping[str, Any]) -> bool:
    """Whether this is a server the user added by hand and can edit here."""
    return row.get("is_custom") is True and row.get("is_shared") is not True


def can_override_local_key(row: Mapping[str, Any], real: Optional[Mapping[str, Any]]) -> bool:
    """Whether a local key set for this one server would be used."""
    if row.get("is_shared") is True:
        return False
    return not str((real or row).get("ssh_key") or "").strip()


def provider_card(server: ServerState) -> Optional[str]:
    """Which provider card the server gets: ``"ovh"``, ``"power"`` or ``None``."""
    if server.row.get("is_ovh"):
        return "ovh"
    if server.power is not None and not server.power.is_terminated(server.row.get("state")):
        return "power"
    return None


def _there(name: str) -> Availability:
    return Availability(True, server_action(name).button_tooltip)


def _own_names(server: ServerState) -> list[str]:
    """The actions that depend on the record itself."""
    row = server.row
    wanted = {
        "copy_id": row.get("is_shared") is not True and bool(row.get("id")),
        "edit_server": can_edit_server(row),
        "share_with_team": server.manageable_teams and row.get("is_shared") is not True,
        "bind_vault_key": not server.vault_unsupported,
        "set_local_key": can_override_local_key(row, server.real),
    }
    return [name for name, present in wanted.items() if present]


def _provider_actions(server: ServerState) -> dict[str, Availability]:
    card = provider_card(server)
    if card == "ovh":
        return {name: _there(name) for name in _OVH_ACTIONS}
    if card is None or server.power is None:
        return {}
    states = server.power.button_states(server.row.get("state"))
    found = {
        name: Availability(*states[op]) for name, op in POWER_NAMES.items() if op in states
    }
    if server.row.get("is_hetzner") is True:
        found["create_snapshot"] = _there("create_snapshot")
    return found


def available_actions(server: ServerState) -> dict[str, Availability]:
    """The actions *server* has, by name. One that is left out is not there."""
    found = {name: _there(name) for name in (*_ALWAYS, *_own_names(server))}
    if server.monitoring:
        found["refresh_stats"] = Availability(False, _LIVE_ALREADY_UPDATING)
    elif server.sampling:
        found["refresh_stats"] = Availability(False, server_action("refresh_stats").button_tooltip)
    return {**found, **_provider_actions(server)}
