"""What a user can do on the server list, each thing under one fixed name.

The shortcuts, the footer, the key help and the screen's own buttons all come
from :data:`FLEET_ACTIONS`. The filter chips and the memory prompt draw their
buttons themselves; only their keys are here.

A name starts with a verb and says what happens. It never changes and is
never shown or translated; only the labels and the tooltip are.
"""

from __future__ import annotations

from typing import Optional

from textual.binding import Binding

from servonaut.i18n import tr
from servonaut.screens._action_spec import ActionSpec


# In the order the key help lists them.
FLEET_ACTIONS: tuple[ActionSpec, ...] = (
    # Keys for the "All" chip and the empty-fleet card; they stay out of the
    # footer, which is already full.
    ActionSpec(
        "clear_filters", tr("Show all"), "x", tooltip=tr("Clear the state and provider filters"),
        buttons=("chip_state_all",), only_by_button=True, in_footer=False,
    ),
    ActionSpec(
        "add_custom_server", tr("Add custom server"), "C", "add_custom_server", role="primary",
        buttons=("btn_empty_add_custom",), only_by_button=True, in_footer=False,
    ),
    ActionSpec(
        "open_cloud_settings", tr("Cloud settings"), "G", "cloud_settings",
        buttons=("btn_empty_cloud_settings",), only_by_button=True, in_footer=False,
    ),
    ActionSpec(
        "open_teams", tr("Teams"), "T", "open_teams",
        buttons=("btn_empty_teams",), only_by_button=True, in_footer=False,
    ),
    ActionSpec(
        "refresh_servers", tr("Refresh"), "r", "refresh",
        tooltip=tr("Fetch the fleet again from every provider"), buttons=("fleet_refresh",),
    ),
    ActionSpec(
        "search", tr("Search"), "/", "focus_search",
        tooltip=tr("Search instances and keyword scan results"),
    ),
    ActionSpec(
        "filter_state", tr("State"), "f", "filter_state",
        tooltip=tr("Cycle the state filter: all, running, stopped, other"),
    ),
    ActionSpec(
        "filter_provider", tr("Provider"), "p", "filter_provider",
        tooltip=tr("Cycle the provider filter: all, then each provider in the list"),
    ),
    # The key is shown on the line itself, only while there is something to say.
    ActionSpec(
        "read_notices", tr("Details"), "i", "notes_details", in_footer=False,
        tooltip=tr("Read what the line above the server list says, in full"),
    ),
    # DataTable consumes Enter for row-selected, which hides it from the
    # footer; ``o`` (for "Open") shows up there instead.
    ActionSpec(
        "open_server", tr("All actions"), "enter", "select_instance", tr("Actions"),
        tooltip=tr("Open the selected server's actions"),
        buttons=("fleet_btn_actions",), other_keys=("o",),
    ),
    ActionSpec(
        "connect_ssh", tr("SSH connect"), "s", "ssh_connect", "SSH",  # not-ui: protocol name
        tooltip=tr("SSH into the selected server in a new terminal window"),
        role="primary", buttons=("fleet_btn_ssh",),
    ),
    ActionSpec(
        "open_files", tr("Files"), "b", "open_files",
        tooltip=tr("Open Files: this computer and the selected server side by side"),
        buttons=("fleet_btn_files",), quiet_keys=("t",),
    ),
    ActionSpec(
        "open_console", tr("Console"), "c", "open_console",
        tooltip=tr("Run commands on the selected server"), buttons=("fleet_btn_console",),
    ),
    ActionSpec(
        "follow_log", tr("Follow log"), "l", "follow_log", tr("Logs"),
        tooltip=tr("Follow a log file of the selected server in Console"), buttons=("fleet_btn_logs",),
    ),
    ActionSpec(
        "open_ai_analysis", tr("AI"), "a", "ai_analysis",
        tooltip=tr("Analyse the selected server's logs with AI"), buttons=("fleet_btn_ai",),
    ),
    ActionSpec(
        "open_memory", tr("Memory"), "m", "open_memory",
        tooltip=tr("Open the selected server's memory (cached facts)"), buttons=("fleet_btn_memory",),
    ),
    ActionSpec(
        "scan_databases", tr("DB vault"), "D", "fleet_db_scan",
        tooltip=tr("Scan the fleet for database credentials"),
    ),
    ActionSpec(
        "set_bitwarden_key", tr("SSH ref"), "k", "manage_ssh_ref",
        tooltip=tr("Set the Bitwarden SSH key reference of the selected server"),
    ),
    ActionSpec(
        "bind_vault_key", tr("Vault key"), "u", "use_vault_key",
        tooltip=tr("Bind a Vault SSH key to the selected server"),
    ),
    ActionSpec(
        "add_server", tr("+ Add server"), "n", "add_server", tr("Add server"),
        tooltip=tr("Add a custom server or launch a cloud instance"), buttons=("fleet_add_server",),
    ),
    ActionSpec(
        "verify_ssh", tr("Verify"), "v", "verify_ssh",
        tooltip=tr("Check that the selected server's SSH key works"),
    ),
    ActionSpec(
        "copy_summary", tr("Copy row"), "y", "copy_row", tooltip=tr("Copy the selected server's details"),
        buttons=("fleet_copy_row", "fleet_copy_row_line"),
    ),
    ActionSpec(
        "copy_value", tr("Copy value"), "Y", "copy_value",
        tooltip=tr("Pick one value of the selected server to copy"),
    ),
    # The memory banner's keys work from the fleet table; they are capitals
    # because y and n above are Copy row and Add server.
    ActionSpec(
        "accept_memory_prompt", tr("Build memory"), "B",
        buttons=("memory_prompt_accept",), only_by_button=True, in_footer=False,
    ),
    ActionSpec(
        "dismiss_memory_prompt", tr("Not now"), "N",
        buttons=("memory_prompt_dismiss",), only_by_button=True, in_footer=False,
    ),
    # Only while providers are answering (see the screen's check_action);
    # otherwise the key goes on to the focused widget as before.
    ActionSpec(
        "cancel_slow_providers", tr("Cancel slow"), "escape", "cancel_slow_providers", in_footer=False,
        tooltip=tr("Stop waiting for the providers that have not answered"),
    ),
)

# The footer lists as many shortcuts as fit on one line, most useful first;
# the rest stay bound, and the help screen lists them all.
FOOTER_ORDER: tuple[str, ...] = (
    "refresh_servers", "search", "filter_state", "filter_provider", "connect_ssh", "open_server", "open_console", "open_files",
    "follow_log", "open_memory", "open_ai_analysis", "copy_summary", "verify_ssh", "set_bitwarden_key",
    "scan_databases", "add_server", "bind_vault_key", "copy_value",
)

# The small buttons beside the table, in order. While they are on screen the
# footer leaves these actions out.
INSPECTOR_ACTIONS: tuple[str, ...] = ("open_files", "open_console", "follow_log", "open_memory", "open_ai_analysis")

_BY_ID = {action.id: action for action in FLEET_ACTIONS}
_BY_BUTTON = {button: action for action in FLEET_ACTIONS for button in action.buttons}


def fleet_action(action_id: str) -> ActionSpec:
    """The action named *action_id*."""
    return _BY_ID[action_id]


def action_of_button(button_id: Optional[str]) -> Optional[ActionSpec]:
    """The action the button *button_id* stands for, or ``None``."""
    return _BY_BUTTON.get(button_id or "")


def fleet_bindings() -> list[Binding]:
    """Every shortcut of the screen."""
    return [binding for action in FLEET_ACTIONS for binding in action.bindings()]
