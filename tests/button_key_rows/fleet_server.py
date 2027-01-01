"""Keys for the fleet screen, the server page and their dialogs."""

from __future__ import annotations

from tests.button_key_rows import KeyRow

_FLEET = "servonaut.screens.instance_list:InstanceListScreen"
_ADD = "servonaut.screens.instance_list:AddServerModal"
_ACTIONS = "servonaut.screens.server_actions:ServerActionsScreen"
_SERVER = "servonaut.screens.server_actions"
_POWER = "servonaut.screens.power_confirm:PowerActionConfirmModal"
_POWER_KEYS = (
    "tests/test_server_actions_contract_power.py"
    "::test_each_power_key_is_shown_and_presses_its_button"
)
_CARD_KEYS = (
    "tests/test_fleet_actions.py"
    "::test_the_empty_list_shows_its_keys_and_they_work_only_there"
)
_PAGE_KEYS = (
    "tests/test_server_page_actions.py"
    "::test_each_button_shows_its_key_and_the_key_presses_it"
)
_CUSTOM = "servonaut.screens.custom_servers:CustomServersScreen"
_RENAME = "servonaut.screens.custom_servers:_CustomRenameConfirmModal"
_PICKER = "servonaut.screens.log_picker:LogPickerModal"
_PATHS = "servonaut.screens.log_picker:ManagePathsModal"

ROWS = [
    # The chip row is tight: the key is in the chip's tooltip, not on its label.
    KeyRow(
        _FLEET, "chip_state_all", "x", hint="tooltip",
        covered_by="tests/test_fleet_quick_filters.py::test_x_clears_both_filters_and_types_x_into_the_search_box",
    ),
    KeyRow(_FLEET, "btn_empty_add_custom", "C", covered_by=_CARD_KEYS),
    KeyRow(_FLEET, "btn_empty_cloud_settings", "G", covered_by=_CARD_KEYS),
    KeyRow(_FLEET, "btn_empty_teams", "T", covered_by=_CARD_KEYS),
    KeyRow(_ADD, "add_server_custom", "c"),
    KeyRow(_ADD, "add_server_aws", "a"),
    KeyRow(_ADD, "add_server_hetzner", "h"),
    KeyRow(_ADD, "add_server_ovh", "o"),
    KeyRow(_ADD, "add_srv_connect_provider", "p"),
    # Built from the page's list of actions, so a Pilot test covers the caps.
    KeyRow(_ACTIONS, "btn_ovh_resize", "z", covered_by=_PAGE_KEYS),
    KeyRow(_ACTIONS, "btn_ovh_snapshots", "n", covered_by=_PAGE_KEYS),
    KeyRow(_ACTIONS, "btn_ovh_firewall", "F", covered_by=_PAGE_KEYS),
    KeyRow(_ACTIONS, "btn_ovh_reinstall", "I", covered_by=_PAGE_KEYS),
    # Built in a loop over the actions a provider offers, so a Pilot test covers the caps.
    KeyRow(_ACTIONS, "btn_power_start", "g", covered_by=_POWER_KEYS),
    KeyRow(_ACTIONS, "btn_power_stop", "x", covered_by=_POWER_KEYS),
    KeyRow(_ACTIONS, "btn_power_reboot", "X", covered_by=_POWER_KEYS),
    KeyRow(_ACTIONS, "btn_local_key", "L", covered_by=_PAGE_KEYS),
    KeyRow(_ACTIONS, "btn_copy_id", "i", covered_by=_PAGE_KEYS),
    KeyRow(_ACTIONS, "btn_copy_summary", "y", covered_by=_PAGE_KEYS),
    KeyRow(f"{_SERVER}:OwnKeyUpdateModal", "own_key_update", "u"),
    KeyRow(f"{_SERVER}:ConfirmSshVerifyModal", "btn_ssh_verify_confirm", "y"),
    KeyRow(f"{_SERVER}:TeamTargetModal", "team_target_confirm", "ctrl+s"),
    KeyRow(_POWER, "btn_power_confirm_yes", "y"),
    KeyRow(_CUSTOM, "btn_save_server", "ctrl+s"),
    # Escape already closes the form (see the bug fixes); the button shows the cap.
    KeyRow(_CUSTOM, "btn_cancel_form", "escape", action="back"),
    KeyRow(_CUSTOM, "btn_custom_open_server", "o"),
    KeyRow(_CUSTOM, "btn_custom_bind_vault", "u"),
    KeyRow(_CUSTOM, "btn_custom_share_team", "S"),
    KeyRow(_RENAME, "custom_rename_confirm", "y"),
    KeyRow(_PICKER, "log_picker_add", "ctrl+n"),
    KeyRow(_PATHS, "manage_browse", "b"),
    KeyRow(_PATHS, "manage_add_file", "n"),
    KeyRow(_PATHS, "manage_add_dir", "N"),
    KeyRow(_PATHS, "manage_edit", "e"),
    KeyRow(_PATHS, "manage_remove", "d"),
]

KEYLESS: dict[tuple[str, str], str] = {
}
