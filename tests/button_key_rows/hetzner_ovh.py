"""Keys of the Hetzner and OVH screens."""

from __future__ import annotations

from tests.button_key_rows import KeyRow

_S = "servonaut.screens."
_HETZNER_MANAGER = _S + "hetzner_manager:HetznerManagerScreen"
_HETZNER_KEYS = _S + "hetzner_ssh_keys:HetznerSSHKeysScreen"
_HETZNER_CREATE = _S + "hetzner_create:HetznerCreateScreen"
_HETZNER_SETUP = _S + "hetzner_setup:HetznerSetupScreen"
_OVH_KEYS = _S + "ovh_ssh_keys:OVHSSHKeysScreen"
_OVH_CREATE = _S + "ovh_cloud_create:OVHCloudCreateScreen"
_OVH_SETUP = _S + "ovh_setup:OVHSetupScreen"
_OVH_DNS = _S + "ovh_dns:OVHDNSScreen"
_OVH_IP = _S + "ovh_ip_management:OVHIPManagementScreen"
_OVH_STORAGE = _S + "ovh_storage:OVHStorageScreen"
_OVH_FIREWALL = _S + "ovh_firewall:OVHFirewallScreen"
_OVH_SNAPSHOTS = _S + "ovh_snapshots:OVHSnapshotsScreen"
_OVH_RESIZE = _S + "ovh_resize:OVHResizeScreen"
_OVH_REINSTALL = _S + "ovh_reinstall:OVHReinstallScreen"
_OVH_BILLING = _S + "ovh_billing:OVHBillingScreen"

ROWS = [
    # The ActionSpec row takes its id positionally, so a Pilot test covers the cap.
    KeyRow(
        _HETZNER_MANAGER, "btn_hetzner_mgr_power_off", "p", action="power_off",
        covered_by="tests/test_unavailable_primary_bindings.py::test_hetzner_power_off_key_asks_first",
    ),
    KeyRow(_HETZNER_KEYS, "btn_hetzner_ssh_pick_vault", "ctrl+o"),
    KeyRow(_HETZNER_KEYS, "btn_hetzner_ssh_save", "ctrl+s"),
    KeyRow(_HETZNER_KEYS, "btn_hetzner_ssh_cancel", "escape", action="back"),
    KeyRow(_HETZNER_CREATE, "btn_hetzner_create_submit", "ctrl+s"),
    KeyRow(_HETZNER_CREATE, "btn_hetzner_register_key", "ctrl+r"),
    KeyRow(_HETZNER_SETUP, "btn_hetzner_test", "ctrl+t"),
    KeyRow(_HETZNER_SETUP, "btn_hetzner_save", "ctrl+s"),
    KeyRow(_HETZNER_SETUP, "btn_hetzner_add_project", "ctrl+n"),
    KeyRow(_OVH_KEYS, "btn_ovh_ssh_pick_vault", "ctrl+o"),
    KeyRow(_OVH_KEYS, "btn_save_key", "ctrl+s"),
    KeyRow(_OVH_KEYS, "btn_cancel_form", "escape", action="back"),
    KeyRow(_OVH_CREATE, "btn_create", "ctrl+s"),
    KeyRow(_OVH_CREATE, "btn_ovh_register_key", "ctrl+r"),
    KeyRow(_OVH_SETUP, "btn_ovh_test", "ctrl+t"),
    KeyRow(_OVH_SETUP, "btn_ovh_save", "ctrl+s"),
    KeyRow(_OVH_SETUP, "btn_ovh_add_account", "ctrl+n"),
    KeyRow(_OVH_SETUP, "btn_ovh_request_ck", "ctrl+y"),
    KeyRow(_OVH_DNS, "btn_add", "n"),
    KeyRow(_OVH_DNS, "btn_edit", "e"),
    KeyRow(_OVH_DNS, "btn_delete", "d"),
    KeyRow(_OVH_DNS, "btn_refresh_zone", "r"),
    KeyRow(_OVH_DNS, "btn_rdns_edit", "p"),
    KeyRow(_OVH_DNS, "btn_rdns_delete", "x"),
    KeyRow(_OVH_DNS, "btn_rdns_reload", "l"),
    KeyRow(_OVH_DNS, "btn_cancel_form", "escape", action="back"),
    KeyRow(_OVH_DNS, "btn_rdns_cancel", "escape", action="back"),
    KeyRow(_OVH_IP, "btn_move", "m"),
    KeyRow(_OVH_IP, "btn_rdns", "r"),
    KeyRow(_OVH_IP, "btn_rdns_delete", "d"),
    KeyRow(_OVH_IP, "btn_move_confirm", "ctrl+s"),
    KeyRow(_OVH_STORAGE, "btn_create", "n"),
    KeyRow(_OVH_STORAGE, "btn_attach", "a"),
    KeyRow(_OVH_STORAGE, "btn_detach", "u"),
    KeyRow(_OVH_STORAGE, "btn_delete", "d"),
    KeyRow(_OVH_STORAGE, "btn_snapshot", "s"),
    KeyRow(_OVH_STORAGE, "btn_confirm_attach", "ctrl+s"),
    KeyRow(_OVH_STORAGE, "btn_refresh", "r", action="refresh"),
    KeyRow(_OVH_STORAGE, "btn_back", "escape", action="back"),
    KeyRow(_OVH_STORAGE, "btn_cancel_form", "escape", action="back"),
    KeyRow(_OVH_STORAGE, "btn_cancel_attach", "escape", action="back"),
    KeyRow(_OVH_STORAGE, "btn_cancel_snapshot", "escape", action="back"),
    KeyRow(_OVH_FIREWALL, "btn_toggle", "t"),
    KeyRow(_OVH_FIREWALL, "btn_add_rule", "n"),
    KeyRow(_OVH_FIREWALL, "btn_save_rule", "ctrl+s"),
    KeyRow(_OVH_FIREWALL, "btn_delete_rule", "d"),
    KeyRow(_OVH_SNAPSHOTS, "btn_restore", "r"),
    KeyRow(_OVH_SNAPSHOTS, "btn_delete", "d"),
    KeyRow(_OVH_RESIZE, "btn_upgrade", "u"),
    KeyRow(_OVH_REINSTALL, "btn_reinstall", "r"),
    KeyRow(_OVH_BILLING, "btn_prev_page", "left_square_bracket", cap="["),
    KeyRow(_OVH_BILLING, "btn_next_page", "right_square_bracket", cap="]"),
]

KEYLESS = {
    (_HETZNER_SETUP, "btn_hetzner_disable"): "turns the provider off with no confirm",
    (_OVH_SETUP, "btn_ovh_disable"): "turns the provider off with no confirm",
    (_OVH_DNS, "btn_save"): "writes a live DNS record with no confirm",
    (_OVH_DNS, "btn_rdns_save"): "writes a live DNS record with no confirm",
    (_OVH_IP, "btn_rdns_set"): "overwrites a PTR with no confirm",
    (_OVH_STORAGE, "btn_save_vol"): "creates a billable resource with no confirm",
    (_OVH_STORAGE, "btn_confirm_snapshot"): "creates a billable resource with no confirm",
    (_OVH_SNAPSHOTS, "btn_create"): "creates a billable snapshot with no confirm",
    (_OVH_SNAPSHOTS, "btn_configure_backup"): "changes the backup schedule with no confirm",
}
