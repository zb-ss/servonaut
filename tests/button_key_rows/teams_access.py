"""Keys for teams, SSH certificates, login, secrets setup, DB scans, SSH keys."""

from __future__ import annotations

from tests.button_key_rows import KeyRow

_TEAMS = "servonaut.screens.team_management:TeamManagementScreen"
_SHARE = "servonaut.screens.team_share_confirm:ShareServersConfirmModal"
_CA = "servonaut.screens.ca:CaScreen"
_CA_ENABLE = "servonaut.screens.ca:CaEnableConfirmModal"
_LOGIN = "servonaut.screens.login:LoginScreen"
_SETUP = "servonaut.screens.secrets_setup:SecretsSetupScreen"
_BWS = "servonaut.screens.secrets_setup:BwsInstallConfirmModal"
_FLEET_SCAN = "servonaut.screens.db_fleet_scan:DbFleetScanScreen"
_DB_SCAN = "servonaut.screens.db_credential_scan:DbCredentialScanScreen"
_KEYS = "servonaut.screens.key_management:KeyManagementScreen"
_PUBKEY = "servonaut.screens._ssh_key_sources:VaultPublicKeyPickerModal"
_REF = "servonaut.screens.ssh_ref_editor:SshRefEditorModal"

_TEAM_KEYS = [
    ("btn_team_open_login", "l"), ("btn_create_team", "n"), ("btn_view_team", "v"),
    ("btn_invite", "i"), ("btn_change_role", "r"), ("btn_resend", "s"), ("btn_copy_url", "c"),
    ("btn_remove", "d"), ("btn_connect_shared", "o"), ("btn_share", "h"), ("btn_share_all", "a"),
    ("btn_bind_shared_key", "b"), ("btn_remove_server", "x"), ("btn_remove_servers", "X"),
    ("btn_push_config", "p"), ("btn_pull_config", "u"), ("btn_team_onboarding_go", "g"),
    ("btn_team_onboarding_dismiss", "z"),
    ("btn_save_team", "ctrl+s"), ("btn_send_invite", "ctrl+s"), ("btn_save_role", "ctrl+s"),
    ("btn_confirm_share", "ctrl+s"), ("btn_confirm_push_config", "ctrl+s"),
    ("btn_push_servers_all", "ctrl+l"), ("btn_push_servers_none", "ctrl+n"),
    ("btn_team_add_custom", "ctrl+o"), ("btn_team_conn_settings", "ctrl+t"),
]
_TEAM_CANCELS = [
    "btn_cancel_create_team", "btn_cancel_invite", "btn_cancel_change_role",
    "btn_cancel_share", "btn_cancel_push_config", "btn_cancel_pull_config",
]

ROWS = [
    *(KeyRow(_TEAMS, button_id, key) for button_id, key in _TEAM_KEYS),
    # Escape closes the open form like its Cancel (bound as "back").
    *(KeyRow(_TEAMS, button_id, "escape", action="back") for button_id in _TEAM_CANCELS),
    KeyRow(_SHARE, "share_confirm_all", "ctrl+l"),
    KeyRow(_SHARE, "share_confirm_none", "ctrl+n"),
    KeyRow(_SHARE, "share_confirm_share", "ctrl+s"),
    KeyRow(_CA, "ca_enable", "s"),
    KeyRow(_CA, "ca_audit", "a"),
    KeyRow(_CA, "ca_enroll", "e"),
    KeyRow(_CA, "ca_krl", "k"),
    KeyRow(_CA, "ca_break_glass_scan", "b"),
    KeyRow(_CA, "ca_open_teams", "t"),
    KeyRow(_CA, "ca_share_servers", "h"),
    KeyRow(_CA, "ca_open_vault", "v"),
    KeyRow(_CA, "ca_revoke", "c"),
    KeyRow(_CA, "ca_refresh_host", "f"),
    KeyRow(_CA, "ca_unenroll", "u"),
    KeyRow(_CA_ENABLE, "ca_enable_confirm", "y"),
    KeyRow(_LOGIN, "btn_login", "l"),
    KeyRow(_LOGIN, "btn_cancel_login", "c"),
    KeyRow(_LOGIN, "btn_open_browser", "b"),
    KeyRow(_LOGIN, "btn_copy_code", "y"),
    KeyRow(_LOGIN, "btn_logout_local", "x"),
    KeyRow(_LOGIN, "btn_refresh_account", "r"),
    KeyRow(_LOGIN, "btn_login_sync_config", "s"),
    KeyRow(_SETUP, "setup_install_bws", "ctrl+n"),
    KeyRow(_SETUP, "list_projects", "ctrl+l"),
    KeyRow(_SETUP, "test_conn", "ctrl+t"),
    KeyRow(_SETUP, "save", "ctrl+s"),
    KeyRow(_SETUP, "setup_open_login", "ctrl+o"),
    KeyRow(_BWS, "bws_install_confirm", "y"),
    KeyRow(_FLEET_SCAN, "fleet_commit_selected", "c"),
    KeyRow(_DB_SCAN, "db_scan_store", "t"),
    KeyRow(_KEYS, "btn_keys_open_vault", "ctrl+o"),
    KeyRow(_KEYS, "btn_set_default", "ctrl+s"),
    KeyRow(_KEYS, "btn_add_mapping", "ctrl+n"),
    KeyRow(_KEYS, "btn_add_agent", "ctrl+t"),
    KeyRow(_KEYS, "btn_list_agent", "ctrl+l"),
    KeyRow(_PUBKEY, "vault_pubkey_confirm", "ctrl+s"),
    KeyRow(_REF, "pick_btn", "ctrl+o"),
    KeyRow(_REF, "save_btn", "ctrl+s"),
    KeyRow(_LOGIN, "btn_logout", "o"),
]

KEYLESS: dict[tuple[str, str], str] = {
    (_TEAMS, "btn_confirm_pull_config"): "overwrites local config with no confirm",
    (_REF, "delete_btn"): "deletes the saved reference with no confirm",
    ("servonaut.screens.ca:CaRevokeConfirmModal", "ca_revoke_final_confirm"): (
        "irreversible; deliberately reached by Tab only"
    ),
    ("servonaut.screens.db_coverage_view:ConfirmDbRemoveModal", "btn_db_remove_confirm"): (
        "irreversible; deliberately reached by Tab only"
    ),
    (_KEYS, "btn_remove_mapping"): "Del works from the overrides table only",
}
