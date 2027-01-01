"""CSS-ID coverage sanity test.

For every ``id="..."`` literal in ``src/servonaut/screens/**/*.py``, asserts
that the ``src/servonaut/styles/`` CSS bundle contains at least one ``#id`` CSS selector
(anchored on following whitespace or punctuation so ``#foo_bar`` does not
match ``#foo_bar_baz``).

Direct DialogFrame regions use the shared type/class rules, so their stable
IDs do not require duplicate per-ID layout rules. Unrelated containers do.

IDs that intentionally rely on global widget styling (Button, Input,
DataTable default rules, etc.) are listed in ``ACCEPTABLE_UNSTYLED`` with a
one-line reason comment.  Do NOT add IDs here silently — use a reason comment
that distinguishes "intentionally inherits global" from a genuine oversight.
"""
from __future__ import annotations

import ast
import pathlib
import re

import pytest

from servonaut.styles import CSS_FILES

SCREENS_DIR = (
    pathlib.Path(__file__).parent.parent / "src" / "servonaut" / "screens"
)

# Widgets that carry the ids of Files and Console: the panes, the tab and the
# transfer queue. Their ids need a rule in files.tcss, file_pane.tcss or
# console_tab.tcss like a screen's.
_WIDGET_MODULES = ("file_pane.py", "console_tab.py", "transfer_queue_panel.py")


def _widget_files() -> list[pathlib.Path]:
    """The widget modules next to ``SCREENS_DIR`` (none when a test swaps it)."""
    base = SCREENS_DIR.parent / "widgets"
    return [base / name for name in _WIDGET_MODULES if (base / name).is_file()]


# ---------------------------------------------------------------------------
# IDs that intentionally rely on global widget or container styling.
# ---------------------------------------------------------------------------
ACCEPTABLE_UNSTYLED: frozenset[str] = frozenset(
    [
        "vault_add_match",  # a dialog button built through a helper; inherits the button rules
        # The Connectors pages: buttons sit in action rows and take the shared
        # button styles, the texts need none; the ids are for handlers and tests.
        "connectors_about",
        "connectors_ask_cancel",
        "connectors_ask_yes",
        "connectors_details_back",
        "connectors_details_install",
        "connectors_details_remove",
        "connectors_details_settings",
        "connectors_details_update",
        "connectors_elapsed",
        "connectors_install",
        "connectors_outcome",
        "connectors_progress_add_account",
        "connectors_progress_cancel",
        "connectors_progress_done",
        "connectors_remove",
        "connectors_show_details",
        "connectors_try_again",
        "connectors_update",
        "connectors_working",
        # The lasting notes above the server list are styled by their own
        # class (FleetNotes.DEFAULT_CSS); the id is a stable name for them.
        "fleet_notes",
        # listed_twice.py: the text takes the shared screen-description class,
        # the buttons sit in an action row and take the shared button styles.
        "listed_twice_about",
        "listed_twice_close",
        "listed_twice_hide",
        "listed_twice_keep",
        "listed_twice_show",
        # files_dialogs.py ConflictDialog: the four action buttons sit in the
        # dialog's button row and take the shared Button/dialog defaults; the
        # ids exist only for the dialog's handlers and for tests.
        "conflict_cancel",
        "conflict_skip_existing",
        "conflict_overwrite_all",
        "conflict_overwrite_if_newer",
        # These stable IDs use the explicit shared selectors below; no
        # duplicate per-ID declarations are needed.
        # settings_updates.tcss: UpdatesPanel .updates-label, including narrow layouts.
        "updates_installed_label",
        # agent_activity.tcss: "#aa_filters Vertical" and "#aa_filters Select"
        "aa_filter_time",
        "aa_filter_origin",
        "aa_filter_scope",
        "aa_filter_category",
        "aa_filter_transport",
        "aa_select_time",
        "aa_select_origin",
        "aa_select_scope",
        "aa_select_category",
        "aa_select_transport",
        # agent_activity: widget defaults apply
        "aa_context",
        "aa_search_input",
        "aa_btn_refresh",
        "aa_btn_clear",
        "aa_btn_back",
        "aa_btn_prev",
        "aa_btn_next",
        "aa_title",
        # key_management.tcss: KeyManagementScreen .key-section
        "agent_key_section",
        # Plain wrapping text under the module list: Static defaults apply.
        "share-authored-hint",
        "bulk-authored-hint",
        "available_key_section",
        "instance_key_section",
        # key_management.tcss: KeyManagementScreen .setting_row
        "key_mapping_fields",
        # provider_managers.tcss: .provider-manager-content .provider-manager-overview
        "aws_mgr_overview",
        "hetzner_mgr_overview",
        "ovh_mgr_overview",
        # Load Balancers share the provider inventory and detail layout.
        "hetzner_load_balancers_workspace",
        "hetzner_load_balancers_project",
        "hetzner_load_balancers_actions",
        "hetzner_load_balancers_status",
        "hetzner_load_balancers_body",
        "hetzner_load_balancers_table",
        "hetzner_load_balancers_detail",
        "hetzner_load_balancers_detail_panel",
        # Load Balancer workspace controls inherit the shared ActionRow and ActionButton styles.
        "btn_hetzner_load_balancers_back",
        "btn_hetzner_load_balancers_create",
        "btn_hetzner_load_balancers_inspect",
        "btn_hetzner_load_balancers_manage",
        "btn_hetzner_load_balancers_pending",
        "btn_hetzner_load_balancers_refresh",
        # Load Balancer modal fields take the shared dialog styles and the editor's class rules.
        "btn_hetzner_load_balancer_acknowledge",
        "btn_hetzner_load_balancer_check_status",
        "hetzner_load_balancer_certificate",
        "hetzner_load_balancer_ip",
        "hetzner_load_balancer_listener",
        "hetzner_load_balancer_location",
        "hetzner_load_balancer_name",
        "hetzner_load_balancer_network",
        "hetzner_load_balancer_pending_receipt",
        "hetzner_load_balancer_private",
        "hetzner_load_balancer_server",
        "hetzner_load_balancer_service",
        "hetzner_load_balancer_target",
        "hetzner_load_balancer_type",
        # Firewall workspace actions inherit ActionRow and ActionButton styles.
        "btn_hetzner_firewalls_back",
        "btn_hetzner_firewalls_create",
        "btn_hetzner_firewalls_inspect",
        "btn_hetzner_firewalls_manage",
        "btn_hetzner_firewalls_pending",
        "btn_hetzner_firewalls_refresh",
        # Firewall dialogs use shared dialog controls and class rules for form layout.
        "btn_hetzner_firewall_apply",
        "btn_hetzner_firewall_check_status",
        "btn_hetzner_firewall_delete",
        "btn_hetzner_firewall_recover_delete",
        "btn_hetzner_firewall_remove",
        "btn_hetzner_firewall_set_rules",
        "hetzner_firewall_assignment",
        "hetzner_firewall_name",
        "hetzner_firewall_pending_receipt",
        "btn_hetzner_firewall_acknowledge",
        "hetzner_firewall_recovery_id",
        "hetzner_firewall_resource_type",
        "hetzner_firewall_rules",
        "hetzner_firewall_selector",
        "hetzner_firewall_selector_label",
        "hetzner_firewall_server",
        "hetzner_firewall_server_label",
        # Cleanup workspace actions use the shared ActionRow and ActionButton styling.
        "btn_hetzner_cleanup_apply",
        "btn_hetzner_cleanup_back",
        "btn_hetzner_cleanup_open",
        "btn_hetzner_cleanup_preview",
        "btn_hetzner_cleanup_resume",
        "btn_hetzner_cleanup_status",
        # Cleanup dialogs use the shared DialogFrame body, status and Input styling.
        "hetzner_cleanup_confirmation",
        "hetzner_cleanup_plan_id",
        "hetzner_cleanup_review_detail",
        # Robot uses its screen-local .robot-actions, standard settings rows,
        # and base styles for labels, switches, inputs and loading indicators.
        "hetzner_robot_enabled",
        "robot_account_label",
        "robot_hardware",
        "robot_label",
        "robot_open",
        "robot_password",
        "robot_receipt",
        "robot_acknowledge",
        "robot_refresh",
        "robot_settings_loading",
        "robot_show",
        "robot_software",
        "robot_ssh_key",
        "robot_ssh_username",
        "robot_username",
        # RobotAccountScreen .robot-settings-actions Button defines the action layout.
        "robot_save_account",
        "robot_settings_cancel",
        "robot_test_connection",
        # RobotAccountScreen .robot-settings-status sizes this status for wrapping text.
        "robot_settings_status",
        # provider_managers.tcss: .provider-manager-content .provider-manager-selection-name
        "aws_mgr_selection",
        "hetzner_mgr_selection",
        "ovh_mgr_selection",
        # provider_managers.tcss: .provider-manager-content .provider-manager-selection-identity
        "aws_mgr_identity",
        "hetzner_mgr_identity",
        "ovh_mgr_identity",
        # Placement workspace uses the shared account picker, busy indicator,
        # select and ActionButton styles; the IDs are stable interaction targets.
        "placement_account",
        "placement_busy",
        "placement_group",
        "placement_server",
        "placement_pending",
        "placement_name",
        "btn_placement_add",
        "btn_placement_remove",
        "btn_placement_delete",
        "btn_placement_create",
        "btn_placement_refresh",
        "btn_placement_check",
        "btn_placement_back",
        "hetzner_create_placement_group",
        "hetzner_create_placement_status",
        "hetzner_create_placement_receipt",
        "btn_hetzner_create_placement_check",
        "btn_hetzner_create_placement_ack",
        # Shared volume dialog slots and standard inputs/ActionButtons.
        "hetzner_volume_action_scope",
        "hetzner_volume_form_scope",
        "hetzner_volume_name",
        "hetzner_volume_size",
        "hetzner_volume_location",
        "hetzner_volume_server",
        "hetzner_volume_form_error",
        "hetzner_volume_pending_scope",
        "hetzner_volumes_busy",
        "btn_hetzner_volume_form_back",
        "btn_hetzner_volume_review",
        "btn_hetzner_volumes_refresh",
        "btn_hetzner_volumes_create",
        "btn_hetzner_volumes_inspect",
        "btn_hetzner_volumes_manage",
        "btn_hetzner_volumes_pending",
        "btn_hetzner_volumes_back",
        # components/screen_header.tcss: .screen-title / .screen-description / .screen-status
        "aws_create_title",
        "btn_live_refresh",
        "aws_mgr_header",
        "bw_vault_mgr_header",
        "bw_vault_mgr_hint",
        "ca_description",
        "ca_title",
        "cloudtrail_context",
        "cloudtrail_title",
        "cloudwatch_context",
        "cloudwatch_title",
        "hetzner_mgr_header",
        "hetzner_ssh_keys_header",
        "keys_header",
        "bulk-title",
        "drift-title",
        "export-title",
        "findings_title",
        "keychange-title",
        "share-title",
        "keys_intro",
        "ovh_mgr_header",
        "s3_title",
        "secrets_subtitle",
        "secrets_title",
        "team_workspace_summary",
        "vault_title",
        # action_button.tcss: ActionButton in an ActionRow at natural width
        "ca_audit",
        "ca_break_glass_scan",
        "ca_enable",
        "ca_enroll",
        "ca_krl",
        "ca_open_teams",          # Reason: ActionButton bridge; styled by components/action_button.tcss
        "ca_open_vault",          # Reason: ActionButton bridge; styled by components/action_button.tcss
        "ca_refresh",
        "ca_refresh_host",        # Reason: ActionButton; styled by components/action_button.tcss
        "ca_revoke",              # Reason: ActionButton; styled by components/action_button.tcss
        "ca_setup_bridges",       # Reason: ActionRow bridge container; styled by components/action_button.tcss
        "ca_share_servers",       # Reason: ActionButton bridge; styled by components/action_button.tcss
        "ca_unenroll",            # Reason: ActionButton; styled by components/action_button.tcss
        # Reason: DialogFrame + global Input/Button styling for certificate revocation modals
        "ca_revoke_note",         # Reason: Input inside CaRevokeModal DialogBody; global Input styling
        "ca_revoke_serial",       # Reason: Input inside CaRevokeModal DialogBody; global Input styling
        "ca_revoke_title",        # Reason: Static heading inside CaRevokeModal DialogFrame
        "ca_revoke_cancel",       # Reason: Button inside CaRevokeModal DialogActions
        "ca_revoke_confirm",      # Reason: Button inside CaRevokeModal DialogActions
        "ca_revoke_final_title",  # Reason: Static heading inside CaRevokeConfirmModal DialogFrame
        "ca_revoke_final_cancel",  # Reason: Button inside CaRevokeConfirmModal DialogActions
        "ca_revoke_final_confirm",  # Reason: Button inside CaRevokeConfirmModal DialogActions
        "vault_recovery_mismatch",  # Reason: Static line inside VaultRecoveryConfirmModal DialogBody; dialog text styling
        # Reason: DialogFrame + global Button styling for bws CLI install confirmation modal
        "bws_install_title",      # Reason: Static heading inside BwsInstallConfirmModal DialogFrame
        "bws_install_cancel",     # Reason: Button inside BwsInstallConfirmModal DialogActions
        "bws_install_confirm",    # Reason: Button inside BwsInstallConfirmModal DialogActions
        # link_button.tcss: Button.link-button (LinkButton)
        "fleet_copy_row",
        "fleet_copy_row_line",      # Reason: the same button on its own line
        "chip_state_all",           # Reason: a filter chip; styled by its chip classes
        "memory_prompt_accept",     # Reason: styled by MemoryPrompt's own DEFAULT_CSS
        "memory_prompt_dismiss",    # Reason: ActionButton; styled by components/action_button.tcss
        "fleet_refresh",
        # components/action_button.tcss: ActionButton (shared action style)
        "btn-drift-diff",
        # components/action_button.tcss: ActionButton (shared action style)
        "btn_enhance_ai",
        "btn_view_summary",
        # main_menu.tcss: MainMenuScreen #dashboard-content .action-card
        "card_keys",
        # db_vault.tcss: DbCoverageScreen .db-review-workspace
        "db_cov_workspace",
        # db_vault.tcss: DbCoverageScreen .db-review-tools
        "db_cov_review",
        # db_vault.tcss: DbCredentialScanScreen .db-review-workspace
        "db_scan_workspace",
        # db_vault.tcss: DbCredentialScanScreen .db-review-tools
        "db_scan_review",
        # db_vault.tcss: DbFleetScanScreen .db-review-workspace
        "fleet_db_workspace",
        # db_vault.tcss: DbFleetScanScreen .db-review-tools
        "fleet_db_review",
        # db_fleet_scan.py: one plain line below the table, Static's own look
        "fleet_db_reason",
        # provider_account_resources.tcss: .provider-account-workspace .provider-account-selection
        "ip_selected_context",
        "keychange-demo-note",  # Reason: Static; styled by .keychange-section-heading
        # memory_key_change.tcss: MemberKeyChangeScreen #keychange-btn-row Button
        "keychange-btn-cancel",
        "keychange-btn-confirm",
        # memory_summary.py: MemorySummaryScreen .memory-summary-heading
        "memory-summary-reader-heading",
        # memory.tcss: MemorySyncSetupScreen .msync_card_actions Button
        "msync_btn_remember",
        "msync_btn_move_to_vault",
        "msync_btn_open_vault",
        "msync_btn_enable",
        "msync_btn_unlock_vault",
        "msync_btn_retry",
        # provider_key_registry.tcss: .provider-key-workspace .provider-key-selection
        "provider_key_selection",
        # resource_workspaces.tcss: .provider-aux-workspace .provider-aux-selection
        "s3_selected_resource",
        "storage_selected_resource",
        # secrets.tcss: SecretsListScreen #secrets_list_toolbar Button
        "secrets_names_back",
        "secrets_names_refresh",
        # provider_lifecycle.tcss: .provider-lifecycle-workspace .provider-lifecycle-selection
        "snapshot_selected_context",
        # backup_workspaces.tcss: SnapshotManagerScreen .backup-action-panel
        "snapshots_cloud_actions",
        # vault.tcss: VaultScreen #vault_actions Button
        "vault_add_device",
        "vault_approve",
        "vault_auto_bind",
        "vault_check_link",
        "vault_confirm_identity",
        "vault_create",
        "vault_delete_key",
        "vault_delete_keys",
        "vault_devices",
        "vault_exposures",
        "vault_grants",
        "vault_import",
        "vault_recover",
        # Vault screen actions and the start over screen: found by id to show, enable or fill;
        # their look comes from the shared button, header and workspace rules.
        "vault_lost_devices",
        "vault_start_over",
        # The newer vault format's actions: found by id to show and enable them; their look
        # comes from the shared button, header and group rules.
        "vault_new_recovery_key",
        "vault_recover_vault",
        "vault_recovery_group",
        "vault_recovery_keys",
        "vault_remove_recovery_key",
        "vault_upgrade",
        "vault_key_label",  # Reason: the dialog's only Input; dialog input styling applies
        "first_recipients",  # Reason: text rows inside the dialog body; its styles apply
        "first_recipients_hint",  # Reason: one line in the dialog's status area
        "vrg_content",  # Reason: workspace content column; the workspace-content class styles it
        "vrg_go_on",  # Reason: Button in the screen's ActionRow; shared button styling
        "vrg_later",  # Reason: ActionButton in the same row; shared button styling
        "vdf_content",  # Reason: workspace content column; the workspace-content class styles it
        "vdf_keep",  # Reason: ActionButton in the screen's ActionRow; shared button styling
        "vdf_replace",  # Reason: Button in the same row; shared button styling
        "vault_recovery_sheet",  # Reason: Static line inside VaultRecoveryConfirmModal; dialog text styling
        "vault_question_later",  # Reason: Button in VaultQuestionModal's action row; shared dialog styling
        "vault_question_lines",  # Reason: Static in VaultQuestionModal's body; shared dialog styling
        "vault_question_owner",  # Reason: Static in VaultQuestionModal's status area; shared dialog styling
        "vault_question_remove",  # Reason: Button in VaultQuestionModal's action row; shared dialog styling
        "vault_question_typed",  # Reason: SecretInput in VaultQuestionModal; shared dialog input styling
        "vault_question_yes",  # Reason: Button in VaultQuestionModal's action row; shared dialog styling
        "vault_key_label_hint",  # Reason: Static line inside VaultRecoveryLabelModal; dialog text styling
        "vup_account",  # Reason: status line of VaultUpgradeScreen; styled by the screen-status class
        "vup_back",  # Reason: ActionButton in VaultUpgradeScreen's action row; shared button styling
        "vup_busy",  # Reason: BusyIndicator of VaultUpgradeScreen; shared indicator styling
        "vup_close",  # Reason: ActionButton in VaultUpgradeScreen's action row; shared button styling
        "vup_content",  # Reason: workspace content column of VaultUpgradeScreen; shared workspace styling
        "vup_continue",  # Reason: ActionButton in VaultUpgradeScreen's action row; shared button styling
        "vup_later",  # Reason: ActionButton in VaultUpgradeScreen's action row; shared button styling
        "vup_members",  # Reason: ActionButton in VaultUpgradeScreen's action row; shared button styling
        "vup_name",  # Reason: the screen's only Input; global input styling
        "vup_notice",  # Reason: line above the step of VaultUpgradeScreen; styled by the screen-description class
        "vup_retry",  # Reason: ActionButton in VaultUpgradeScreen's action row; shared button styling
        "vup_step",  # Reason: step line of VaultUpgradeScreen; styled by the screen-description class
        "vup_title",  # Reason: title of VaultUpgradeScreen; styled by the screen-title class
        "vup_upgrade",  # Reason: Button in VaultUpgradeScreen's action row; shared button styling
        "vkc_content",  # Reason: workspace content column of VaultKeepItemsScreen; shared workspace styling
        "vkc_continue",  # Reason: ActionButton in VaultKeepItemsScreen's action row; shared button styling
        "vkc_later",  # Reason: ActionButton in VaultKeepItemsScreen's action row; shared button styling
        "vso_account",
        "vso_actions",
        "vso_back",
        "vso_busy",
        "vso_cancel",
        "vso_close",
        "vso_content",
        "vso_continue",
        "vso_create",
        "vso_import",
        "vso_keep",
        "vso_memory",
        "vso_more",
        "vso_name",
        "vso_remove",
        "vso_retry",
        "vso_side_text",
        "vso_step",
        "vso_text",
        "vso_without",
        "vault_recovery_rotate",
        "vault_rename_key",
        "vault_reset",
        "vault_resolve_exposure",
        "vault_reveal",
        "vault_roster",
        "vault_rotate",
        "vault_rotate_exposure",
        "vault_setup",

        # Shared dialog type/region rules style these widgets; IDs remain
        # stable for callers and interaction tests without per-ID CSS.
        "discard-box",
        "discard-buttons",
        "discard-title",
        "power_confirm_container",
        "power_confirm_title",
        "power_confirm_message",
        "power_confirm_buttons",
        "confirm_clear_container",
        "confirm_clear_text",
        "confirm_clear_buttons",
        "vmc_container",
        "vmc_title",
        "vmc_body",
        "vmc_total",
        "vmc_buttons",
        "bkp_confirm_container",
        "bkp_confirm_title",
        "bkp_confirm_message",
        "bkp_confirm_buttons",
        "confirm_modal_container",
        "confirm_modal_title",
        "confirm_modal_message",
        "confirm_modal_buttons",
        "label_modal_container",
        "label_modal_title",
        "label_modal_hint",
        "label_input",
        "label_modal_error",
        "label_modal_buttons",
        "remediation_confirm_container",
        "remediation_confirm_header",
        "remediation_confirm_scroll",
        "remediation_confirm_command",
        "remediation_confirm_revert",
        "remediation_confirm_input",
        "remediation_confirm_buttons",
        "bw_passphrase_container",  # DialogFrame supplies bounded frame styling.
        "bw_passphrase_prompt",     # DialogBody supplies scrollable copy styling.
        "bw_passphrase_title",      # DialogFrame heading role supplies styling.
        "bw_unlock_container",      # DialogFrame supplies bounded frame styling.
        "bw_unlock_title",          # DialogFrame heading role supplies styling.
        "vault_rename_key_modal",    # DialogFrame supplies bounded frame styling.
        "vault_rename_key_input",    # DialogFrame status Input rule supplies styling.
        "vault_rename_key_buttons",  # DialogActions supplies the pinned button row.
        "vault_rename_key_cancel",   # DialogActions Button rule supplies styling.
        "vault_rename_key_save",     # DialogActions Button rule supplies styling.
        "vault_pubkey_modal",        # DialogFrame supplies bounded frame styling.
        "vault_pubkey_title",        # DialogFrame heading role supplies styling.
        "vault_pubkey_status",       # DialogBody supplies scrollable copy styling.
        "vault_pubkey_vault",        # DialogBody + base Select styling.
        "vault_pubkey_item",         # DialogBody + base Select styling.
        "vault_pubkey_cancel",       # DialogActions Button rule supplies styling.
        "vault_pubkey_confirm",      # DialogActions Button rule supplies styling.
        # ---- Cloud create & SSH key registration forms ----
        "aws_keys_hint",                # Reason: note Static; styled by compute_forms.tcss .note
        "btn_aws_refresh_keys",         # Reason: Button; styled by compute_forms.tcss + global Button
        "btn_hetzner_register_key",     # Reason: Button; styled by compute_forms.tcss + global Button
        "btn_ovh_register_key",         # Reason: Button; styled by compute_forms.tcss + global Button
        "hetzner_ssh_select_local_pub",  # Reason: Select inside .provider_key_editor; global Select + provider_key_registry.tcss
        "btn_hetzner_ssh_pick_vault",   # Reason: Button inside .provider_key_editor; provider_key_registry.tcss
        "ovh_ssh_select_local_pub",     # Reason: Select inside .provider_key_editor; global Select + provider_key_registry.tcss
        "btn_ovh_ssh_pick_vault",       # Reason: Button inside .provider_key_editor; provider_key_registry.tcss
        # ---- Account / profile widgets ----
        "account_info",         # Reason: Static label; inherits global Static styling
        "account_info_header",  # Reason: Static header; inherits global Static styling
        # ---- Secret fields ----
        # The inner Input of a SecretInput keeps the field's id so code reads it
        # unchanged; SecretInput's DEFAULT_CSS sizes it and the <id>_field
        # container carries the screen's layout rules.
        "enrol-pass1",
        "enrol-pass2",
        "input_passphrase",
        "input_passphrase_confirm",
        "ovh_input_client_secret",
        "vault_secret_input",
        # ---- Provider account pickers ----
        # AccountPicker styles itself through its DEFAULT_CSS and is hidden
        # unless the provider has several accounts.
        "billing_account",
        "cloud_create_account",
        "dns_account",
        "hetzner_create_account",
        "hetzner_ssh_keys_account",
        "ip_mgmt_account",
        "ovh_ssh_keys_account",
        "storage_account",
        # ---- Add-rule / add-path inline forms ----
        "add_rule_title",       # Reason: Static title inside inline form; no special styling needed
        # ---- AI screens — empty-state, fallback, picker, topup modals ----
        # All are VerticalScroll/Vertical containers or Static labels within
        # ModalScreen/Screen widgets that are fully styled by the surrounding
        # screen CSS.  No per-ID rule is needed.
        "ai_empty_body",
        "ai_empty_buttons",
        "ai_empty_container",
        "ai_empty_title",
        "ai_fallback_body",
        "ai_fallback_buttons",
        "ai_fallback_container",
        "ai_fallback_keep",
        "ai_fallback_no_alternate",
        "ai_fallback_reason",
        "ai_fallback_title",
        "ai_picker_body",
        "ai_picker_buttons",
        "ai_picker_container",
        "ai_picker_existing",
        "ai_picker_title",
        "ai_status",            # Reason: Dynamic status Static; styled by content text color
        "ai_topup_body",
        "ai_topup_buttons",
        "ai_topup_cancel",
        "ai_topup_container",
        "ai_topup_reason",
        "ai_topup_title",
        # ---- Attach-volume form ----
        "attach_vol_form",      # Reason: Form container; inherits .ip_form_panel-style via parent
        # ---- AWS create wizard sub-tables ----
        # Styled via the container rule (#aws_create_container DataTable) in CSS.
        "aws_amis_table",
        "aws_input_ami_search", # Reason: Input; inherits global Input + .setting_row Input
        "aws_input_name",       # Reason: Input; inherits global Input styling
        "aws_keys_table",       # Reason: DataTable; styled via #aws_create_container DataTable
        "aws_regions_table",    # Reason: DataTable; styled via #aws_create_container DataTable
        "aws_sg_table",         # Reason: DataTable; styled via #aws_create_container DataTable
        "aws_status_label",     # Reason: Dynamic status Static; updated at runtime, no static style
        "aws_subnets_table",    # Reason: DataTable; styled via #aws_create_container DataTable
        "aws_types_table",      # Reason: DataTable; styled via #aws_create_container DataTable
        # ---- Generic button IDs ----
        # All Button widgets inherit Textual's default Button styling + any
        # container-scoped rules (e.g. #s3_actions Button).  Per-button ID
        # rules are only added when a button needs a distinct appearance.
        "back",
        "backup_section_title", # Reason: Static section title; inherits global .section_header
        "backup_status",        # Reason: Dynamic status Static; no static styling
        "billing_title",        # Reason: Static title; inherits global heading style
        "btn_add",
        "btn_add_agent",
        "btn_add_key",
        "btn_add_mapping",
        "btn_add_path",
        "btn_add_rule",
        "btn_add_server",
        "btn_ai_analysis",
        "btn_ai_provider_reset",
        "btn_ai_servonaut_upgrade",
        "btn_allow",
        "btn_analyze",
        "btn_annotate",
        "btn_attach",
        "btn_aws_create_back",
        "btn_aws_create_submit",
        "btn_aws_mgr_new",
        "btn_aws_mgr_reboot",
        "btn_aws_mgr_refresh",
        "btn_aws_mgr_start",
        "btn_aws_mgr_stop",
        "btn_aws_mgr_terminate",
        "btn_back",
        "btn_backup_restore",
        "btn_ban",
        "btn_ban_ip",
        "btn_bkp_no",
        "btn_bkp_refresh",
        "btn_bkp_restore",
        "btn_bkp_yes",
        "btn_build_ai",
        "btn_cancel",
        "btn_cancel_attach",
        "btn_cancel_form",
        "btn_cancel_login",
        "btn_cancel_snapshot",
        "btn_clear",
        "btn_clear_module",
        "btn_close",
        "btn_configure_backup",
        "btn_confirm",
        "btn_confirm_attach",
        "btn_confirm_no",
        "btn_confirm_snapshot",
        "btn_confirm_yes",
        "btn_convs_archive",
        "btn_convs_delete",
        "btn_convs_export",
        "btn_convs_more",
        "btn_convs_open",
        "btn_convs_refresh",
        "btn_create",
        "btn_create_team",
        "btn_dangerous_cancel",
        "btn_dangerous_confirm",
        "btn_delete",
        "btn_delete_key",
        "btn_delete_rule",
        "btn_deny",
        "btn_detach",
        "btn_details",
        "btn-drift-ack",        # Reason: Button; inherits global Button styling
        "btn-drift-open-memory",  # Reason: ActionButton; styled by ActionRow
        "btn-drift-open-server",  # Reason: ActionButton; styled by ActionRow
        "btn-drift-open-sync",    # Reason: ActionButton; styled by ActionRow
        "btn-drift-refresh",    # Reason: Button; inherits global Button styling
        "btn-drift-unack",      # Reason: Button; inherits global Button styling
        "btn_edit",
        "btn_empty_add_key",
        "btn_empty_ollama",
        "btn_empty_probe",
        "btn_empty_subscribe",
        "btn_export",
        "btn-export-back",      # Reason: Button; inherits global Button styling
        "btn-export-open-sync",  # Reason: ActionButton; styled by ActionRow
        "btn-export-preset-30d",  # Reason: ActionButton; styled by ActionRow
        "btn-export-preset-7d",  # Reason: ActionButton; styled by ActionRow
        "btn-export-preset-90d",  # Reason: ActionButton; styled by ActionRow
        "btn-export-preset-all",  # Reason: ActionButton; styled by ActionRow
        "export-presets",       # Reason: ActionRow; styled by components/action_button.tcss and DEFAULT_CSS
        "btn_export_cancel",
        "btn_export_save",
        "btn-export-start",     # Reason: Button; inherits global Button styling
        "btn_fallback_keep",
        "btn_fetch_logs",
        "btn_filter_apply",
        "btn_filter_clear",
        # ---- Findings screens (proactive monitoring) ----
        # All Buttons; styled by the #findings_actions / #finding_detail_actions
        # container rules + global Button styling.
        "btn_finding_ack",
        "btn_finding_back",
        "btn_finding_open_ip_ban",      # Reason: ActionButton bridge; components/action_button.tcss
        "btn_finding_resolve",
        "btn_finding_revert",   # Undo button; inherits .finding_remediation_run + global Button styling
        "btn_finding_suppress",
        "finding_remediation_bridge",  # Reason: ActionRow bridge; inherits components/action_button.tcss + findings.tcss
        "btn_findings",         # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_use_vault_key",    # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_banner_scan",      # Reason: Fleet Memory ActionButton; styled by components/action_button.tcss
        "btn_empty_scan",       # Reason: Fleet Memory ActionButton; styled by components/action_button.tcss
        "auto_bind_all",       # Reason: ActionButton; styled by components/action_button.tcss
        "auto_bind_apply",       # Reason: ActionButton; styled by components/action_button.tcss
        "auto_bind_back",       # Reason: ActionButton; styled by components/action_button.tcss
        "auto_bind_fetch_keys",       # Reason: ActionButton; styled by components/action_button.tcss
        "auto_bind_none",       # Reason: ActionButton; styled by components/action_button.tcss
        "btn_db_creds",         # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_copy_id",          # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_copy_summary",     # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_live",             # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_edit_server_details",  # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_local_key",        # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_power_start",      # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_power_stop",       # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_power_reboot",     # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_files",            # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_console",          # Reason: server-actions ActionButton; styled by components/action_button.tcss
        "btn_findings_docs",            # Reason: ActionButton in FindingsScreen gate card; action_button.tcss
        "btn_findings_login",           # Reason: ActionButton in FindingsScreen gate card; action_button.tcss
        "btn_findings_open",
        "btn_findings_reconnect_relay",  # Reason: ActionButton in #findings_relay_bridge; action_button.tcss
        "btn_findings_refresh",
        "btn_findings_relay_settings",  # Reason: ActionButton in #findings_relay_bridge; action_button.tcss
        "btn_findings_scan",
        "btn_findings_severity_filter",
        "btn_findings_status_filter",
        "btn_findings_upgrade",         # Reason: ActionButton in FindingsScreen gate card; action_button.tcss
        "findings_relay_bridge",        # Reason: ActionRow bridge; inherits components/action_button.tcss + findings.tcss
        # Secrets setup workflow bridges; inherit global Button styling
        "conflict_intro",       # Reason: Static in the copy-conflict DialogBody; shared DialogFrame body styling
        "conflict_remember",    # Reason: Checkbox in the copy-conflict dialog status slot; global Checkbox styling
        "name_input",           # Reason: Input in the name prompt DialogBody; global Input styling
        "server_picker_filter", # Reason: Input in the server picker DialogBody; global Input styling
        "setup_back",                   # Reason: Button in #setup_buttons; styled by db_vault.tcss + global Button
        "setup_install_bws",            # Reason: Button in #secrets_setup_readiness; global Button styling
        "setup_open_login",             # Reason: Button in #setup_buttons; styled by db_vault.tcss + global Button
        "btn_hetzner_back",
        "btn_hetzner_create_back",
        "btn_hetzner_create_submit",
        "btn_hetzner_disable",
        # Image and network workspace ActionButtons use the shared action-row styling.
        # DNS actions inherit the ActionRow and ActionButton styles.
        "btn_hetzner_dns_back",
        "btn_hetzner_dns_create",
        "btn_hetzner_dns_inspect",
        "btn_hetzner_dns_pending",
        "btn_hetzner_dns_record_actions",
        "btn_hetzner_dns_refresh",
        "btn_hetzner_dns_zone_actions",
        "btn_hetzner_images_back",
        "btn_hetzner_images_inspect",
        "btn_hetzner_images_manage",
        "btn_hetzner_images_pending",
        "btn_hetzner_images_refresh",
        "btn_hetzner_networks_actions",
        "btn_hetzner_networks_back",
        "btn_hetzner_networks_check",
        "btn_hetzner_networks_inspect",
        "btn_hetzner_networks_new",
        "btn_hetzner_networks_refresh",
        # Network dialog actions and the server-action snapshot button use shared button styling.
        "btn_hetzner_network_action_back",
        "btn_hetzner_network_form_cancel",
        "btn_hetzner_network_review",
        "btn_hetzner_network_status_back",
        "btn_hetzner_snapshot_create",
        # Floating IP inventory uses the shared action row and account picker.
        "floating-ip-actions",
        "floating-ip-allocate",
        "floating-ip-back",
        "floating-ip-continue-move",
        "floating-ip-manage",
        "floating-ip-pending",
        "floating-ip-project",
        "floating-ip-refresh",
        # Floating IP forms and choices use screen-local DialogBody control rules.
        "floating-ip-assign",
        "floating-ip-destination",
        "floating-ip-family",
        "floating-ip-location",
        "floating-ip-move",
        "floating-ip-name",
        "floating-ip-pending-choice",
        "floating-ip-acknowledge",
        "floating-ip-protect",
        "floating-ip-release",
        "floating-ip-unassign",
        "floating-ip-review-instructions",  # Reason: Label in the shared DialogFrame status stack.
        "btn_hetzner_mgr_delete",
        "btn_hetzner_mgr_new",
        "btn_hetzner_mgr_power_off",
        "btn_hetzner_mgr_power_on",
        "btn_hetzner_mgr_reboot",
        "btn_hetzner_mgr_refresh",
        "btn_hetzner_mgr_shutdown",
        "btn_hetzner_save",
        "btn_hetzner_setup",
        "btn_hetzner_ssh_add",
        "btn_hetzner_ssh_back",
        "btn_hetzner_ssh_cancel",
        "btn_hetzner_ssh_delete",
        "btn_hetzner_ssh_refresh",
        "btn_hetzner_ssh_save",
        "btn_hetzner_test",
        "btn_invite",
        "btn_ipban_add",
        "btn_ipban_cancel",
        "btn_ipban_discover",
        "btn_ipban_edit",
        "btn_ipban_remove",
        "btn_ipban_save",
        "btn_label_cancel",
        "btn_label_save",
        "btn_list_agent",
        "btn_local_delete",
        "btn_local_more",
        "btn_local_open",
        "btn_local_refresh",
        "btn_logs",
        "btn_memory",
        "btn_move",
        "btn_move_confirm",
        "btn_msync_reload",
        "btn_msync_save",
        "btn_next_page",
        "btn_no",
        "btn_open",
        "btn_open_memory_sync_setup",
        "btn_ovh_back",
        "btn_ovh_disable",
        "btn_ovh_firewall",
        "btn_ovh_mgr_delete",
        "btn_ovh_mgr_new",
        "btn_ovh_mgr_reboot",
        "btn_ovh_mgr_refresh",
        "btn_ovh_mgr_start",
        "btn_ovh_mgr_stop",
        "btn_ovh_reinstall",
        "btn_ovh_request_ck",
        "btn_ovh_resize",
        "btn_ovh_save",
        "btn_ovh_setup",
        "btn_ovh_snapshots",
        "btn_ovh_test",
        "btn_passphrase_cancel",
        "btn_passphrase_ok",
        "btn_pick_existing",
        "btn_pick_servonaut",
        "btn_pin_key",
        "btn_power_confirm_no",
        "btn_power_confirm_yes",
        "btn_prev_page",
        "btn_pull_latest",
        "btn_push_new",
        "btn_rdns",
        "btn_rdns_cancel",
        "btn_rdns_delete",
        "btn_rdns_edit",
        "btn_rdns_reload",
        "btn_rdns_save",
        "btn_rdns_set",
        "btn_refresh",
        "btn_refresh_all",
        "btn_refresh_module",
        "btn_refresh_stale",
        "btn_refresh_view",
        "btn_refresh_zone",
        "btn_reinstall",
        "btn_remove",
        "btn_remove_server",
        "btn_rename",
        "btn_restore",
        "btn-row",              # Reason: Horizontal layout row for buttons; inherits layout
        "btn_row",              # Reason: Horizontal layout row for buttons; inherits layout
        "btn_s3_back",
        "btn_s3_cancel_bucket",
        "btn_s3_cancel_copy",
        "btn_s3_cancel_download",
        "btn_s3_cancel_move",
        "btn_s3_cancel_upload",
        "btn_s3_close_url",
        "btn_s3_copy",
        "btn_s3_delete",
        "btn_s3_do_copy",
        "btn_s3_do_download",
        "btn_s3_do_move",
        "btn_s3_do_upload",
        "btn_s3_download",
        "btn_s3_move",
        "btn_s3_new_bucket",
        "btn_s3_open",
        "btn_s3_refresh",
        "btn_s3_save_bucket",
        "btn_s3_share",
        "btn_s3_up",
        "btn_s3_upload",
        "btn_save",
        "btn_save_key",
        "btn_save_rule",
        "btn_save_server",
        "btn_save_team",
        "btn_save_vol",
        "btn_scan",
        "btn_scan_all",
        "btn_send_invite",
        "btn_set_default",
        "btn_settings_back", # Reason: Button; .settings_save_row Button rule covers it
        "btn_settings_save", # Reason: Button; .settings_save_row Button rule covers it
        "btn_share",
        "btn_snapshot",
        "btn_snapshot_manager",
        "btn_ssh",
        "btn_sync_now",
        "btn_toggle",
        "btn_toggle_auto_scan",
        "btn_tool_allow_all",
        "btn_tool_cancel",
        "btn_tool_confirm",
        "btn_topup_cancel",
        "btn_topup_large",
        "btn_topup_medium",
        "btn_topup_small",
        "btn_unban",
        "btn_upgrade",
        "btn_view_team",
        "btn_yes",
        # ---- Bug report modal ----
        "bug-report-content",   # Reason: Static/RichLog; inherits global text styling
        "bug-title-header",     # Reason: Static; inherits global heading style
        # ---- Generic cancel/confirm buttons ----
        "cancel",
        "cancel_button",
        "continue",
        "submit",
        # ---- Card layout widgets (action-list screen) ----
        "card_cloudtrail",      # Reason: Button/container card; styled via parent
        "card_cloudwatch",      # Reason: Button/container card; styled via parent
        "card_custom_servers",  # Reason: Button/container card; styled via parent
        "card_ip_ban",          # Reason: Button/container card; styled via parent
        "card_list",            # Reason: Button/container card; styled via parent
        "card_scan",            # Reason: Button/container card; styled via parent
        # ---- Channel selector (memory / notification) ----
        "channel-label",        # Reason: Static label; inherits global Static
        "channel-selector",     # Reason: Select widget; inherits global Select styling
        # ---- Checkboxes / toggles ----
        "checkboxes",           # Reason: Container; inherits layout
        "chk-include-config",   # Reason: Checkbox; inherits global Checkbox styling
        "chk-include-logs",     # Reason: Checkbox; inherits global Checkbox styling
        "chk-include-telemetry", # Reason: Checkbox; inherits global Checkbox styling
        # ---- Cloud-create screen ----
        "cloud_create_title",   # Reason: Static title; styled by ancestor container rule
        # ---- CloudWatch detail panel ----
        "cloudwatch_detail_text", # Reason: Static/RichLog inside styled #cloudwatch_detail
        # ---- Confirm/dialog modals ----
        "confirm_box",
        "confirm_btn_row",
        "confirm_clear_no",
        "confirm_clear_yes",
        "confirm_input",
        "confirm_message",
        "confirm_no_btn",
        "confirm_prompt",
        "confirm_yes_btn",
        # ---- Remediation confirm modal (Phase 3) ----
        # Shared DialogActions rules style all three remediation buttons.
        "remediation_confirm_cancel",
        "remediation_confirm_dry_run",
        "remediation_confirm_run",
        # ---- Consent screens ----
        "consent_body",
        "consent_buttons",
        "consent-container",    # Reason: Container; styled by parent screen
        "consent_container",
        "consent-copy",         # Reason: Static; inherits global Static
        "consent_details",
        "consent-title",        # Reason: Static; inherits global heading style
        "consent_title",
        "consent_update",
        "consequences_label",   # Reason: Static warning label; content-driven color
        # ---- Conversations screen ----
        "convs_actions",
        "convs_container",
        "convs_empty",
        "convs_filter",
        "convs_scroll",
        "convs_status",
        "convs_subtitle",
        "convs_table",
        "convs_tabs",
        "convs_title",
        "help_navigation_hint",  # Reason: Static; styled by the shared .screen-description class
        # ---- Copy-mode overlay ----
        "copy-mode-container",  # Reason: Container; styled by parent screen
        "copy-mode-hint",       # Reason: Static hint; inherits global Static
        "copy-mode-text",       # Reason: Static; inherits global Static
        # ---- Stats widgets ----
        # ---- Team / invite forms ----
        "create_team_form",     # Reason: Form container; inherits layout
        "create_vol_form",      # Reason: Form container; inherits layout
        # ---- CloudTrail filter inputs ----
        "ct_btn_back",
        "ct_btn_fetch",
        "ct_btn_next",
        "ct_btn_prev",
        "ct_filter_account",      # Reason: Filter grid cell; styled via #cloudtrail_filters
        "ct_filter_event_name",   # Reason: Filter row; inherits layout
        "ct_filter_region",
        "ct_filter_resource_type",
        "ct_filter_time_range",
        "ct_filter_username",
        "ct_select_event_name",   # Reason: Select; inherits global Select styling
        "ct_select_region",
        "ct_select_resource_type",
        "ct_select_time_range",
        "ct_select_username",
        "current_usage",          # Reason: Static usage label; inherits global Static
        # ---- CloudWatch filter inputs ----
        "cw_btn_back",
        "cw_btn_ban_ip",
        "cw_btn_fetch",
        "cw_btn_next",
        "cw_btn_prev",
        "cw_filter_log_group",    # Reason: filter cell; styled via #cloudwatch_filter_bar Vertical
        "cw_filter_pattern",
        "cw_filter_region",       # Reason: filter cell; styled via #cloudwatch_filter_bar Vertical
        "cw_filter_time_range",
        "cw_input_filter_pattern", # Reason: Input; inherits global Input styling
        "cw_select_log_group",
        "cw_select_region",
        "cw_select_time_range",
        # ---- Use Vault Key dialog ----
        "vault_bind_message",      # Reason: styled in VaultBindingModal.DEFAULT_CSS
        "vault_bind_scope",        # Reason: styled in VaultBindingModal.DEFAULT_CSS
        "vault_unsupported",       # Reason: one plain Static line below the styled title
        "vault_bind_trusted",      # Reason: styled in VaultBindingModal.DEFAULT_CSS
        "vault_bind_use_trusted",  # Reason: styled in VaultBindingModal.DEFAULT_CSS
        "vault_import_break_glass",  # Reason: Checkbox; styled in VaultImportModal.DEFAULT_CSS
        "vault_import_cidrs",  # Reason: Input; styled in VaultImportModal.DEFAULT_CSS
        # ---- Dangerous-confirm modal ----
        "dangerous_confirm_args",
        "dangerous_confirm_body",
        "dangerous_confirm_buttons",
        "dangerous_confirm_container",
        "dangerous_confirm_error",  # Reason: styled in DangerousToolConfirmModal.DEFAULT_CSS (hidden until .visible)
        "dangerous_confirm_input",
        "dangerous_confirm_title",
        # ---- Generic description/text ----
        "description",          # Reason: Static description; inherits global Static
        "diagnostics-status",   # Reason: Static status; inherits global Static
        # ---- DNS screen ----
        "dns_title",            # Reason: Static title; styled by ancestor container
        "domains_section_header", # Reason: Static section header; inherits .section_header
        # ---- Drift screen ----
        "drift-diff-close",       # Reason: Button; inherits global Button styling
        "drift-diff-content",     # Reason: Static/RichLog inside styled container
        "drift-diff-open-memory", # Reason: DialogActions Button; inherits global dialog action styling
        "drift-diff-open-server", # Reason: DialogActions Button; inherits global dialog action styling
        "drift-table",            # Reason: DataTable; styled via ancestor container rule
        # ---- Edit consent ----
        "edit-consent",         # Reason: Button; inherits global Button styling
        "enrol-btn-confirm",    # Reason: Button; inherits global Button styling
        "enrol-remember",       # Reason: Switch; inherits global Switch styling (row/label have #rules)
        "event_detail_text",    # Reason: Static inside styled #event_detail
        # ---- Export screen ----
        "export-from-input",    # Reason: Input; inherits global Input styling
        "export_modal",         # Reason: ModalScreen container; inherits modal styling
        "export_path_input",    # Reason: Input; inherits global Input styling
        "export-to-input",      # Reason: Input; inherits global Input styling
        # ---- Firewall screen ----
        "firewall_actions",     # Reason: Action row; inherits layout
        "firewall_status",      # Reason: Static status; inherits global Static
        "firewall_title",       # Reason: Static title; inherits global heading style
        # ---- Flavor table (Hetzner create) ----
        "flavors_table",        # Reason: DataTable; styled via #hetzner_create_container DataTable
        # ---- Fleet scan modal ----
        "fleet-scan-body",      # Reason: Static; inherits global Static
        "fleet-scan-failures",  # Reason: Static; inherits global Static
        "fleet-scan-modal",     # Reason: Modal container; inherits modal styling
        "fleet-scan-title",     # Reason: Static title; inherits global heading style
        # ---- Footer buttons row ----
        "footer-buttons",       # Reason: Horizontal layout row; inherits layout
        # ---- Hetzner create screen ----
        "hetzner_clone_status",  # Reason: Static; inherits global Static styling
        "hetzner_create_title",  # Reason: Static title; styled by ancestor container
        # DNS wizard inputs inherit shared dialog field and AccountPicker styles.
        "hetzner_dns_choice",
        "hetzner_dns_confirmation",
        "hetzner_dns_form_comment",
        "hetzner_dns_form_name",
        "hetzner_dns_form_records",
        "hetzner_dns_form_ttl",
        "hetzner_dns_form_type",
        "hetzner_dns_form_value",
        "hetzner_dns_project",
        # Pending DNS acknowledgement uses the shared DialogActions button sizing.
        "btn_hetzner_dns_acknowledge",
        # DNS and image inspections share the provider-inspect layout classes.
        "hetzner_dns_actions",
        "hetzner_dns_body",
        "hetzner_dns_detail",
        "hetzner_dns_detail_panel",
        "hetzner_dns_inspector",
        "hetzner_dns_rrsets",
        "hetzner_dns_status",
        "hetzner_dns_workspace",
        "hetzner_dns_zones",
        # Images, Storage Boxes, Volumes and Firewalls share the inspector layout classes.
        "hetzner_firewalls_actions",
        "hetzner_firewalls_body",
        "hetzner_firewalls_detail",
        "hetzner_firewalls_detail_panel",
        "hetzner_firewalls_project",
        "hetzner_firewalls_status",
        "hetzner_firewalls_table",
        "hetzner_firewalls_workspace",
        "hetzner_images_actions",
        "hetzner_images_body",
        "hetzner_images_detail",
        "hetzner_images_detail_panel",
        "hetzner_images_project",
        "hetzner_images_status",
        "hetzner_images_workspace",
        "hetzner_volumes_actions",
        "hetzner_volumes_body",
        "hetzner_volumes_detail",
        "hetzner_volumes_detail_panel",
        "hetzner_volumes_project",
        "hetzner_volumes_result",
        "hetzner_volumes_status",
        "hetzner_volumes_table",
        "hetzner_volumes_workspace",
        "storage_boxes_actions",
        "storage_boxes_body",
        "storage_boxes_detail",
        "storage_boxes_details",
        "storage_boxes_project",
        "storage_boxes_status",
        "storage_boxes_table",
        "storage_boxes_workspace",
        # Storage Box toolbar and dialog fields inherit their component styles.
        "btn_boxes_actions",
        "btn_boxes_back",
        "btn_boxes_create",
        "btn_boxes_inspect",
        "btn_boxes_pending",
        "btn_boxes_refresh",
        "btn_boxes_snapshots",
        "btn_boxes_subaccounts",
        "box_choice_select",
        "box_form_description",
        "box_form_home",
        "box_form_location",
        "box_form_location_code",
        "box_form_name",
        "box_form_schedule",
        "box_form_type",
        "box_review_content",
        "box_review_phrase",
        "box_secret_input",
        "hetzner_images_table",  # Reason: DataTable; styled via container rule
        "hetzner_input_local_ssh_key", # Reason: Input; inherits global Input styling
        "hetzner_input_name",
        "hetzner_input_s3_access_key", # Reason: Input; inherits global Input + .setting_row Input
        "hetzner_input_s3_endpoint_url",
        "hetzner_input_s3_region",
        "hetzner_input_s3_secret_key",
        "hetzner_input_token",
        "hetzner_input_username",
        "hetzner_keys_table",    # Reason: DataTable; styled via container rule
        "hetzner_locations_table",
        # hetzner_not_configured_error is now styled — shares a selector group
        # with #aws_not_configured_error in the styles bundle (round $error border).
        "hetzner_rebuild_server_select",  # Reason: Select; inherits global Select styling
        "hetzner_select_image",  # Reason: Select; inherits global Select styling
        "hetzner_select_location",
        "hetzner_select_remote_ssh_key",
        "hetzner_select_server_type",
        "hetzner_setup_header",  # Reason: Static; inherits global heading style
        "hetzner_ssh_input_name",
        "hetzner_ssh_input_public_key",
        "hetzner_status_label",  # Reason: Dynamic status; inherits global Static
        "hetzner_test_result",   # Reason: Static test output; inherits global Static
        "hetzner_types_table",   # Reason: DataTable; styled via container rule
        # Image dialogs use global Input and Checkbox styling.
        "hetzner_image_change_description",
        "hetzner_image_change_labels",
        "hetzner_image_description",
        "hetzner_snapshot_description",
        # Network dialogs inherit shared DialogBody and Static styling.
        "hetzner_network_action_target",
        "hetzner_network_form_status",
        "hetzner_network_form_target",
        "hetzner_network_pending_project",
        "images_table",          # Reason: DataTable; styled via container rule
        # ---- Settings Input widgets ----
        # All these are inside .setting_row containers which apply width/margin
        # via the .setting_row Input rule.  No per-input-ID rule needed.
        "input_abuseipdb_key",
        "input_action",
        "input_agent_key",
        "input_ai_anthropic_key",
        "input_ai_base_url",
        "input_ai_gemini_key",
        "input_ai_max_tokens",
        "input_ai_model",
        "input_ai_ollama_key",
        "input_ai_openai_key",
        "input_ai_provider",
        "input_ai_provider_preference",
        "input_ai_servonaut_status",
        "input_ai_temperature",
        "input_attach_instance_id",
        "input_aws_default_region",
        "input_aws_s3_access_key",
        "input_aws_s3_endpoint_url",
        "input_aws_s3_region",
        "input_aws_s3_secret_key",
        "input_cache_ttl",
        "input_default_key",
        "input_extra_ssh_options",
        "input_group",
        "input_host",
        "input_invite_email",
        "input_invite_role",
        "input_key_name",
        "input_mapping_instance",
        "input_mapping_key",
        "input_move_target",
        "input_name",
        "input_new_path",
        "input_port",
        "input_protocol",
        "input_provider",
        "input_public_key",
        "input_rdns",
        "input_rdns_hostname",
        "input_region",
        "input_sequence",
        "input_snapshot_name",
        "input_source",
        "input_ssh_key",
        "input_subdomain",
        "input_target",
        "input_team_name",
        "input_terminal",
        "input_theme",
        "input_ttl",
        "input_type",
        "input_username",
        "input_vol_name",
        "input_vol_region",
        "input_vol_size",
        "input_vol_type",
        # ---- Invite form ----
        "invite_form",          # Reason: Form container; inherits layout
        # ---- IP ban form fields ----
        "ipban_account_row",    # Reason: .setting_row Horizontal; shown only with several AWS accounts
        "ipban_input_ip_set_id",
        "ipban_input_ip_set_name",
        "ipban_input_nacl_id",
        "ipban_input_name",
        "ipban_input_rule_number_start",
        "ipban_input_sg_id",
        "ipban_select_account",
        "ipban_select_ip_set",
        "ipban_select_method",
        "ipban_select_nacl",
        "ipban_select_region",
        "ipban_select_sg",
        "ipban_select_waf_scope",
        "ip_mgmt_title",        # Reason: Static title; inherits global heading style
        # ---- Keys screen ----
        "keys_hint",            # Reason: Static hint; inherits global Static
        "keys_table",           # Reason: DataTable; styled via ancestor container
        # ---- Local snapshots screen ----
        "local_actions",
        "local_empty",
        "local_filter",
        "local_scroll",
        "local_status",
        "local_table",
        # ---- Login screen sub-containers ----
        "logged_in_container",  # Reason: Container; layout-only
        "logged_out_container", # Reason: Container; layout-only
        # ---- Manage-paths screen ----
        "manage_add_dir",
        "manage_add_file",
        "manage_browse",
        "manage_close",
        "manage_edit",
        "manage_remove",
        # ---- Team management ----
        "members_table",        # Reason: DataTable; styled via ancestor container
        # ---- Memory screens ----
        "memory-empty-state",       # Reason: Static; inherits global Static
        "memory-empty-state-label", # Reason: Static; inherits global Static
        "memory-opt-out-banner",    # Reason: Static; inherits global Static
        "memory-table",             # Reason: DataTable; styled via ancestor container
        "memory-notes-heading",     # Reason: Static heading; styled via .memory-section-heading
        "memory-findings-heading",  # Reason: Static heading; styled via .memory-section-heading
        "btn_memory_finding_back",  # Reason: Button; inherits global Button styling inside #memory-finding-actions
        # ---- Generic modal containers ----
        "modal_container",      # Reason: Modal container; styled by parent ModalScreen
        "modal_description",    # Reason: Static; inherits global Static
        "modal_title",          # Reason: Static; inherits global heading style
        "models_table",         # Reason: DataTable; styled via ancestor container
        # ---- Move form panel ----
        "move_form_panel",      # Reason: Form container; inherits .ip_form_panel parent
        "move_form_title",      # Reason: Static title; inherits global heading style
        # ---- Memory sync screen buttons ----
        "msync_btn_billing",
        "msync_btn_compare",
        "msync_btn_disable",
        "msync_btn_learn",
        "msync_btn_login",
        "msync_btn_forget",
        "msync_btn_rotate",
        "msync_btn_setup",
        "msync_btn_sync_now",
        # ---- No-auth / no-httpx notices ----
        "no_auth_notice",       # Reason: Static notice; inherits global Static
        "no_httpx_notice",      # Reason: Static notice; inherits global Static
        "no_project_error",     # Reason: Static error; inherits global Static
        # ---- OVH settings inputs ----
        "ovh_input_app_key",
        "ovh_input_app_secret",
        "ovh_input_consumer_key",
        "ovh_input_default_ssh_key",
        "ovh_input_default_username",
        "ovh_input_endpoint",
        "ovh_input_include_cloud",
        "ovh_input_include_dedicated",
        "ovh_input_include_vps",
        "ovh_input_project_ids",
        "ovh_input_s3_access_key", # Reason: Input; inherits global Input + .setting_row Input
        "ovh_input_s3_endpoint_url",
        "ovh_input_s3_region",
        "ovh_input_s3_secret_key",
        "ovh_setup_header",     # Reason: Static; inherits global heading style
        "ovh_ssh_keys_header",  # Reason: Static; styled by ancestor container rule
        "ovh_ssh_keys_project_label", # Reason: Static label; inherits global Static
        "ovh_status_label",     # Reason: Dynamic status; inherits global Static
        "ovh_test_result",      # Reason: Static test output; inherits global Static
        "ovh_validation_url",   # Reason: Static URL; inherits global Static
        # ---- Period selector ----
        # ---- PIN modal ----
        "pin_btn_cancel",
        "pin_btn_confirm",
        "pin_btn_row",
        "pin_modal_container",  # Reason: Modal container; styled by parent ModalScreen
        "pin_modal_field",      # Reason: Input; inherits global Input styling
        "pin_modal_title",      # Reason: Static; inherits global heading style
        "pin_value_input",      # Reason: Input; inherits global Input styling
        "plan_info",            # Reason: Static; inherits global Static
        "plan_offer",           # Reason: Static; inherits global Static
        "btn_open_billing",     # Reason: ActionButton; styled by components/action_button.tcss
        # ---- Preview widgets ----
        "preview",              # Reason: RichLog/Static; inherits global text styling
        "preview-scroll",       # Reason: ScrollableContainer; inherits layout
        # ---- Radio buttons ----
        "radio-backend",        # Reason: RadioButton; inherits global RadioButton styling
        "radio-github",
        # ---- RDNS screen ----
        "rdns_btn_row",
        "rdns_form",
        "rdns_form_ip_label",
        "rdns_form_panel",
        "rdns_form_title",
        "rdns_section_header",  # Reason: Static section header; inherits .section_header
        # ---- Receipt / billing rows ----
        "receipt-row",          # Reason: Horizontal layout row; inherits layout
        # ---- Record / DNS forms ----
        "record_form",
        "records_section_header", # Reason: Static section header; inherits .section_header
        # ---- Redact warning ----
        "redact-warning",       # Reason: Static warning; inherits global Static
        "refresh-preview",      # Reason: Button; inherits global Button styling
        # ---- Reinstall screen ----
        "reinstall_actions",
        "reinstall_description",
        "reinstall_hint",
        "reinstall_title",
        # ---- Resize screen ----
        "resize_actions",
        "resize_description",
        "resize_hint",
        "resize_title",
        # ---- Team management section labels ----
        "section_members",      # Reason: Static; inherits global Static
        "section_servers",
        "section_teams",
        "selected_zone",        # Reason: Static; inherits global Static
        "server_actions_row",   # Reason: Horizontal row; inherits layout
        "servers_table",        # Reason: DataTable; styled via ancestor container
        # ---- Settings toggle widgets ----
        "settings_chat_inject_server_memory", # Reason: Switch; inherits global Switch styling
        "settings_chat_keep_tool_results",
        "settings_msync_ai_mode",
        "settings_msync_auto_sync",
        "settings_msync_digest",
        "settings_msync_mercure",
        "settings_msync_status", # Reason: Static status; inherits global Static
        "severity_message",     # Reason: Static; inherits global Static
        # ---- Share screen ----
        # Share form / purge confirmation: laid out by the screens' DEFAULT_CSS.
        "memory-shared-source",     # Reason: Static; inherits global Static styling
        "memory-share-state",       # Reason: Static; inherits global Static styling
        "purge-btn-cancel",
        "purge-btn-confirm",
        "purge-text",
        "purge-title",
        "share-btn-purge",
        "share-btn-reshare",
        "share-btn-revoke",
        "share-btn-confirm",
        "share-modules-list",   # Reason: ListView; inherits layout
        "share_outer",          # Reason: Container; layout-only
        "share-role-select",    # Reason: Select; inherits global Select styling
        "share-team-select",
        "bulk-btn-cancel",      # Reason: Button; styled via #bulk-btn-row Button
        "bulk-btn-confirm",     # Reason: Button; styled via #bulk-btn-row Button
        "bulk-modules-list",    # Reason: SelectionList; inherits layout, like share-modules-list
        "bulk-role-select",     # Reason: Select; inherits global Select styling
        "bulk-team-select",     # Reason: Select; inherits global Select styling
        # ---- Snapshot form ----
        "snapshot_form",        # Reason: Form container; inherits layout
        "snapshots_title",      # Reason: Static title; inherits global heading style
        "spend_history",        # Reason: Static; inherits global Static
        # ---- Stats badges ----
        "stat-running",         # Reason: Static badge; styled by content text
        "stat-stopped",
        "stat-total",
        # ---- Storage screen ----
        "storage_actions",      # Reason: Action row; inherits layout
        "storage_title",        # Reason: Static title; inherits global heading style
        # ---- Submission error ----
        "submission-error",     # Reason: Static; inherits global Static
        # ---- Tab widgets ----
        "tab_cloud",            # Reason: Tab; inherits global Tab styling
        "tab_local",
        # ---- Team screen ----
        "team_actions_row",     # Reason: Horizontal row; inherits layout
        "team_header",          # Reason: Static; inherits global heading style
        "teams_table",          # Reason: DataTable; styled via ancestor container
        "title",                # Reason: Static title; inherits global heading style
        # ---- Tool-confirm modal ----
        "tool_confirm_args",
        "tool_confirm_body",
        "tool_confirm_buttons",
        "tool_confirm_container", # Reason: Shared DialogFrame styling
        "tool_confirm_title",
        # ---- Volumes table ----
        "volumes_table",        # Reason: DataTable; styled via ancestor container
        # ---- Team management (PR #26) ----
        # Widgets inside TeamManagementScreen / inline forms / modal dialogs;
        # all inherit Button, Input, Static, Select, or container styling
        # from their parent screen rules. None require per-ID overrides.
        "btn_cancel_change_role",
        "btn_cancel_create_team",
        "btn_cancel_invite",
        "btn_cancel_share",
        "btn_change_role",
        "btn_confirm_share",
        "btn_copy_url",
        "btn_resend",
        "btn_save_role",
        "btn_share_all",
        "btn_connect_shared",  # Reason: Button in the Teams #server_actions_row, like btn_share
        "cancel_btn",
        "change_role_header",
        "delete_btn",
        "input_share_port",
        "input_share_username",
        "members_section",
        "save_btn",
        "select_change_role",
        "select_invite_role",
        "select_share_instance",
        "servers_section",
        "team_mgmt_header",
        "teams_section",
        "agent_rules_section",  # Reason: card; styled by its .settings_section class
        "section_agent_rules",  # Reason: Static header; styled by .section_header
        "agent_rules_body",     # Reason: Static; inherits global Static
        # ---- BW SSH / SSH-ref integration (PR #27) ----
        # Bitwarden vault + SSH ref editor + verify modal. All inherit
        # parent screen / modal styling.
        "btn_bw_ssh_cancel",
        "btn_bw_ssh_edit",
        "btn_bw_ssh_save",
        "btn_manage_ssh_ref",
        "btn_ssh_verify_cancel",
        "btn_ssh_verify_confirm",
        "btn_verify_ssh",
        "bw_ssh_default_collection_id",
        "bw_ssh_vault_actions",
        "bw_ssh_vault_status",
        "bw_ssh_vault_title",
        "bw_ssh_vault_url",
        "collection_id",
        "item_id",
        "ssh_ref_editor_help",
        "ssh_ref_editor_title",
        "ssh_ref_fields",
        "vault_url",
        # ---- Config sync push/pull screens (PR #26 — companion to teams) ----
        "btn_cancel_pull_config",
        "btn_cancel_push_config",
        "btn_confirm_pull_config",
        "btn_confirm_push_config",
        "btn_pull_config",
        "btn_push_config",
        "config_actions_row",
        "configs_hint",
        "configs_section",
        "configs_table",
        "input_push_description",
        "pull_config_form",
        "pull_config_preview",
        "pull_config_warning",
        "push_config_form",
        "push_config_preview",
        "section_configs",
        # Push form's custom-server picker: buttons and the label inherit the
        # form's .form_actions_row / Static styling; the list has its own rule.
        "btn_push_servers_all",
        "btn_push_servers_none",
        "push_config_server_actions",
        "push_config_servers_label",
        # Share All confirmation (ShareServersConfirmModal): buttons inherit the
        # #share_confirm_pick / #share_confirm_actions rows in its DEFAULT_CSS.
        "share_confirm_all",
        "share_confirm_none",
        "share_confirm_share",
        # Bulk confirmation controls inherit the modal's Button/Input/Static
        # styling; layout is owned by #bulk_action_modal/body in DEFAULT_CSS.
        "bulk_action_cancel",
        "bulk_action_submit",
        "bulk_action_confirm_input",
        "bulk_action_prompt",
        # Duplicate-copies button; it inherits the modal's Button styling.
        "bulk_action_preset",
        # The removal row uses .add_row Button sizing; the busy line styles
        # itself through BusyIndicator.DEFAULT_CSS.
        "btn_remove_servers",
        "team_servers_busy",
        # Read spinners use BusyIndicator.DEFAULT_CSS for height, color and
        # active/idle display; their ID is only a BusyWork lookup hook.
        "read_loading",
        # ---- Settings refactor (master/detail panels, screens/settings/**) ----
        # Panel root containers carry the .settings-panel class (styled in
        # app.css); form Inputs/Selects/Switches sit in .setting_row and inherit
        # global widget styling; Buttons inherit global Button styling; dynamic
        # status/label Statics are content-styled. Panel-scoped layout rules live
        # in each panel class DEFAULT_CSS. None require a per-ID app.css rule.
        'ai_chat',
        'ai_chat_chat_system_prompt',
        'ai_chat_chunk_size',
        'ai_chat_auto_approve_warning',
        'ai_chat_guard_warning',
        'ai_chat_inject_server_memory',
        'ai_chat_keep_tool_results',
        'ai_chat_max_history_messages',
        'ai_chat_max_tool_iterations',
        'ai_chat_max_tool_rounds',
        'ai_chat_memory_scope_note',
        'ai_chat_memory_scope_row',
        'btn_ai_chat_include_team_memory',
        'ai_chat_system_prompt',
        'ai_chat_tool_auto_approve',
        'ai_chat_tool_guard_level',
        'ai_provider',
        'ai_provider_anthropic_key',
        'ai_provider_base_url',
        'ai_provider_gemini_key',
        'ai_provider_max_tokens',
        'ai_provider_model',
        'ai_provider_ollama_key',
        'ai_provider_openai_key',
        'ai_provider_pref_select',
        'ai_provider_provider',
        'ai_provider_servonaut_status',
        'ai_provider_temperature',
        'ai_provider_upgrade',
        'appearance_busy',  # Reason: BusyIndicator; styled by its own DEFAULT_CSS
        'appearance',  # Reason: settings panel root; sized by .settings-panel
        'aws',
        'aws_audit_path',
        'aws_cache_path',
        'aws_cache_ttl',
        'aws_ctrl_external_id',
        'aws_ctrl_role_arn',
        'aws_ctrl_session_name',
        'aws_default_region',
        'aws_enabled',
        'aws_mutate_role_arn',
        'aws_s3_access_key',
        'aws_s3_endpoint_url',
        'aws_s3_region',
        'aws_s3_secret_key',
        'azure',
        'azure_enabled',
        'azure_resource_groups',
        'azure_subscription_ids',
        'backups',
        'backups_open_restore',
        'btn_team_option_allow',
        'btn_team_option_refuse',
        'conn_team_option_text',
        'conn_team_options_table',
        'btn_profile_add',
        'btn_profile_cancel',
        'btn_profile_edit',
        'btn_profile_remove',
        'btn_profile_save',
        'btn_rule_add',
        'btn_rule_cancel',
        'btn_rule_edit',
        'btn_rule_remove',
        'btn_rule_save',
        'bw_ssh',
        'bw_ssh_status',
        'cloudtrail',
        'cloudtrail_default_lookback_hours',
        'cloudtrail_default_lookback_minutes',
        'cloudtrail_default_region',
        'cloudtrail_max_events',
        'cloudwatch',
        'cloudwatch_default_region',
        'cloudwatch_log_group_prefix',
        'cloudwatch_max_events',
        'conn_profiles_table',
        'conn_rules_table',
        'connections',
        'custom_servers',
        'custom_servers_count',
        'discard-cancel',
        'discard-confirm',
        'discard-message',
        'gcp',
        'gcp_enabled',
        # Google Cloud account buttons: .accounts-action / .gcp-account-form-action
        'btn_gcp_account_add',
        'btn_gcp_account_cancel',
        'btn_gcp_account_edit',
        'btn_gcp_account_remove',
        'btn_gcp_account_save',
        'btn_gcp_account_test',
        'general',
        'general_cache_ttl',
        'general_default_key',
        'general_terminal',
        'general_username',
        'hetzner',
        'hetzner_audit_path',
        'hetzner_cache_path',
        'hetzner_cache_ttl',
        'hetzner_cost_alert_threshold',
        'hetzner_enabled',
        'hetzner_require_ssh_keys',
        'history_paths',
        'updates',  # Reason: PanelSpec id in settings registry; panel widgets styled in settings_updates.tcss
        'hp_chat_history_path',
        'hp_command_history_path',
        'hp_keyword_store_path',
        'hp_max_command_history',
        'ip_ban',
        'ip_lookup',
        'ip_lookup_abuseipdb_key',
        'log_viewer',
        'lv_console_colours',
        'lv_custom_paths',
        'lv_default_paths',
        'lv_max_lines',
        'lv_scan_directories',
        'lv_scan_max_depth',
        'lv_tail_lines',
        'mcp',
        'mcp_allow_destructive',
        'mcp_allowlist',
        'mcp_audit_path',
        'mcp_blocklist',
        'mcp_blocklist_warn',
        'mcp_destructive_warn',
        'mcp_guard_level',
        'mcp_guard_warn',
        'mcp_max_output_lines',
        'memory',
        'memory_auto_scan_enabled',
        'memory_auto_scan_interval',
        'memory_disabled_modules',
        'memory_enabled',
        'memory_findings_confidence',
        'memory_findings_index_char_cap',
        'memory_findings_sync',
        'memory_first_connect_reprompt',
        'memory_per_server_summary',
        'memory_redaction_enabled',
        'memory_snapshot_stale',
        'memory_sync',
        'memory_sync_encryption',
        'memory_ttl_overrides',
        'msync_ai_mode',
        'msync_digest',
        'msync_mercure',
        'msync_status_note',
        'open_custom_servers',
        'ovh',
        'ovh_audit_path',
        'ovh_btn_setup',
        'ovh_cost_currency',
        'ovh_cost_threshold',
        'ovh_enabled',
        'ovh_status_display',
        'pf_bastion_host',
        'pf_bastion_key',
        'pf_bastion_user',
        'pf_extra_ssh_options',
        'pf_name',
        'pf_proxy_command',
        'pf_ssh_port',
        'pf_username',
        'profile_form',
        'profile_form_title',
        'relay',
        'relay_ai_tool_auto_approve',
        'relay_auto_approve_warn',
        'relay_base_url',
        'relay_heartbeat_interval',
        'relay_mercure_url',
        'rl_match_conditions',
        'rl_name',
        'rl_profile_name',
        'rule_form',
        'rule_form_title',
        'scan',
        'scan_btn_add_rule',
        'scan_default_paths_editor',
        'scan_new_rule_name',
        'scan_rules_container',
        'ssh_keys',
        'ssh_keys_count',
        'ssh_keys_open',
        # Reason: Shared DialogActions rules style the cleanup buttons.
        'vmc_keep',
        'vmc_remove',
        'voice',
        'voice_auto_submit',
        'voice_btn_copy_install',
        'voice_btn_prune',
        # Reason: ProgressBar; inherits global ProgressBar styling, laid out
        # by the #voice_download_row rule in VoicePanel.DEFAULT_CSS.
        'voice_download_bar',
        'voice_btn_copy_portaudio',
        'voice_btn_download',
        'voice_btn_install',
        'voice_btn_recheck',
        'voice_btn_remove_model',
        # Reason: managed-runtime actions; laid out by .voice-action-row in
        # VoicePanel.DEFAULT_CSS like every other setup button.
        'voice_btn_remove_runtime',
        'voice_btn_repair_runtime',
        'voice_enabled',
        'voice_input_device',
        'voice_language',
        'voice_max_recording_seconds',
        'voice_engine',
        'voice_engine_summary',
        'voice_latency',
        'voice_model_size',
        # Reason: readiness rows are mounted at runtime and styled by the
        # .voice-req-* / .voice-action-row classes in VoicePanel.DEFAULT_CSS.
        'voice_requirements',
        # ---- Spoken replies (voice output) ----
        'voice_tts_enabled',      # Reason: Switch; inherits global Switch styling (.setting_row)
        'voice_tts_voice',        # Reason: Select; inherits global Select styling (.setting_row)
        'voice_tts_speed',        # Reason: Input; inherits global Input styling (.setting_row)
        'voice_output_device',    # Reason: Input; inherits global Input styling (.setting_row)
        'voice_btn_tts_download', # Reason: Button; laid out by .voice-action-row in VoicePanel.DEFAULT_CSS
        'voice_btn_tts_install',  # Reason: Button; laid out by .voice-action-row in VoicePanel.DEFAULT_CSS
        'voice_btn_tts_remove',   # Reason: Button; laid out by .voice-action-row in VoicePanel.DEFAULT_CSS
        # ---- Conversation mode (hands-free loop) ----
        'voice_conversation_mode',          # Reason: Switch; inherits global Switch styling (.setting_row)
        'voice_vad_silence_ms',             # Reason: Input; inherits global Input styling (.setting_row)
        'voice_conversation_idle_seconds',  # Reason: Input; inherits global Input styling (.setting_row)
        'voice_barge_in',                   # Reason: Switch; inherits global Switch styling (.setting_row)
        # Reason: Vertical container; its rows carry the .voice-req-* /
        # .voice-action-row classes styled in VoicePanel.DEFAULT_CSS.
        'voice_vad_requirements',
        'voice_btn_vad_download', # Reason: Button; laid out by .voice-action-row in VoicePanel.DEFAULT_CSS
        'voice_btn_vad_remove',   # Reason: Button; laid out by .voice-action-row in VoicePanel.DEFAULT_CSS
        # Reason: spoken-replies readiness rows are mounted at runtime and
        # styled by the .voice-req-* / .voice-action-row classes in
        # VoicePanel.DEFAULT_CSS, same as voice_requirements above.
        'voice_tts_requirements',
        # ---- Bitwarden SSH picker / unlock modals ----
        # Buttons inherit global Button styling; Inputs inherit global Input
        # styling; the Checkboxes inherit global Checkbox styling; the dynamic
        # Static lines are content-colored at runtime. The structural
        # containers/titles/body/table DO have #id rules in secrets.tcss.
        'btn_bw_unlock',          # Reason: Button; inherits global Button styling
        'bw_cancel_btn',          # Reason: Button; inherits global Button styling
        'bw_close_btn',           # Reason: Button; inherits global Button styling
        'bw_unlock_btn',          # Reason: Button; inherits global Button styling
        'bw_picker_cancel',       # Reason: Button; inherits global Button styling
        'bw_picker_close',        # Reason: Button; inherits global Button styling
        'bw_master_pw',           # Reason: Input; inherits global Input styling
        'bw_picker_search',       # Reason: Input; inherits global Input styling
        'bw_ssh_vault_folder',    # Reason: Input; inherits global Input styling (.setting_row)
        'bw_remember',            # Reason: Checkbox; inherits global Checkbox styling
        'bw_unlock_scope',        # Reason: Static note; dimmed by markup, inherits body copy styling
        'bw_picker_folder_toggle',  # Reason: Checkbox; inherits global Checkbox styling
        'bw_session_status',      # Reason: Dynamic status Static; content-colored at runtime
        'ssh_ref_selected',       # Reason: Dynamic Static; content-colored at runtime
        'pick_btn',               # Reason: Button; inherits global Button styling
        'ssh_ref_advanced',       # Reason: Collapsible; inherits global Collapsible styling
        'btn_bw_vault_refresh',   # Reason: Button; styled via #bw_vault_mgr_actions Button
        'btn_bw_vault_open',      # Reason: Button; styled via #bw_vault_mgr_actions Button
        'btn_bw_vault_edit',      # Reason: Button; styled via #bw_vault_mgr_actions Button
        'btn_bw_vault_import',    # Reason: Button; styled via #bw_vault_mgr_actions Button
        'btn_bw_vault_login',     # Reason: ActionButton; styled via components/action_button.tcss
        'btn_bw_vault_upgrade',   # Reason: ActionButton; styled via components/action_button.tcss
        'btn_bw_vault_unlock',    # Reason: ActionButton; styled via components/action_button.tcss
        'btn_bw_vault_migrate',   # Reason: ActionButton; styled via #bw_vault_mgr_actions / action_button.tcss
        'bw_ref_picker_select',   # Reason: Select; inherits global Select styling inside DialogBody
        'bw_vault_target_select',  # Reason: Select; inherits global Select styling inside DialogBody
        # ---- Bitwarden key-import flow modals ----
        'bw_dir_input',           # Reason: Input; inherits global Input styling
        'bw_dir_select_btn',      # Reason: Button; styled via .bw_dir_actions Button
        'bw_dir_cancel_btn',      # Reason: Button; styled via .bw_dir_actions Button
        'bw_passphrase_input',    # Reason: Input; inherits global Input styling
        'bw_passphrase_unlock_btn',  # Reason: Button; styled via .bw_passphrase_actions Button
        'bw_passphrase_skip_btn',    # Reason: Button; styled via .bw_passphrase_actions Button
        'bw_import_btn',          # Reason: Button; styled via .bw_import_actions Button
        'bw_import_cancel_btn',   # Reason: Button; styled via .bw_import_actions Button
        # ---- DB-vault management modals (label prompt + remove confirm) ----
        # Containers + button rows are styled in each modal's DEFAULT_CSS; these
        # leaf widgets inherit global Button/Input/Static/Checkbox styling.
        'db_label_modal_title',   # Reason: Static title; inherits global Static styling
        'db_label_modal_hint',    # Reason: Static hint; inherits global Static styling
        'db_label_input',         # Reason: Input; inherits global Input styling
        'btn_db_label_store',     # Reason: Button; styled via #db_label_modal_buttons Button
        'btn_db_label_cancel',    # Reason: Button; styled via #db_label_modal_buttons Button
        'db_remove_modal_title',  # Reason: Static title; inherits global Static styling
        'db_remove_modal_body',   # Reason: Static body; inherits global Static styling
        'db_remove_delete_secret',  # Reason: Checkbox; inherits global Checkbox styling
        'btn_db_remove_confirm',  # Reason: Button; styled via #db_remove_buttons Button
        'btn_db_remove_cancel',   # Reason: Button; styled via #db_remove_buttons Button
    ]
)


def _collect_screen_ids() -> list[str]:
    """Return all ``id="..."`` values found in screen Python files."""
    id_pattern = re.compile(r'id="([^"]+)"')
    ids: set[str] = set()
    for py_file in (*SCREENS_DIR.rglob("*.py"), *_widget_files()):
        text = py_file.read_text(encoding="utf-8")
        ids.update(id_pattern.findall(text))
    if (SCREENS_DIR / "_server_page_actions.py").is_file():  # not in a test's own folder
        ids.update(_ids_from_tables())
    return sorted(ids)


def _ids_from_tables() -> set[str]:
    """The ids two screens take from a list of their actions and blocks, not from an ``id="..."``."""
    from servonaut.screens._fleet_actions import FLEET_ACTIONS
    from servonaut.screens._server_page_actions import SERVER_ACTIONS, SERVER_BLOCKS

    buttons = {button for action in (*FLEET_ACTIONS, *SERVER_ACTIONS) for button in action.buttons}
    return buttons | {block.widget_id for block in SERVER_BLOCKS}


def _css_text() -> str:
    """Return the full stylesheet bundle plus any per-widget ``DEFAULT_CSS`` declared in screens.

    The settings panels (``screens/settings/**``) deliberately keep their
    panel-scoped rules in each class's ``DEFAULT_CSS`` rather than the main
    stylesheet, to avoid edit contention on the shared stylesheet.  Those
    blocks are valid CSS coverage, so we concatenate them here before checking
    for ``#id`` rules.
    """
    parts = [f.read_text(encoding="utf-8") for f in CSS_FILES]
    for py_file in SCREENS_DIR.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        for match in re.finditer(r'DEFAULT_CSS\s*=\s*("""|\'\'\')', text):
            quote = match.group(1)
            start = match.end()
            end = text.find(quote, start)
            if end != -1:
                parts.append(text[start:end])
    return "\n".join(parts)


def _nonempty_style(css: str, selector: str) -> bool:
    """Match only an audited flat selector with actual declarations."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    for header, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        selectors = {" ".join(part.split()) for part in header.split(",")}
        if selector in selectors and re.search(r"[\w-]+\s*:\s*[^;{}]+;", body):
            return True
    return False


class _AuditedStyleProof:
    """Small source proof for the explicitly audited screen composition shapes."""

    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        imports = [(node.module, alias.name, alias.asname or alias.name)
                   for node in tree.body if isinstance(node, ast.ImportFrom) for alias in node.names]
        self.names = {(module, name): local for module, name, local in imports
                      if sum(local == other for _, _, other in imports) == 1}
        self.shadowed = {node.id for node in ast.walk(tree)
                         if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
        self.shadowed.update(node.name for node in ast.walk(tree)
                             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
        self.shadowed.update(node.arg for node in ast.walk(tree) if isinstance(node, ast.arg))

    def named(self, node: ast.AST, module: str, name: str) -> bool:
        local = self.names.get((module, name))
        return (local is not None and local not in self.shadowed and isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name) and node.func.id == local)

    @staticmethod
    def literal(node: ast.Call, keyword: str) -> str | None:
        return next((item.value.value for item in node.keywords if item.arg == keyword
                     and isinstance(item.value, ast.Constant) and isinstance(item.value.value, str)), None)

    def enclosing(self, node: ast.AST, kind: type) -> ast.AST | None:
        while (node := self.parents.get(node)) is not None:
            if isinstance(node, kind):
                return node
        return None

    def owner(self, node: ast.AST) -> str | None:
        owner = self.enclosing(node, ast.ClassDef)
        local = self.names.get(("servonaut.widgets.workspace", "WorkspaceScreen"))
        if (owner is not None and local is not None and local not in self.shadowed
                and any(isinstance(base, ast.Name) and base.id == local for base in owner.bases)):
            return owner.name
        return None

    def containers(self, node: ast.Call) -> list[ast.Call] | None:
        """Only positional constructors and with-block containers in compose."""
        result = []
        yielded = False
        while True:
            child, node = node, self.parents.get(node)
            if node is None:
                return None
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return result if node.name == "compose" and yielded else None
            if isinstance(node, ast.Yield):
                yielded = True
            if isinstance(node, (ast.List, ast.Tuple, ast.Dict, ast.Starred, ast.Assign, ast.AnnAssign)):
                return None
            if isinstance(node, ast.Call) and child not in node.args:
                return None
            if isinstance(node, ast.With) and len(node.items) != 1:
                return None
            calls = [node] if isinstance(node, ast.Call) else (
                [item.context_expr for item in node.items] if isinstance(node, ast.With) else []
            )
            for call in calls:
                if not any(self.named(call, "textual.containers", name)
                           for name in ("Container", "Horizontal", "Vertical", "VerticalScroll", "ScrollableContainer")):
                    return None
                result.append(call)


# Exact screen/type/class/ancestor contracts; this is not a selector engine.
# Ancestor tokens run from nearest to farthest. A plain/global Button never
# satisfies these contracts merely by being a Button.
_AUDITED_SCOPED_RULES = (
    ("VaultScreen", "Button", None, (("id", "vault_actions"),), "VaultScreen #vault_actions Button"),
    ("BrowseRemoteScreen", "Button", None, (("id", "browse_actions"),), "BrowseRemoteScreen #browse_actions Button"),
    ("LoginScreen", "Button", None, (("id", "login_actions"),), "LoginScreen #login_actions Button"),
    ("DbCoverageScreen", "Button", None, (("classes", "db-action-row"),), "DbCoverageScreen .db-action-row Button"),
    ("IPBanScreen", "Button", None, (("id", "ip_ban_selection_actions"),), "IPBanScreen #ip_ban_selection_actions Button"),
    ("ShareInstanceScreen", "Button", None, (("id", "share-btn-row"),), "ShareInstanceScreen #share-btn-row Button"),
    ("ShareInstanceScreen", "Button", None, (("id", "share-existing-row"),), "ShareInstanceScreen #share-existing-row Button"),
    ("ServerActionsScreen", "Static", "sa-section", (("id", "sa-detail"),), "#sa-detail .sa-section"),
    ("OVHResizeScreen", "Static", "provider_instance_context", (), "OVHResizeScreen .provider_instance_context"),
    ("OVHReinstallScreen", "Static", "provider_instance_context", (), "OVHReinstallScreen .provider_instance_context"),
    ("MemoryScreen", "Button", None, (("classes", "memory-row-buttons"), ("id", "memory-summary-row")), "MemoryScreen #memory-summary-row .memory-row-buttons Button"),
    ("MemoryScreen", "Button", None, (("classes", "memory-row-buttons"), ("id", "memory-ai-row")), "MemoryScreen #memory-ai-row .memory-row-buttons Button"),
)


def _declared_memory_css(py_file: pathlib.Path, proof: _AuditedStyleProof) -> str:
    """Honor only the two screens' literal, declared extra CSS_PATH entry."""
    owner = {"memory.py": "MemoryScreen", "fleet_memory.py": "FleetMemoryScreen"}.get(py_file.name)
    path_name = proof.names.get(("pathlib", "Path"))
    bundle_name = proof.names.get(("servonaut.styles", "CSS_FILES"))
    if (owner is None or path_name is None or bundle_name is None
            or {path_name, bundle_name} & proof.shadowed):
        return ""
    expected = ast.parse(
        f'[*{bundle_name}, {path_name}(__file__).parent.parent / "memory_screen.tcss"]', mode="eval"
    ).body
    classes = [node for node in proof.tree.body if isinstance(node, ast.ClassDef) and node.name == owner]
    if len(classes) != 1:
        return ""
    declarations = [node.value for node in classes[0].body if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "CSS_PATH" for target in node.targets)]
    if len(declarations) != 1 or ast.dump(declarations[0]) != ast.dump(expected):
        return ""
    return (py_file.parent.parent / "memory_screen.tcss").read_text(encoding="utf-8")


def _sync_factory_calls(proof: _AuditedStyleProof, css: str) -> set[ast.Call]:
    """Prove only the three named values and one optional status-card action."""
    styled: set[ast.Call] = set()
    owners = [node for node in proof.tree.body if isinstance(node, ast.ClassDef)
              and node.name == "MemorySyncSetupScreen"]
    if len(owners) != 1:
        return styled
    owner = owners[0]
    helpers = [node for node in owner.body if isinstance(node, ast.FunctionDef) and node.name == "_kv_row"]
    if (len(helpers) == 1 and len(helpers[0].body) == 1
            and any(arg.arg == "value_id" for arg in helpers[0].args.kwonlyargs)
            and not any(isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store)
                        and node.attr == "_kv_row" for node in ast.walk(proof.tree))):
        returned = helpers[0].body[0]
        value = returned.value if isinstance(returned, ast.Return) else None
        if (proof.named(value, "textual.containers", "Horizontal") and len(value.args) == 2
                and proof.named(value.args[1], "textual.widgets", "Static")
                and proof.literal(value.args[1], "classes") == "msync_kv_value"
                and any(item.arg == "id" and isinstance(item.value, ast.Name) and item.value.id == "value_id"
                        for item in value.args[1].keywords)
                and _nonempty_style(css, "MemorySyncSetupScreen .msync_kv_value")):
            for call in ast.walk(owner):
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and isinstance(call.func.value, ast.Name) and call.func.value.id == "self"
                        and call.func.attr == "_kv_row"
                        and proof.owner(call) == "MemorySyncSetupScreen"
                        and proof.literal(call, "value_id") in {
                            "msync_last_sync_value", "msync_quota_value", "msync_pending_value"}):
                    styled.add(call)

    methods = [node for node in owner.body if isinstance(node, ast.FunctionDef) and node.name == "_build_status_card"]
    if len(methods) != 1 or not _nonempty_style(css, "MemorySyncSetupScreen .msync_configured_actions Button"):
        return styled
    method = methods[0]
    names = [node for node in ast.walk(method) if isinstance(node, ast.Name) and node.id == "actions_children"]
    stores = [node for node in names if isinstance(node.ctx, ast.Store)]
    if len(stores) != 1:
        return styled
    assignment = proof.parents[stores[0]]
    if not (isinstance(assignment, (ast.Assign, ast.AnnAssign)) and isinstance(assignment.value, ast.List)
            and all(proof.named(child, "textual.widgets", "Button") for child in assignment.value.elts)):
        return styled
    allowed = {stores[0]}
    appended = []
    expanded = 0
    for name in names:
        parent = proof.parents[name]
        if isinstance(parent, ast.Attribute) and parent.value is name and parent.attr == "append":
            call = proof.parents[parent]
            if (isinstance(call, ast.Call) and len(call.args) == 1 and not call.keywords
                    and proof.named(call.args[0], "textual.widgets", "Button")):
                appended.append(call.args[0])
                allowed.add(name)
        elif isinstance(parent, ast.Starred):
            call = proof.parents[parent]
            if (proof.named(call, "textual.containers", "Horizontal")
                    and proof.literal(call, "classes") == "msync_card_actions msync_configured_actions"):
                expanded += 1
                allowed.add(name)
        elif isinstance(parent, ast.For) and parent.iter is name:
            # The only extra list read disables the existing actions while busy.
            if (isinstance(parent.target, ast.Name) and len(parent.body) == 1
                    and isinstance(parent.body[0], ast.Assign)
                    and ast.unparse(parent.body[0]) == f"{parent.target.id}.disabled = True"):
                allowed.add(name)
    if set(names) == allowed and expanded == 1:
        styled.update(call for call in appended if proof.literal(call, "id") == "msync_btn_remember"
                      and proof.owner(call) == "MemorySyncSetupScreen")
    return styled


def _audited_style_ids(tree: ast.Module, css: str, extra_css: str = "", busy_css: str = "") -> set[str]:
    proof = _AuditedStyleProof(tree)
    styled = _sync_factory_calls(proof, css)
    occurrences: dict[str, set[ast.Call]] = {}
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        for item in call.keywords:
            if (item.arg is not None and (item.arg == "id" or item.arg.endswith("_id"))
                    and isinstance(item.value, ast.Constant) and isinstance(item.value.value, str)):
                occurrences.setdefault(item.value.value, set()).add(call)
        owner, chain = proof.owner(call), proof.containers(call)
        if owner is None or chain is None:
            continue
        wid = proof.literal(call, "id")
        if (owner in {"MemoryScreen", "FleetMemoryScreen"} and wid is not None
                and _nonempty_style(extra_css, f"{owner} #{wid}")
                and any(proof.named(call, module, name) for module, names in (
                    ("textual.widgets", ("Static", "DataTable", "TextArea")),
                    ("textual.containers", ("Container", "Horizontal")),
                ) for name in names)):
            styled.add(call)
        for screen, widget, own_class, tokens, selector in _AUDITED_SCOPED_RULES:
            if (owner != screen or not proof.named(call, "textual.widgets", widget)
                    or (own_class is not None and own_class not in (proof.literal(call, "classes") or "").split())
                    or not _nonempty_style(css + "\n" + extra_css, selector)):
                continue
            remaining = list(tokens)
            for parent in chain:
                if remaining:
                    key, value = remaining[0]
                    actual = proof.literal(parent, key)
                    if actual == value or (key == "classes" and value in (actual or "").split()):
                        remaining.pop(0)
            if not remaining:
                styled.add(call)
        if (owner == "TeamManagementScreen" and wid in {"team_list_busy", "team_detail_busy"}
                and proof.named(call, "servonaut.widgets.busy_indicator", "BusyIndicator")
                and _nonempty_style(busy_css, "BusyIndicator")
                and _nonempty_style(busy_css, "BusyIndicator.-active")):
            styled.add(call)
        if (owner == "DbCoverageScreen" and wid == "db_cov_refresh"
                and proof.named(call, "textual.widgets", "Button")
                and chain and proof.named(chain[0], "textual.containers", "Horizontal")
                and "db-filter-row" in (proof.literal(chain[0], "classes") or "").split()
                and _nonempty_style(css, "Button")
                and _nonempty_style(css, "DbCoverageScreen .db-filter-row")):
            # This one ordinary Refresh intentionally needs no ID override.
            styled.add(call)
    return {wid for wid, calls in occurrences.items() if calls <= styled}


def _shared_scoped_style_ids(css: str) -> set[str]:
    covered: set[str] = set()
    unproved: set[str] = set()
    busy_file = SCREENS_DIR.parent / "widgets" / "busy_indicator.py"
    busy_css = ""
    if busy_file.is_file():
        busy_tree = ast.parse(busy_file.read_text(encoding="utf-8"))
        for node in busy_tree.body:
            if isinstance(node, ast.ClassDef) and node.name == "BusyIndicator":
                for assignment in node.body:
                    if (isinstance(assignment, ast.Assign) and isinstance(assignment.value, ast.Constant)
                            and isinstance(assignment.value.value, str)
                            and any(isinstance(target, ast.Name) and target.id == "DEFAULT_CSS" for target in assignment.targets)):
                        busy_css = assignment.value.value
    for py_file in SCREENS_DIR.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        proof = _AuditedStyleProof(tree)
        styled = _audited_style_ids(tree, css, _declared_memory_css(py_file, proof), busy_css)
        covered.update(styled)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for item in node.keywords:
                    if (item.arg is not None and (item.arg == "id" or item.arg.endswith("_id"))
                            and isinstance(item.value, ast.Constant) and isinstance(item.value.value, str)
                            and item.value.value not in styled):
                        unproved.add(item.value.value)
    return covered - unproved


def _dialog_slot_ids(tree: ast.Module, css: str) -> set[str]:
    """Recognize only literal IDs whose every use is a styled dialog slot."""
    imports = {
        (node.module, alias.name): alias.asname or alias.name
        for node in tree.body if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    shadowed = {
        node.id for node in ast.walk(tree)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    } | {
        node.name for node in ast.walk(tree)
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
    } | {
        node.arg for node in ast.walk(tree) if isinstance(node, ast.arg)
    }
    frame = imports.get(("servonaut.widgets.dialogs", "DialogFrame"))
    actions = imports.get(("servonaut.widgets.dialogs", "DialogActions"))
    button = imports.get(("textual.widgets", "Button"))
    static = imports.get(("textual.widgets", "Static"))
    input_widget = imports.get(("textual.widgets", "Input"))
    containers = [imports.get(key) for key in (
        ("textual.containers", "Vertical"),
        ("servonaut.widgets.dialogs", "DialogBody"),
        ("servonaut.widgets.dialogs", "DialogContent"),
    )]
    occurrences: dict[str, set[ast.Call]] = {}
    styled: set[ast.Call] = set()

    def named(node: ast.AST, name: str | None) -> bool:
        return (name is not None and name not in shadowed and isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name) and node.func.id == name)

    def cover(node: ast.AST, selector: str) -> None:
        pattern = r"(?m)^\s*" + re.escape(selector).replace(r"\ ", r"\s*") + r"\s*\{"
        if isinstance(node, ast.Call) and re.search(pattern, css):
            styled.add(node)

    def cover_leaf_children(node: ast.AST, leaf: str | None, selector: str) -> None:
        # A known container's literal children inherit the proven slot rules;
        # arbitrary factories and nested layout containers remain unproved.
        if (not isinstance(node, ast.Call) or node not in styled
                or not any(named(node, name) for name in containers)):
            return
        for child in node.args:
            if named(child, leaf):
                cover(child, selector)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if (keyword.arg is not None
                    and (keyword.arg == "id" or keyword.arg.endswith("_id"))
                    and isinstance(keyword.value, ast.Constant)
                    and isinstance(keyword.value.value, str)):
                occurrences.setdefault(keyword.value.value, set()).add(node)
        if not named(node, frame):
            continue
        cover(node, "DialogFrame")
        slots = {keyword.arg: keyword.value for keyword in node.keywords}
        for slot in ("heading", "body", "status"):
            if slot in slots:
                parent = "DialogFrame > .dialog-footer >" if slot == "status" else "DialogFrame >"
                cover(slots[slot], parent + " .dialog-" + slot)
        if "heading" in slots:
            cover_leaf_children(slots["heading"], static, "Static")
        if "body" in slots:
            cover_leaf_children(slots["body"], static, "DialogFrame .dialog-body Static")
        if "status" in slots:
            cover_leaf_children(slots["status"], static, "DialogFrame .dialog-status Static")
            cover_leaf_children(slots["status"], input_widget, "DialogFrame .dialog-status Input")
        row = slots.get("actions")
        if isinstance(row, ast.Call) and named(row, actions):
            cover(row, "DialogFrame > .dialog-footer > DialogActions")
            for child in row.args:
                if named(child, button):
                    cover(child, "DialogFrame > .dialog-footer > DialogActions > Button")
    return {wid for wid, calls in occurrences.items() if calls <= styled}


def _shared_dialog_ids(css: str) -> set[str]:
    covered: set[str] = set()
    unproved: set[str] = set()
    for py_file in SCREENS_DIR.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        styled = _dialog_slot_ids(tree, css)
        covered.update(styled)
        # Preserve forwarded *_id uses and recognize either literal quote style.
        ids = {
            keyword.value.value
            for node in ast.walk(tree) if isinstance(node, ast.Call)
            for keyword in node.keywords
            if keyword.arg is not None
            and (keyword.arg == "id" or keyword.arg.endswith("_id"))
            and isinstance(keyword.value, ast.Constant)
            and isinstance(keyword.value.value, str)
        }
        unproved.update(ids - styled)
    # A shared slot in one screen must not hide an unstyled use in another.
    return covered - unproved


def test_shared_dialog_slots_do_not_exempt_plain_layout_containers(tmp_path, monkeypatch) -> None:
    source = '''
from servonaut.widgets.dialogs import DialogFrame, DialogActions
from textual.widgets import Button, Static
from textual.containers import Vertical
frame = DialogFrame(
    heading=Static("Title", id="heading"),
    body=Vertical(Vertical(id="nested"), id="body"),
    actions=DialogActions(Button("Cancel", id="cancel"), id="actions"),
    id="frame",
)
plain = Vertical(id="plain")
'''
    selectors = ("DialogFrame", "DialogFrame > .dialog-heading", "DialogFrame > .dialog-body",
                 "DialogFrame > .dialog-footer > DialogActions",
                 "DialogFrame > .dialog-footer > DialogActions > Button")
    css = "\n".join(selector + " { height: auto; }" for selector in selectors)
    tree = ast.parse(source)
    assert _dialog_slot_ids(tree, css) == {"frame", "heading", "body", "actions", "cancel"}
    assert _dialog_slot_ids(tree, "") == set()
    assert "body" not in _dialog_slot_ids(tree, css.replace(selectors[2] + " { height: auto; }", ""))
    (tmp_path / "dialog.py").write_text(source)
    monkeypatch.setitem(globals(), "SCREENS_DIR", tmp_path)
    monkeypatch.setitem(globals(), "_css_text", lambda: css)
    for quote in ('"', "'"):
        duplicate = f"plain = Vertical(id={quote}frame{quote})\n"
        (tmp_path / "plain.py").write_text(
            "from textual.containers import Vertical\n" + duplicate
        )
        assert _shared_dialog_ids(css) == {"heading", "body", "actions", "cancel"}
        with pytest.raises(AssertionError, match="frame"):
            test_css_covers_all_screen_widget_ids()
    # Remove the cross-file duplicate so this checks the local occurrence set.
    (tmp_path / "plain.py").write_text("")
    forwarded = source + '\nforwarded = build(input_id="frame")\n'
    (tmp_path / "dialog.py").write_text(forwarded)
    assert _dialog_slot_ids(ast.parse(forwarded), css) == {"heading", "body", "actions", "cancel"}
    assert _shared_dialog_ids(css) == {"heading", "body", "actions", "cancel"}
    with pytest.raises(AssertionError, match="frame"):
        test_css_covers_all_screen_widget_ids()
    parameter_shadow = source + "\ndef builder(DialogFrame):\n    return None\n"
    assert _dialog_slot_ids(ast.parse(parameter_shadow), css) == set()


def test_shared_dialog_leaf_rules_require_known_slots_and_matching_styles(tmp_path, monkeypatch) -> None:
    source = '''
from servonaut.widgets.dialogs import DialogFrame, DialogBody, DialogActions
from textual.widgets import Button, Input, Static
from textual.containers import Vertical
frame = DialogFrame(
    heading=Vertical(Static("Title", id="heading-copy"), id="heading"),
    body=DialogBody(Static("Detail", id="body-copy"), Vertical(id="nested"), id="body"),
    status=Vertical(Input(id="field"), Static("Status", id="status-copy"), id="status"),
    actions=DialogActions(Button("Cancel", id="cancel"), id="actions"),
    id="frame",
)
plain = Static("Unrelated", id="plain-copy")
'''
    selectors = (
        "DialogFrame", "DialogFrame > .dialog-heading", "DialogFrame > .dialog-body",
        "DialogFrame > .dialog-footer > .dialog-status",
        "DialogFrame > .dialog-footer > DialogActions",
        "DialogFrame > .dialog-footer > DialogActions > Button",
        "Static", "DialogFrame .dialog-body Static",
        "DialogFrame .dialog-status Static", "DialogFrame .dialog-status Input",
    )
    css = "\n".join(selector + " { height: auto; }" for selector in selectors)
    expected = {"frame", "heading", "heading-copy", "body", "body-copy", "status",
                "status-copy", "field", "actions", "cancel"}
    assert _dialog_slot_ids(ast.parse(source), css) == expected
    # Unrelated containers/leaves still need explicit CSS or an existing reason.
    explicit = "\n#nested { height: auto; }\n#plain-copy { height: auto; }"
    current_css = css + explicit
    fixture = tmp_path / "dialog.py"
    fixture.write_text(source)
    monkeypatch.setitem(globals(), "SCREENS_DIR", tmp_path)
    monkeypatch.setitem(globals(), "_css_text", lambda: current_css)
    test_css_covers_all_screen_widget_ids()
    for selector, wid in (("Static", "heading-copy"),
                          ("DialogFrame .dialog-body Static", "body-copy"),
                          ("DialogFrame .dialog-status Input", "field")):
        missing_rule = "\n".join(line for line in css.splitlines()
                                 if line != selector + " { height: auto; }")
        assert wid not in _dialog_slot_ids(ast.parse(source), missing_rule)
        current_css = missing_rule + explicit
        with pytest.raises(AssertionError, match=re.escape(wid)):
            test_css_covers_all_screen_widget_ids()
    current_css = css + explicit
    unknown_factory = source.replace('body=DialogBody(', 'body=build(')
    assert "body-copy" not in _dialog_slot_ids(ast.parse(unknown_factory), css)
    fixture.write_text(unknown_factory)
    with pytest.raises(AssertionError, match="body-copy"):
        test_css_covers_all_screen_widget_ids()
    duplicate = source + '\nforwarded = build(input_id="body-copy")\n'
    assert "body-copy" not in _dialog_slot_ids(ast.parse(duplicate), css)
    fixture.write_text(duplicate)
    with pytest.raises(AssertionError, match="body-copy"):
        test_css_covers_all_screen_widget_ids()
    shadowed = source + "\ndef builder(Static):\n    return None\n"
    assert "body-copy" not in _dialog_slot_ids(ast.parse(shadowed), css)
    fixture.write_text(shadowed)
    with pytest.raises(AssertionError, match="body-copy"):
        test_css_covers_all_screen_widget_ids()


def test_css_covers_all_screen_widget_ids() -> None:
    """Every widget ID needs an explicit/shared rule or an explained exception."""
    css = _css_text()
    screen_ids = _collect_screen_ids()
    shared_dialog_ids = _shared_dialog_ids(css)
    scoped_style_ids = _shared_scoped_style_ids(css)

    missing: list[str] = []
    for wid in screen_ids:
        if wid in ACCEPTABLE_UNSTYLED or wid in shared_dialog_ids or wid in scoped_style_ids:
            continue
        # Check for #id followed by CSS-selector punctuation.
        pattern = r"#" + re.escape(wid) + r"[\s,{:.>\[~]"
        if not re.search(pattern, css):
            missing.append(wid)

    assert not missing, (
        f"{len(missing)} widget ID(s) have no CSS rule and are not in "
        f"ACCEPTABLE_UNSTYLED:\n"
        + "\n".join(f"  {m}" for m in missing)
    )
