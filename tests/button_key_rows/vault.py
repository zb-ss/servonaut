"""Keys for the vault screens and their dialogs."""

from __future__ import annotations

from tests.button_key_rows import KeyRow

_VAULT = "servonaut.screens.vault"
_SCREEN = f"{_VAULT}:VaultScreen"
_IMPORT = "servonaut.screens.vault_import_modal:VaultImportModal"
_AUTO = "servonaut.screens.vault_auto_bind"
_BINDING = "servonaut.screens.server_actions:VaultBindingModal"

ROWS = [
    KeyRow(_SCREEN, "vault_cancel_wait", "w"),
    KeyRow(_SCREEN, "vault_setup", "s"),
    KeyRow(_SCREEN, "vault_add_device", "a"),
    KeyRow(_SCREEN, "vault_recover", "k"),
    KeyRow(_SCREEN, "vault_create", "c"),
    KeyRow(_SCREEN, "vault_import", "p"),
    KeyRow(_SCREEN, "vault_rename_key", "n"),
    KeyRow(_SCREEN, "vault_delete_key", "x"),
    KeyRow(_SCREEN, "vault_auto_bind", "u"),
    KeyRow(_SCREEN, "vault_bind_key", "b"),
    KeyRow(_SCREEN, "vault_check_link", "r", action="refresh"),
    KeyRow(_SCREEN, "vault_confirm_identity", "f"),
    KeyRow(_SCREEN, "vault_approve", "y"),
    KeyRow(_SCREEN, "vault_resolve_exposure", "o"),
    KeyRow(_SCREEN, "vault_rotate_exposure", "t"),
    KeyRow(_SCREEN, "vault_rotate", "R"),
    KeyRow(_SCREEN, "vault_reset", "X"),
    KeyRow(_SCREEN, "vault_delete_keys", "D"),
    # Dialogs: Escape is the Cancel button's own path, shown as esc.
    KeyRow(f"{_VAULT}:VaultSecretPromptModal", "vault_secret_cancel", "escape"),
    KeyRow(f"{_VAULT}:VaultRecoveryConfirmModal", "vault_recovery_cancel", "escape"),
    KeyRow(f"{_VAULT}:VaultSasConfirmModal", "vault_sas_no", "n"),
    KeyRow(f"{_VAULT}:VaultMemberApprovalModal", "vault_member_skip", "escape", action="skip"),
    KeyRow(f"{_VAULT}:VaultPendingDeviceModal", "vault_pending_device_later", "escape"),
    KeyRow(f"{_VAULT}:VaultPendingDeviceModal", "vault_pending_device_review", "r"),
    KeyRow(f"{_VAULT}:VaultAddDeviceModal", "vault_add_device_recover", "r"),
    KeyRow(f"{_VAULT}:VaultExposureActionModal", "vault_exposure_cancel", "escape", action="cancel"),
    KeyRow(f"{_VAULT}:VaultExposureActionModal", "vault_exposure_confirm", "ctrl+s"),
    KeyRow(f"{_VAULT}:VaultImportedReferenceModal", "vault_import_bind_cancel", "escape"),
    KeyRow(f"{_VAULT}:VaultImportedReferenceModal", "vault_import_bind_continue", "ctrl+s"),
    KeyRow(f"{_VAULT}:VaultImportedTeamBindingModal", "vault_import_bind_target_cancel", "escape", action="cancel"),
    KeyRow(f"{_VAULT}:VaultImportedTeamBindingModal", "vault_import_bind_target_continue", "ctrl+s"),
    KeyRow(f"{_VAULT}:VaultCreateModal", "vault_create_cancel", "escape"),
    KeyRow(f"{_VAULT}:VaultCreateModal", "vault_create_confirm", "ctrl+s"),
    KeyRow(f"{_VAULT}:VaultServerTargetModal", "vault_bind_target_cancel", "escape", action="cancel"),
    KeyRow(f"{_VAULT}:VaultServerTargetModal", "vault_bind_target_confirm", "ctrl+s"),
    KeyRow(_IMPORT, "vault_import_local", "ctrl+l"),
    KeyRow(_IMPORT, "vault_import_bitwarden", "ctrl+o"),
    # The sort button is the picker widget's own and relabels itself: key in its tooltip.
    KeyRow(
        _IMPORT, "vault_import_sort", "ctrl+t", hint="tooltip",
        covered_by="tests/test_vault_dialog_presentation.py::test_import_sort_button_tells_its_key",
    ),
    KeyRow(_IMPORT, "vault_import_confirm", "ctrl+s"),
    KeyRow(_IMPORT, "vault_import_cancel", "escape", action="cancel"),
    KeyRow(f"{_AUTO}:VaultAutoBindScreen", "auto_bind_create_vault", "c"),
    KeyRow(f"{_AUTO}:VaultAutoBindScreen", "auto_bind_import_key", "p"),
    KeyRow(f"{_AUTO}:VaultAutoBindScreen", "auto_bind_apply", "b"),
    KeyRow(f"{_AUTO}:VaultAutoBindScreen", "auto_bind_all", "a"),
    KeyRow(f"{_AUTO}:VaultAutoBindScreen", "auto_bind_none", "n"),
    KeyRow(f"{_AUTO}:AutoBindFetchConfirmModal", "auto_bind_confirm_yes", "y"),
    KeyRow(f"{_AUTO}:AutoBindFetchConfirmModal", "auto_bind_confirm_no", "escape", action="cancel"),
    KeyRow(f"{_AUTO}:VaultAutoBindReviewModal", "vault_auto_bind_review_confirm", "ctrl+s"),
    KeyRow(f"{_AUTO}:VaultAutoBindReviewModal", "vault_auto_bind_review_cancel", "escape", action="cancel"),
    KeyRow(_BINDING, "vault_bind_create_vault", "ctrl+n"),
    KeyRow(_BINDING, "vault_bind_import_key", "ctrl+o"),
    KeyRow(_BINDING, "vault_bind_fetch_host_key", "ctrl+t"),
    KeyRow(_BINDING, "vault_bind_confirm", "ctrl+s"),
    KeyRow(_BINDING, "vault_bind_cancel", "escape", action="cancel"),
    KeyRow(_SCREEN, "vault_recovery_rotate", "K"),
]

KEYLESS: dict[tuple[str, str], str] = {
    (f"{_VAULT}:VaultSasConfirmModal", "vault_sas_yes"): (
        "accepts an identity comparison; the key that opens it must not also accept it"
    ),
    (f"{_VAULT}:VaultMemberApprovalModal", "vault_member_approve"): (
        "approves a member's identity; a repeated key must not approve unread dialogs"
    ),
}
