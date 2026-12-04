"""Settings keys: Save on every panel, the account sections, the discard dialog."""

from __future__ import annotations

from tests.button_key_rows import KeyRow

_SHELL = "servonaut.screens.settings.shell"
_ACCOUNTS = "servonaut.screens.settings.accounts:AccountsSection"
_PILOT = "tests/test_settings_accounts_panels.py"

ROWS = [
    # The panel Save id is built from PANEL_ID, so the source has no literal id.
    KeyRow(
        f"{_SHELL}:SettingsScreen", "save_aws", "ctrl+s", action="save_panel",
        covered_by="tests/test_settings_shell_boot.py::test_ctrl_s_saves_the_panel_like_its_button",
    ),
    KeyRow(
        f"{_SHELL}:SettingsScreen", "btn_aws_account_save", "ctrl+s", action="save_panel",
        source_module="servonaut.screens.settings.aws_accounts",
    ),
    KeyRow(f"{_SHELL}:DiscardChangesModal", "discard-confirm", "d", source_module=_SHELL),
    KeyRow(
        _ACCOUNTS, "btn_aws_account_add", "n", action="account_add",
        covered_by=f"{_PILOT}::test_account_keys_open_forms_and_confirm_removal",
    ),
    KeyRow(
        _ACCOUNTS, "btn_aws_account_edit", "e", action="account_edit",
        covered_by=f"{_PILOT}::test_account_keys_open_forms_and_confirm_removal",
    ),
    KeyRow(
        _ACCOUNTS, "btn_aws_account_remove", "d", action="account_remove",
        covered_by=f"{_PILOT}::test_account_keys_open_forms_and_confirm_removal",
    ),
    KeyRow(
        "servonaut.screens.settings.aws_accounts:AwsAccountsSection",
        "btn_aws_account_add_profile", "p",
        source_module="servonaut.screens.settings.aws_accounts",
    ),
]

KEYLESS: dict[tuple[str, str], str] = {}
