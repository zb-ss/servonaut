"""Keys for the AI chat, findings and memory screens and their dialogs."""

from __future__ import annotations

from tests.button_key_rows import KeyRow

_SCREENS = "servonaut.screens"
_PICKER = f"{_SCREENS}.ai_picker_modal"
_TOPUP = f"{_SCREENS}.ai_topup_modal:AITopUpModal"
_FALLBACK = f"{_SCREENS}.ai_fallback_prompt_modal:AIFallbackPromptModal"
_CONSENT = f"{_SCREENS}.memory_consent_modal:MemoryInjectionConsentModal"
_FINDINGS = f"{_SCREENS}.findings:FindingsScreen"
_DETAIL = f"{_SCREENS}.findings:FindingDetailScreen"
_REMEDIATION = f"{_SCREENS}.remediation_confirm:RemediationConfirmModal"
_FLEET_MEMORY = f"{_SCREENS}.fleet_memory:FleetMemoryScreen"
_DRIFT = f"{_SCREENS}.memory_drift:MemoryDriftScreen"
_EXPORT = f"{_SCREENS}.memory_export:MemoryExportScreen"
_MEMORY = f"{_SCREENS}.memory"
_SYNC = f"{_SCREENS}.memory_sync_setup:MemorySyncSetupScreen"
_SHARE = f"{_SCREENS}.memory_share"
_CHAT = "servonaut.widgets.chat_panel:ChatPanel"

_TESTS = "tests/test_button_keys_ai_findings_memory.py"

_DRIFT_MODULE = f"{_SCREENS}.memory_drift"
_EXPORT_MODULE = f"{_SCREENS}.memory_export"
_PRESETS = (
    ("btn-export-preset-7d", "1"),
    ("btn-export-preset-30d", "2"),
    ("btn-export-preset-90d", "3"),
    ("btn-export-preset-all", "4"),
)

ROWS = [
    # Chat panel: the keys sit in the tooltips (the header has no room for caps).
    *(
        KeyRow(
            _CHAT, button_id, key, hint="tooltip",
            covered_by=f"{_TESTS}::test_chat_buttons_show_their_key_in_the_tooltip",
        )
        for button_id, key in (
            ("btn-chat-new", "f4"),
            ("btn-chat-history", "f9"),
            ("btn-chat-provider", "f12"),
            ("btn-pinned-resubscribe", "ctrl+r"),
            ("btn-pinned-add-provider", "ctrl+l"),
        )
    ),
    # Details only shows text, so it keeps its key.
    KeyRow(_CONSENT, "btn_details", "w"),
    KeyRow(_FINDINGS, "btn_findings_reconnect_relay", "c"),
    KeyRow(_FINDINGS, "btn_findings_relay_settings", "t"),
    KeyRow(
        _DETAIL, "btn_finding_remediate_0", "e", action="run_option",
        covered_by=f"{_TESTS}::test_finding_run_option_keys_press_the_nth_run_button",
    ),
    *(
        KeyRow(
            _DETAIL, f"btn_finding_remediate_{n - 1}", str(n), action="run_option",
            covered_by=f"{_TESTS}::test_finding_run_option_keys_press_the_nth_run_button",
        )
        for n in range(1, 10)
    ),
    KeyRow(_DETAIL, "btn_finding_revert", "u"),
    KeyRow(_DETAIL, "btn_finding_open_ip_ban", "i"),
    KeyRow(_REMEDIATION, "remediation_confirm_run", "ctrl+r"),
    KeyRow(_REMEDIATION, "remediation_confirm_dry_run", "ctrl+t"),
    KeyRow(_FLEET_MEMORY, "btn-drift-open-sync", "y", source_module=_DRIFT_MODULE),
    KeyRow(_FLEET_MEMORY, "btn-export-open-sync", "y", source_module=_EXPORT_MODULE),
    *(KeyRow(_FLEET_MEMORY, button_id, key, source_module=_EXPORT_MODULE) for button_id, key in _PRESETS),
    KeyRow(_DRIFT, "btn-drift-open-sync", "y"),
    KeyRow(_EXPORT, "btn-export-open-sync", "y"),
    *(KeyRow(_EXPORT, button_id, key) for button_id, key in _PRESETS),
    KeyRow(f"{_MEMORY}:SimpleConfirmModal", "confirm_yes_btn", "y"),
    KeyRow(f"{_MEMORY}:PinKeyModal", "pin_btn_confirm", "ctrl+s"),
    KeyRow(f"{_MEMORY}:MemoryScreen", "btn_open_memory_sync_setup", "u"),
    KeyRow(f"{_SCREENS}.memory_summary:AIEnhanceConsentModal", "ai-enhance-confirm", "y"),
    KeyRow(_SYNC, "msync_btn_login", "l"),
    KeyRow(_SYNC, "msync_btn_billing", "b"),
    KeyRow(_SYNC, "msync_btn_compare", "c"),
    KeyRow(_SYNC, "msync_btn_setup", "u"),
    KeyRow(_SYNC, "msync_btn_unlock_vault", "u"),
    KeyRow(_SYNC, "msync_btn_learn", "h"),
    KeyRow(_SYNC, "msync_btn_open_vault", "v"),
    KeyRow(_SYNC, "msync_btn_move_to_vault", "m"),
    KeyRow(_SYNC, "msync_btn_enable", "e"),
    KeyRow(_SYNC, "msync_btn_sync_now", "s"),
    KeyRow(_SYNC, "msync_btn_rotate", "R"),
    KeyRow(_SYNC, "msync_btn_remember", "a"),
    KeyRow(f"{_SCREENS}.memory_keys:PassphraseEnrolModal", "enrol-btn-confirm", "ctrl+s"),
    KeyRow(f"{_SHARE}:ShareInstanceScreen", "share-btn-keys", "k"),
    KeyRow(f"{_SHARE}:ShareInstanceScreen", "share-btn-purge", "V"),
    KeyRow(f"{_SHARE}:PurgeCopiesModal", "purge-btn-confirm", "y"),
    KeyRow(f"{_SCREENS}.memory_key_change:MemberKeyChangeScreen", "keychange-btn-confirm", "ctrl+s"),
    KeyRow(_SYNC, "msync_btn_disable", "D"),
    KeyRow(_SYNC, "msync_btn_forget", "F"),
]

# These open on their own, so a key typed for something else would answer them.
_UNPROMPTED = "opens on its own while the user may be typing"

KEYLESS: dict[tuple[str, str], str] = {
    (f"{_PICKER}:AIProviderFirstRunModal", "btn_pick_servonaut"): _UNPROMPTED,
    (f"{_PICKER}:AIProviderFirstRunModal", "btn_pick_existing"): _UNPROMPTED,
    (f"{_PICKER}:AIEmptyStateModal", "btn_empty_subscribe"): _UNPROMPTED,
    (f"{_PICKER}:AIEmptyStateModal", "btn_empty_add_key"): _UNPROMPTED,
    (f"{_PICKER}:AIEmptyStateModal", "btn_empty_ollama"): _UNPROMPTED,
    (_TOPUP, "btn_topup_0"): _UNPROMPTED,
    (_TOPUP, "btn_topup_billing"): _UNPROMPTED,
    (_FALLBACK, "btn_fallback_<provider>"): _UNPROMPTED,
    (_CONSENT, "btn_deny"): _UNPROMPTED,
    (_CONSENT, "btn_allow"): _UNPROMPTED,
    (_CHAT, "btn-del-session-<id>"): (
        "deletes a saved chat with no confirm; the inline list is hidden by default"
    ),
    (f"{_SCREENS}.tool_confirm_modal:ToolConfirmModal", "btn_tool_allow_all"): (
        "deliberately keyless: a stray key must not grant blanket approval"
    ),
    (f"{_SHARE}:ShareInstanceScreen", "share-btn-confirm"): (
        "grants or revokes team access with no confirm"
    ),
    (f"{_SHARE}:ShareInstanceScreen", "share-btn-add"): (
        "grants or revokes team access with no confirm"
    ),
    (f"{_SHARE}:ShareInstanceScreen", "share-btn-add-authored"): (
        "grants or revokes team access with no confirm"
    ),
    (f"{_SHARE}:ShareInstanceScreen", "share-btn-reshare"): (
        "grants or revokes team access with no confirm"
    ),
    (f"{_SHARE}:ShareInstanceScreen", "share-btn-revoke"): (
        "grants or revokes team access with no confirm"
    ),
    (f"{_SCREENS}.memory_bulk_share:BulkShareScreen", "bulk-btn-confirm"): (
        "grants or revokes team access with no confirm"
    ),
}
