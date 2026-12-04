"""Keys for the AI chat, findings and memory dialogs press the same buttons a click does."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from textual.app import App
from textual.widgets import Button, Input, TextArea

from servonaut.screens.ai_fallback_prompt_modal import AIFallbackPromptModal
from servonaut.screens.ai_picker_modal import AIEmptyStateModal, AIProviderFirstRunModal
from servonaut.screens.ai_topup_modal import AITopUpModal
from servonaut.screens.findings import FindingDetailScreen
from servonaut.screens.memory_consent_modal import MemoryInjectionConsentModal
from servonaut.screens.memory_key_change import MemberKeyChangeScreen
from servonaut.screens.memory_share import PurgeCopiesModal
from servonaut.screens.memory_summary import AIEnhanceConsentModal
from servonaut.services.ai_balance import AITopupPack
from servonaut.styles import CSS_FILES
from servonaut.widgets.action_button import label_words
from servonaut.widgets.chat_panel import ChatPanel
from tests._async_bounds import wait_until
from tests.test_workspace_memory_core import _local_services_only  # noqa: F401  (autouse)
from tests.test_findings_screen import (
    _WrapperApp, _finding, _mock_auth, _mock_findings_service,
    _wait_for_confirm_modal, _wait_for_screen,
)


pytestmark = pytest.mark.usefixtures("navigation_open")


class _ModalHost(App):
    """Pushes one modal and records what it dismisses with."""

    def __init__(self, modal) -> None:
        super().__init__()
        self.modal = modal
        self.results: list = []

    def on_mount(self) -> None:
        self.push_screen(self.modal, self.results.append)


# --- AI dialogs --------------------------------------------------------------------


# Dialogs that open on their own take no printable key: the user may still be typing.
_TYPED = "sksaodbw1234567890y"


async def _type_into(modal) -> _ModalHost:
    app = _ModalHost(modal)
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press(*_TYPED)
        await pilot.pause()
        assert app.results == []
        assert app.screen is modal
        await pilot.press("escape")
        await pilot.pause()
    return app


@pytest.mark.asyncio
@pytest.mark.parametrize("modal", [
    lambda: AIProviderFirstRunModal("ollama"),
    lambda: AIEmptyStateModal(),
    lambda: AIFallbackPromptModal(["ollama", "openai"]),
])
async def test_unprompted_ai_dialogs_ignore_typed_characters(modal) -> None:
    app = await _type_into(modal())
    assert app.results == [None]


def _packs() -> list[AITopupPack]:
    return [
        AITopupPack(key="small", label="Small", currency="usd"),
        AITopupPack(key="large", label="Large", currency="usd"),
    ]


@pytest.mark.asyncio
async def test_topup_ignores_typed_characters_and_escape_dismisses() -> None:
    app = await _type_into(AITopUpModal(packs=_packs(), show_billing_action=True))
    assert app.results == [None]


@pytest.mark.asyncio
async def test_consent_details_key_toggles_and_typed_letters_save_nothing() -> None:
    app = _ModalHost(MemoryInjectionConsentModal())
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("w")
        await pilot.pause()
        assert app.screen.query_one("#consent_details").has_class("shown")
        await pilot.press(*"dabcxyz1")
        await pilot.pause()
        assert app.results == []
        await pilot.press("escape")
        await pilot.pause()
        assert app.results == [None]


@pytest.mark.asyncio
async def test_enhance_consent_y_matches_the_button() -> None:
    app = _ModalHost(AIEnhanceConsentModal(["openai"]))
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("y")
        await pilot.pause()
        assert app.results == ["openai"]


@pytest.mark.asyncio
async def test_purge_confirm_key_deletes_and_enter_does_not() -> None:
    app = _ModalHost(PurgeCopiesModal())
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("enter")  # focus is on Cancel
        await pilot.pause()
        assert app.results == [False]
    app = _ModalHost(PurgeCopiesModal())
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("y")
        await pilot.pause()
        assert app.results == [True]


# --- Chat panel --------------------------------------------------------------------


class _ChatHost(App):
    CSS_PATH = CSS_FILES  # the hidden banner is hidden by the app's stylesheet

    def compose(self):
        yield ChatPanel()


@pytest.mark.asyncio
async def test_chat_buttons_show_their_key_in_the_tooltip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ChatPanel, "on_mount", lambda self: None)
    app = _ChatHost()
    async with app.run_test(headless=True, size=(100, 30)):
        panel = app.query_one(ChatPanel)
        for button_id, key in (
            ("btn-chat-new", "F4"), ("btn-chat-history", "F9"), ("btn-chat-provider", "F12"),
            ("btn-pinned-resubscribe", "ctrl+r"), ("btn-pinned-add-provider", "ctrl+l"),
        ):
            assert str(panel.query_one(f"#{button_id}", Button).tooltip).endswith(key)


@pytest.mark.asyncio
async def test_f4_in_the_chat_input_starts_a_new_chat_and_pinned_keys_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ChatPanel, "on_mount", lambda self: None)
    calls: list[str] = []
    monkeypatch.setattr(ChatPanel, "_new_chat", lambda self: calls.append("new"))
    monkeypatch.setattr(ChatPanel, "_open_ai_provider_settings", lambda self: calls.append("add"))
    app = _ChatHost()
    async with app.run_test(headless=True, size=(100, 30)) as pilot:
        panel = app.query_one(ChatPanel)
        panel.query_one("#chat-input", TextArea).focus()
        await pilot.press("f4")
        await pilot.pause()
        assert calls == ["new"]
        # The pinned-error banner is hidden: its keys do nothing.
        await pilot.press("ctrl+l")
        await pilot.pause()
        assert calls == ["new"]
        panel.query_one("#chat-pinned-error-banner").remove_class("hidden")
        await pilot.pause()
        await pilot.press("ctrl+l")
        await pilot.pause()
        assert calls == ["new", "add"]


# --- Findings ----------------------------------------------------------------------


def _two_options_finding() -> dict:
    rem = {
        "label": "Disable password authentication", "description": "Reload sshd.",
        "action": "harden_sshd_password_auth", "risk_tier": "low", "reversible": True,
    }
    return _finding(remediations=[rem, {**rem, "label": "Restart sshd", "action": "restart_sshd"}])


def _preview_service() -> AsyncMock:
    svc = _mock_findings_service()
    svc.remediate_preview = AsyncMock(return_value={
        "finding_id": "fnd_01abc", "action": "harden_sshd_password_auth",
        "exec_risk": "low", "reversible": True, "dry_run": False,
        "command": {"verb": "sshd_harden", "human": "sudo -n sshd-harden --password-auth no"},
        "confirm_token": "tok-signed", "expires_at": "2026-07-04T14:00:00Z",
    })
    svc.remediate = AsyncMock()
    return svc


@pytest.mark.asyncio
async def test_finding_run_option_keys_press_the_nth_run_button() -> None:
    svc = _preview_service()
    app = _WrapperApp(
        screen=FindingDetailScreen(_two_options_finding()),
        auth=_mock_auth(), findings_service=svc,
    )
    async with app.run_test(headless=True) as pilot:
        screen = await _wait_for_screen(app, FindingDetailScreen)
        await wait_until(lambda: len(screen._remediation_buttons) == 2)
        await pilot.press("3")  # only two options: nothing happens
        await pilot.pause()
        assert svc.remediate_preview.await_count == 0
        await pilot.press("2")
        modal = await _wait_for_confirm_modal(app)
        await wait_until(lambda: svc.remediate_preview.await_count == 1)
        assert svc.remediate_preview.await_args.args[1] == "restart_sshd"
        # The typed confirm is on top; nothing has run.
        assert svc.remediate.await_count == 0
        assert modal.query_one("#remediation_confirm_run", Button).disabled


@pytest.mark.asyncio
async def test_e_opens_the_confirm_like_the_click_and_ctrl_r_waits_for_run() -> None:
    svc = _preview_service()
    app = _WrapperApp(
        screen=FindingDetailScreen(_finding()), auth=_mock_auth(), findings_service=svc,
    )
    async with app.run_test(headless=True) as pilot:
        screen = await _wait_for_screen(app, FindingDetailScreen)
        await wait_until(lambda: len(screen._remediation_buttons) == 1)
        await pilot.press("e")
        modal = await _wait_for_confirm_modal(app)
        assert svc.remediate.await_count == 0
        await pilot.press("ctrl+r")  # not armed yet
        await pilot.pause()
        assert app.screen is modal
        await pilot.press(*"RUN")
        await pilot.press("ctrl+r")
        await wait_until(lambda: app.screen is screen)
        assert svc.remediate.await_count == 1


# --- Memory key change -------------------------------------------------------------


@pytest.mark.asyncio
async def test_key_change_ctrl_s_does_nothing_until_the_keys_are_ticked() -> None:
    from textual.widgets import Checkbox

    from tests.test_memory_key_change_screen import _change, _Host, _dismissed, _opened

    app = _Host([_change()])
    async with app.run_test(headless=True) as pilot:
        screen = await _opened(app)
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert app.result == "unset"
        screen.query_one(Checkbox).value = True
        await pilot.pause()
        await pilot.press("ctrl+s")
        assert len(await _dismissed(app)) == 1


# --- Memory Sync and Export (the workspace host of the memory screens) ---------------

@pytest.mark.asyncio
async def test_rotate_key_asks_for_the_passphrase_before_rotating(monkeypatch) -> None:
    from servonaut.screens.memory_keys import PassphraseEnrolModal
    from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen
    from tests._async_bounds import wait_for_screen_ready
    from tests.test_workspace_memory_core import _MemoryWorkspaceApp

    app = _MemoryWorkspaceApp("sync-configured")
    app.memory_sync_service.rotate_keypair = AsyncMock()
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_for_screen_ready(app, MemorySyncSetupScreen, required=("#msync_btn_rotate",))
        await pilot.press("R")
        await wait_until(lambda: isinstance(app.screen, PassphraseEnrolModal))
        assert app.memory_sync_service.rotate_keypair.await_count == 0
        await pilot.press("escape")
        await pilot.pause()
        assert app.memory_sync_service.rotate_keypair.await_count == 0


@pytest.mark.asyncio
async def test_a_memory_sync_key_for_a_button_of_another_state_does_nothing() -> None:
    from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen
    from tests._async_bounds import wait_for_screen_ready
    from tests.test_workspace_memory_core import _MemoryWorkspaceApp

    app = _MemoryWorkspaceApp("sync-configured")
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await wait_for_screen_ready(
            app, MemorySyncSetupScreen, required=("#msync_btn_rotate",),
        )
        assert not screen.query("#msync_btn_enable")  # the Enable card is another state
        await pilot.press("e", "l", "u")
        await pilot.pause()
        assert app.screen is screen


@pytest.mark.asyncio
async def test_a_digit_is_typed_in_a_date_field_not_run_as_a_preset() -> None:
    from servonaut.screens.memory_export import MemoryExportScreen
    from tests._async_bounds import wait_for_screen_ready
    from tests.test_workspace_memory_core import _MemoryWorkspaceApp

    app = _MemoryWorkspaceApp("export")
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await wait_for_screen_ready(
            app, MemoryExportScreen, required=("#export-from-input",),
        )
        field = screen.query_one("#export-from-input", Input)
        field.focus()
        await pilot.press("2")
        await pilot.pause()
        assert field.value == "2"
        field.value = ""
        screen.set_focus(None)
        await pilot.press("2")
        await pilot.pause()
        assert field.value != ""  # the 30 day preset filled it, as its button does


@pytest.mark.asyncio
async def test_consent_has_no_allow_key() -> None:
    app = _ModalHost(MemoryInjectionConsentModal())
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("a")
        await pilot.pause()
        assert app.results == []
