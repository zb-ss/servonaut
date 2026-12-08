"""Tests for memory cloud-sync UI screens and widgets (Stream 4).

Covers:
- PassphraseEnrolModal: mount, strength readout, confirm button state
- MemoryDriftScreen: mount, tier-gate pushes UpsellModal when has_feature is False
- MemoryExportScreen: render, entitlement gate
- ShareInstanceModal: render with mocked team_service
- UpsellModal / BetaWaitlistModal / BackendMaintenanceModal: render for known keys
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from textual.app import App, ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Button, Input, Select, Static, Switch

from servonaut.styles import CSS_FILES

from tests._async_bounds import wait_for_click_target, wait_for_screen_ready, wait_until
from tests._native_actions import click_action

pytestmark = pytest.mark.usefixtures("navigation_open")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _auth_with_feature(features: dict[str, bool]) -> MagicMock:
    """Return a mock AuthService whose has_feature() uses *features* mapping."""
    from servonaut.services.auth_service import AuthService

    auth = MagicMock(spec=AuthService)
    auth.has_feature = MagicMock(side_effect=lambda slug: features.get(slug, False))
    auth.list_teams = AsyncMock(return_value=[])
    auth.is_authenticated = True
    return auth


def _make_settings_service(
    *,
    digest: str = "weekly",
    mercure: bool = True,
    auto_sync: bool = False,
) -> MagicMock:
    """Build a settings service mock that returns a real MemorySettings dataclass.

    Using the real dataclass instead of MagicMock catches field-name typos
    in the screen — a MagicMock would happily resolve any attribute access.
    """
    from servonaut.services.memory.interfaces import MemorySettings
    from servonaut.services.memory.settings_service import MemorySettingsService

    svc = MagicMock(spec=MemorySettingsService)
    settings = MemorySettings(
        digest_frequency=digest,
        mercure_push_enabled=mercure,
        anomaly_rules={},
        raw={},
        ai_consent_mode="off",
        auto_sync_enabled=auto_sync,
    )
    svc.get_settings = AsyncMock(return_value=settings)
    svc.patch_settings = AsyncMock(return_value=settings)
    return svc


def _make_drift_service(events: list | None = None) -> MagicMock:
    from servonaut.services.memory.drift_service import DriftService

    svc = MagicMock(spec=DriftService)
    events = events or []
    svc.list_drift = AsyncMock(return_value=events)
    svc.acknowledge_drift = AsyncMock(return_value=None)
    return svc


# ---------------------------------------------------------------------------
# PassphraseEnrolModal
# ---------------------------------------------------------------------------


class _EnrolApp(App):
    """Minimal host that pushes PassphraseEnrolModal."""

    def __init__(
        self,
        mode: str = "enrol",
        *,
        remember_default: bool = False,
    ) -> None:
        super().__init__()
        self._mode = mode
        self._remember_default = remember_default
        self.dismissed_value = "__sentinel__"

    def on_mount(self) -> None:
        from servonaut.screens.memory_keys import PassphraseEnrolModal

        def _on_dismiss(result):
            self.dismissed_value = result

        modal = PassphraseEnrolModal(
            mode=self._mode,
            remember_default=self._remember_default,
        )
        self.push_screen(modal, _on_dismiss)


class TestPassphraseEnrolModal:
    @pytest.mark.asyncio
    async def test_modal_mounts(self):
        app = _EnrolApp()
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            container = app.screen.query("#enrol-container")
            assert len(container) == 1

    @pytest.mark.asyncio
    async def test_confirm_button_disabled_initially(self):
        app = _EnrolApp()
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            btn = app.screen.query_one("#enrol-btn-confirm", Button)
            assert btn.disabled is True

    @pytest.mark.asyncio
    async def test_strength_readout_updates_on_input(self):
        app = _EnrolApp()
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            input1 = app.screen.query_one("#enrol-pass1", Input)
            await pilot.click("#enrol-pass1")
            await pilot.press("a", "b", "c")
            await pilot.pause()
            strength = app.screen.query_one("#enrol-strength", Static)
            rendered = strength.content
            assert rendered != "Strength: —"

    @pytest.mark.asyncio
    async def test_escape_dismisses_with_none(self):
        app = _EnrolApp()
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            assert app.dismissed_value is None

    @pytest.mark.asyncio
    async def test_unlock_mode_mounts(self):
        app = _EnrolApp(mode="unlock")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            title = app.screen.query_one("#enrol-title", Static)
            assert "Unlock" in str(title.content)

    @pytest.mark.asyncio
    async def test_remember_copy_explains_keychain_and_30_day_window(self):
        app = _EnrolApp(mode="unlock")
        async with app.run_test(size=(100, 24)) as pilot:
            await pilot.pause()
            label = app.screen.query_one("#enrol-remember-label", Static)
            rendered = str(label.render())
            assert "30 days" in rendered
            assert "OS keychain" in rendered

    @pytest.mark.asyncio
    async def test_remember_can_be_preselected_by_explicit_manage_action(self):
        app = _EnrolApp(mode="unlock", remember_default=True)
        async with app.run_test(size=(100, 24)) as pilot:
            await pilot.pause()
            remember = app.screen.query_one("#enrol-remember", Switch)
            assert remember.value is True


class _StyledEnrolApp(_EnrolApp):
    CSS_PATH = CSS_FILES


class TestPassphraseEnrolFeedback:
    @pytest.fixture(autouse=True)
    def _policy_and_keychain(self, monkeypatch):
        from servonaut.services.memory import passphrase_store

        monkeypatch.setitem(sys.modules, "zxcvbn", None)
        monkeypatch.setattr(passphrase_store, "keyring_available", lambda: True)

    @pytest.mark.asyncio
    async def test_rules_and_strength_have_space_for_text(self):
        app = _StyledEnrolApp()
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()
            rules = app.screen.query_one("#enrol-rules", Static)
            assert "16 characters" in str(rules.content)
            assert "3 character types" in str(rules.content)
            assert rules.content_size.height > 0
            assert app.screen.query_one("#enrol-strength").content_size.height > 0

    @pytest.mark.asyncio
    async def test_weak_matching_entries_explain_the_disabled_button(self):
        app = _StyledEnrolApp()
        async with app.run_test(size=(100, 40)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = "lower1234567"
            app.screen.query_one("#enrol-pass2", Input).value = "lower1234567"
            await pilot.pause()
            assert app.screen.query_one("#enrol-btn-confirm", Button).disabled
            feedback = app.screen.query_one("#enrol-mismatch", Static)
            assert "Meet the rules to enrol." in str(feedback.content)
            rules = str(app.screen.query_one("#enrol-rules", Static).content)
            assert "16 characters" in rules
            assert "3 character types" in rules
            assert feedback.content_size.height > 0

    @pytest.mark.parametrize(
        ("passphrase", "confirmation", "feedback_text"),
        [
            ("private1234", "private1234", "Meet the rules to enrol."),
            ("PrivatePassphrase01!", "DifferentPassphrase02!", "Passphrases do not match."),
            ("PrivatePassphrase01!", "PrivatePassphrase01!", "You can enrol."),
        ],
    )
    @pytest.mark.asyncio
    async def test_demo_feedback_keeps_passphrases_private(
        self, passphrase, confirmation, feedback_text,
    ):
        app = _StyledEnrolApp()
        app.demo_mode = True
        async with app.run_test(size=(100, 40)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = passphrase
            app.screen.query_one("#enrol-pass2", Input).value = confirmation
            await pilot.pause()
            assert feedback_text in str(app.screen.query_one("#enrol-mismatch", Static).render())
            for selector in ("#enrol-rules", "#enrol-strength", "#enrol-mismatch"):
                text = str(app.screen.query_one(selector, Static).render())
                assert text
                assert passphrase not in text
                assert confirmation not in text

    @pytest.mark.asyncio
    async def test_confirmation_feedback_changes_from_missing_to_mismatch_to_ready(self, monkeypatch):
        monkeypatch.delenv("NO_COLOR", raising=False)
        app = _StyledEnrolApp()
        async with app.run_test(size=(100, 40)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = "Abcdefghijklmno1"
            await pilot.pause()
            feedback = app.screen.query_one("#enrol-mismatch", Static)
            assert "confirmation field" in str(feedback.content)
            assert app.screen.query_one("#enrol-btn-confirm", Button).disabled
            app.screen.query_one("#enrol-pass2", Input).value = "Abcdefghijklmno2"
            await pilot.pause()
            assert "Passphrases do not match." in str(feedback.content)
            error_color = feedback.styles.color
            assert feedback.content_size.height > 0
            assert app.screen.query_one("#enrol-btn-confirm", Button).disabled
            app.screen.query_one("#enrol-pass2", Input).value = "Abcdefghijklmno1"
            await pilot.pause()
            assert "You can enrol." in str(feedback.content)
            assert feedback.styles.color != error_color
            assert not app.screen.query_one("#enrol-btn-confirm", Button).disabled
            await pilot.click("#enrol-btn-confirm")
            await pilot.pause()
            assert app.dismissed_value.passphrase == "Abcdefghijklmno1"

    @pytest.mark.asyncio
    async def test_changed_score_threshold_updates_rules_feedback_and_button(self, monkeypatch):
        from servonaut.services.memory import crypto

        monkeypatch.setattr(crypto, "MIN_PW_SCORE", 4)
        app = _StyledEnrolApp()
        async with app.run_test(size=(100, 40)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = "Abcdefghijklmno1"
            app.screen.query_one("#enrol-pass2", Input).value = "Abcdefghijklmno1"
            await pilot.pause()
            rules = str(app.screen.query_one("#enrol-rules", Static).content)
            assert "20 characters" in rules
            assert "4 character types" in rules
            assert "4/4" in str(app.screen.query_one("#enrol-strength", Static).content)
            assert app.screen.query_one("#enrol-btn-confirm", Button).disabled

    @pytest.mark.asyncio
    async def test_changed_fallback_rule_updates_the_modal(self, monkeypatch):
        from servonaut.services.memory import crypto

        monkeypatch.setattr(crypto, "_FALLBACK_SCORE_RULES", ((8, 0), (12, 0), (18, 4), (20, 4)))
        app = _StyledEnrolApp()
        async with app.run_test(size=(100, 40)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = "Abcdefghijklmno1"
            app.screen.query_one("#enrol-pass2", Input).value = "Abcdefghijklmno1"
            await pilot.pause()
            rules = str(app.screen.query_one("#enrol-rules", Static).content)
            assert "18 characters" in rules
            assert "4 character types" in rules
            assert app.screen.query_one("#enrol-btn-confirm", Button).disabled

    @pytest.mark.asyncio
    async def test_optional_estimator_feedback_is_literal_text(self, monkeypatch):
        warning = "Use another word [example]."
        monkeypatch.setitem(sys.modules, "zxcvbn", SimpleNamespace(zxcvbn=lambda _value: {
            "score": 2, "feedback": {"warning": warning},
        }))
        app = _StyledEnrolApp()
        async with app.run_test(size=(100, 40)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = "an example"
            await pilot.pause()
            assert "16 characters" not in str(app.screen.query_one("#enrol-rules", Static).content)
            feedback = app.screen.query_one("#enrol-mismatch", Static)
            assert warning in str(feedback.content)
            assert warning in str(feedback.render())
            assert app.screen.query_one("#enrol-btn-confirm", Button).disabled

    @pytest.mark.asyncio
    async def test_optional_estimator_failure_keeps_the_modal_open(self, monkeypatch):
        def estimator(value):
            if len(value) > 72:
                raise ValueError("The estimator cannot check this input.")
            return {"score": 3, "feedback": {}}

        monkeypatch.setitem(sys.modules, "zxcvbn", SimpleNamespace(zxcvbn=estimator))
        app = _StyledEnrolApp()
        async with app.run_test(size=(100, 40)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = "A" * 73
            await pilot.pause()
            assert app.screen.query_one("#enrol-btn-confirm", Button).disabled
            assert "Cannot check passphrase strength." in str(
                app.screen.query_one("#enrol-mismatch", Static).content
            )
            assert "unavailable" in str(app.screen.query_one("#enrol-strength", Static).content)
            app.screen.query_one("#enrol-pass1", Input).value = "Abcdefghijklmno1"
            app.screen.query_one("#enrol-pass2", Input).value = "Abcdefghijklmno1"
            await pilot.pause()
            assert not app.screen.query_one("#enrol-btn-confirm", Button).disabled

    @pytest.mark.asyncio
    async def test_unlock_accepts_an_existing_weak_passphrase_without_new_rules(self):
        app = _StyledEnrolApp(mode="unlock")
        async with app.run_test(size=(80, 24)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = "short"
            await pilot.pause()
            assert not app.screen.query_one("#enrol-rules").display
            assert not app.screen.query_one("#enrol-pass2_field").display
            assert not app.screen.query_one("#enrol-btn-confirm", Button).disabled
            await pilot.click("#enrol-btn-confirm")
            await pilot.pause()
            assert app.dismissed_value.passphrase == "short"

    @pytest.mark.parametrize("size", [(60, 20), (80, 24), (100, 30), (100, 40), (120, 30), (160, 50)])
    @pytest.mark.parametrize("keychain_available", [False, True])
    @pytest.mark.asyncio
    async def test_window_sizes_keep_actions_visible(self, size, keychain_available, monkeypatch):
        from servonaut.services.memory import passphrase_store

        monkeypatch.setattr(passphrase_store, "keyring_available", lambda: keychain_available)
        app = _StyledEnrolApp()
        async with app.run_test(size=size) as pilot:
            for state, passphrase, confirmation, enabled in [
                ("empty", "", "", False),
                ("unconfirmed", "Abcdefghijklmno1", "", False),
                ("weak", "lower1234567", "lower1234567", False),
                ("mismatched", "Abcdefghijklmno1", "Abcdefghijklmno2", False),
                ("accepted", "Abcdefghijklmno1", "Abcdefghijklmno1", True),
            ]:
                app.screen.query_one("#enrol-pass1", Input).value = passphrase
                app.screen.query_one("#enrol-pass2", Input).value = confirmation
                await pilot.pause()
                container = app.screen.query_one("#enrol-container")
                for selector in ("#enrol-btn-cancel", "#enrol-btn-confirm"):
                    button = app.screen.query_one(selector, Button)
                    assert app.screen.region.contains_region(button.region), (size, state, selector)
                    assert container.content_region.contains_region(button.region), (size, state, selector)
                assert app.screen.query_one("#enrol-btn-confirm", Button).disabled is not enabled
                if size[0] >= 100 and size[1] >= 30:
                    assert all(scroll.max_scroll_y == 0 for scroll in app.screen.query(VerticalScroll)), state
            await pilot.click("#enrol-btn-cancel")
            await pilot.pause()
            assert app.dismissed_value is None

    @pytest.mark.asyncio
    async def test_resize_keeps_actions_visible(self):
        app = _StyledEnrolApp()
        async with app.run_test(size=(160, 50)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = "lower1234567"
            app.screen.query_one("#enrol-pass2", Input).value = "lower1234567"
            for width, height in [(100, 30), (80, 24), (60, 20), (120, 30), (160, 50)]:
                await pilot.resize_terminal(width, height)
                await pilot.pause()
                container = app.screen.query_one("#enrol-container")
                for selector in ("#enrol-btn-cancel", "#enrol-btn-confirm"):
                    button = app.screen.query_one(selector, Button)
                    assert container.content_region.contains_region(button.region), (width, height, selector)

    @pytest.mark.asyncio
    async def test_each_rule_appears_once_with_its_status(self):
        from servonaut.services.memory import crypto

        app = _StyledEnrolApp()
        async with app.run_test(size=(100, 30)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = "lower1234567"
            await pilot.pause()
            rules = str(app.screen.query_one("#enrol-rules", Static).render())
            all_text = "\n".join(str(widget.render()) for widget in app.screen.query(Static))
            for rule in crypto.assess_passphrase("lower1234567").requirements:
                assert all_text.count(rule) == 1
                assert f"○ {rule}" in rules
            app.screen.query_one("#enrol-pass1", Input).value = "abcdefghijklmnop"
            await pilot.pause()
            rules = str(app.screen.query_one("#enrol-rules", Static).render())
            length_rule, types_rule = crypto.assess_passphrase("abcdefghijklmnop").requirements
            assert f"✓ {length_rule}" in rules
            assert f"○ {types_rule}" in rules
            app.screen.query_one("#enrol-pass1", Input).value = "Abcdefghijklmno1"
            await pilot.pause()
            rules = str(app.screen.query_one("#enrol-rules", Static).render())
            for rule in crypto.assess_passphrase("Abcdefghijklmno1").requirements:
                assert f"✓ {rule}" in rules

    @pytest.mark.asyncio
    async def test_long_estimator_advice_keeps_actions_visible(self, monkeypatch):
        advice = "Add more words to this passphrase. " * 12
        monkeypatch.setitem(sys.modules, "zxcvbn", SimpleNamespace(zxcvbn=lambda _value: {
            "score": 2, "feedback": {"warning": advice},
        }))
        app = _StyledEnrolApp()
        async with app.run_test(size=(100, 30)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = "an example"
            await pilot.pause()
            assert app.screen.query_one("#enrol-body", VerticalScroll).max_scroll_y > 0
            container = app.screen.query_one("#enrol-container")
            for selector in ("#enrol-btn-cancel", "#enrol-btn-confirm"):
                assert container.content_region.contains_region(app.screen.query_one(selector).region)
            await pilot.click("#enrol-btn-cancel")
            await pilot.pause()
            assert app.dismissed_value is None

    @pytest.mark.asyncio
    async def test_keychain_switch_and_enrol_work_at_100_by_30(self):
        app = _StyledEnrolApp()
        async with app.run_test(size=(100, 30)) as pilot:
            app.screen.query_one("#enrol-pass1", Input).value = "Abcdefghijklmno1"
            app.screen.query_one("#enrol-pass2", Input).value = "Abcdefghijklmno1"
            await pilot.pause()
            await pilot.click("#enrol-remember")
            await pilot.click("#enrol-btn-confirm")
            await pilot.pause()
            assert app.dismissed_value.remember is True


# ---------------------------------------------------------------------------
# UpsellModal / BetaWaitlistModal / BackendMaintenanceModal
# ---------------------------------------------------------------------------


class _ModalHostApp(App):
    """Host that can push any ModalScreen."""

    def __init__(self, modal_cls, *args, **kwargs) -> None:
        super().__init__()
        self._modal_cls = modal_cls
        self._args = args
        self._kwargs = kwargs

    def on_mount(self) -> None:
        self.push_screen(self._modal_cls(*self._args, **self._kwargs))


class TestUpsellModal:
    @pytest.mark.asyncio
    async def test_renders_for_memory_sync(self):
        from servonaut.widgets.upsell_modal import UpsellModal

        app = _ModalHostApp(UpsellModal, "memory_sync")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            container = app.screen.query("#upsell-container")
            assert len(container) == 1

    @pytest.mark.asyncio
    async def test_renders_for_memory_drift(self):
        from servonaut.widgets.upsell_modal import UpsellModal

        app = _ModalHostApp(UpsellModal, "memory_drift")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            title = app.screen.query_one("#upsell-title", Static)
            assert "Drift" in str(title.content)

    @pytest.mark.asyncio
    async def test_close_button_dismisses(self):
        from servonaut.widgets.upsell_modal import UpsellModal

        app = _ModalHostApp(UpsellModal, "memory_ai_summary")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.click("#upsell-btn-close")
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_escape_dismisses(self):
        from servonaut.widgets.upsell_modal import UpsellModal

        app = _ModalHostApp(UpsellModal, "memory_compliance_export")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_beta_waitlist_modal_mounts(self):
        from servonaut.widgets.upsell_modal import BetaWaitlistModal

        app = _ModalHostApp(BetaWaitlistModal)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            container = app.screen.query("#waitlist-container")
            assert len(container) == 1

    @pytest.mark.asyncio
    async def test_maintenance_modal_mounts(self):
        from servonaut.widgets.upsell_modal import BackendMaintenanceModal

        app = _ModalHostApp(BackendMaintenanceModal)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            container = app.screen.query("#maintenance-container")
            assert len(container) == 1


# ---------------------------------------------------------------------------
# MemoryDriftScreen — tier gate
# ---------------------------------------------------------------------------


class _DriftApp(App):
    """Host that mounts MemoryDriftScreen with configurable auth."""

    def __init__(self, has_drift_feature: bool = True) -> None:
        super().__init__()
        self.auth_service = _auth_with_feature({"memory_drift": has_drift_feature})
        self.drift_service = _make_drift_service()
        self.upsell_pushes: list = []

    def on_mount(self) -> None:
        from servonaut.screens.memory_drift import MemoryDriftScreen
        self.push_screen(MemoryDriftScreen())

    def push_screen(self, screen, callback=None):
        from servonaut.widgets.upsell_modal import UpsellModal
        if isinstance(screen, UpsellModal):
            self.upsell_pushes.append(screen)
        return super().push_screen(screen, callback)


class TestMemoryDriftScreen:
    @pytest.mark.asyncio
    async def test_mounts_with_entitlement(self):
        app = _DriftApp(has_drift_feature=True)
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            container = app.screen.query("#drift-container")
            assert len(container) == 1

    @pytest.mark.asyncio
    async def test_tier_gate_pushes_upsell_when_no_feature(self):
        app = _DriftApp(has_drift_feature=False)
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            # UpsellModal should have been pushed
            assert len(app.upsell_pushes) == 1


def _drift_event(event_id: str, module: str, *, acknowledged: bool = False):
    from types import SimpleNamespace
    return SimpleNamespace(
        id=event_id,
        instance_id="web-1",
        module=module,
        severity="medium",
        detected_at="2026-01-01T00:00:00Z",
        acknowledged_at="2026-01-02T00:00:00Z" if acknowledged else None,
        old_hash="a" * 12,
        new_hash="b" * 12,
        old_envelope_id=None,
        new_envelope_id=f"env-{event_id}",
    )


class _DriftDiffApp(_DriftApp):
    """Drift host with events that records every DriftDiffScreen it opens."""

    def __init__(self, events: list) -> None:
        super().__init__(has_drift_feature=True)
        self.drift_service = _make_drift_service(events)
        self.demo_mode = False
        self.redaction_service = None
        self.memory_retrieval_service = None
        self.diff_pushes: list = []

    def push_screen(self, screen, callback=None):
        from servonaut.screens.memory_drift import DriftDiffScreen
        if isinstance(screen, DriftDiffScreen):
            self.diff_pushes.append(screen)
        return super().push_screen(screen, callback)


class TestMemoryDriftEnterOpensDiff:
    """Enter on a focused drift row opens that event's decrypted diff."""

    @pytest.mark.asyncio
    async def test_enter_on_focused_row_opens_diff(self):
        events = [_drift_event("e1", "os"), _drift_event("e2", "services")]
        app = _DriftDiffApp(events)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            table = app.screen.query_one("#drift-table")
            table.focus()
            table.move_cursor(row=1)
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert len(app.diff_pushes) == 1
            assert app.diff_pushes[0]._event is events[1]

    @pytest.mark.asyncio
    async def test_enter_under_unack_filter_opens_the_visible_event(self):
        """With acknowledged rows hidden, a row still maps to its own event."""
        events = [
            _drift_event("e1", "os", acknowledged=True),
            _drift_event("e2", "services"),
        ]
        app = _DriftDiffApp(events)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.screen.action_toggle_unack()
            table = app.screen.query_one("#drift-table")
            table.focus()
            table.move_cursor(row=0)
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert len(app.diff_pushes) == 1
            assert app.diff_pushes[0]._event is events[1]


class TestMemoryDriftNavigationBridges:
    """Open server, Open memory, Open Memory Sync, and DriftDiffScreen bridges."""

    def test_resolve_drift_target_inventory_memory_only_and_unknown(self):
        from servonaut.screens.memory import MemoryScreen
        from servonaut.screens.memory_drift import resolve_drift_target, resolve_drift_target_detail
        from servonaut.services.redaction_service import RedactionService

        web_inst = {"id": "web-1", "name": "web-1", "provider": "aws", "public_ip": "1.1.1.1"}
        app = SimpleNamespace(
            demo_mode=False,
            redaction_service=RedactionService(),
            instances=[web_inst],
            memory_service=SimpleNamespace(
                list_all=lambda: [
                    {"instance_id": "mem-only", "name": "cache-1", "provider": "aws"},
                    {"instance_id": "custom-db-01", "name": "custom-db-01", "provider": "custom"},
                ],
                get_all_modules=lambda _iid, _prov="": {},
            ),
        )
        assert resolve_drift_target(app, "web-1") == (web_inst, web_inst)

        # Memory-only preserves provider (never relabels aws as custom) and sets real_* + memory_only=True.
        inv, mem, reason = resolve_drift_target_detail(app, "mem-only")
        assert inv is None
        assert reason == "memory_only"
        assert mem is not None and mem["memory_only"] is True
        assert mem["real_id"] == "mem-only" and mem["real_name"] == "cache-1" and mem["real_provider"] == "aws"
        assert "public_ip" not in mem and "host" not in mem
        mem_screen = object.__new__(MemoryScreen)
        mem_screen._instance = mem
        assert mem_screen._read_only is True

        # Demo mode redacts rendered identity fields and re-derives cleanly when toggled.
        app.demo_mode = True
        _inv_d, mem_demo, _ = resolve_drift_target_detail(app, "mem-only")
        assert mem_demo is not None
        assert mem_demo["real_name"] == "cache-1"
        assert mem_demo["name"] != "cache-1"
        app.demo_mode = False

        # custom-* IDs refuse cross-device local inventory matching and report custom_id.
        c_inv, c_mem, c_reason = resolve_drift_target_detail(app, "custom-db-01")
        assert c_inv is None and c_mem is not None and c_reason == "custom_id"
        u_inv, u_mem, u_reason = resolve_drift_target_detail(app, "custom-elsewhere")
        assert u_inv is None and u_mem is None and u_reason == "custom_id"

        # Ambiguous inventory IDs or duplicate server names refuse to guess.
        dup_app = SimpleNamespace(
            demo_mode=False,
            instances=[
                {"id": "dup-id", "name": "alpha", "provider": "aws"},
                {"id": "dup-id", "name": "alpha", "provider": "aws"},
                {"id": "other-1", "name": "shared-name", "provider": "aws"},
                {"id": "other-2", "name": "shared-name", "provider": "ovh"},
            ],
            memory_service=SimpleNamespace(
                list_all=lambda: [{"instance_id": "remote-x", "name": "shared-name", "provider": "aws"}],
                get_all_modules=lambda _iid, _prov="": {},
            ),
        )
        assert resolve_drift_target_detail(dup_app, "dup-id") == (None, None, "ambiguous")
        inv_amb, mem_amb, reason_amb = resolve_drift_target_detail(dup_app, "remote-x")
        assert inv_amb is None and reason_amb == "ambiguous"
        assert mem_amb is not None and mem_amb["real_id"] == "remote-x" and mem_amb["memory_only"] is True

        # Replaced EC2 instance uses name fallback for inventory only, keeping exact-id local memory.
        replaced_app = SimpleNamespace(
            demo_mode=False,
            instances=[{"id": "i-new", "name": "web-1", "provider": "aws"}],
            memory_service=SimpleNamespace(
                list_all=lambda: [{"instance_id": "i-old", "name": "web-1", "provider": "aws"}],
                get_all_modules=lambda _iid, _prov="": {},
            ),
        )
        rep_inv, rep_mem, rep_reason = resolve_drift_target_detail(replaced_app, "i-old")
        assert rep_inv is not None and rep_inv["id"] == "i-new"
        assert rep_mem is not None and rep_mem["real_id"] == "i-old" and rep_mem["memory_only"] is True
        assert rep_reason == "ok"

        replaced_no_mem = SimpleNamespace(
            demo_mode=False,
            instances=[{"id": "i-new", "name": "web-1", "provider": "aws"}],
            memory_service=SimpleNamespace(list_all=lambda: [], get_all_modules=lambda _iid, _prov="": {}),
        )
        rep2_inv, rep2_mem, rep2_reason = resolve_drift_target_detail(replaced_no_mem, "web-1")
        assert rep2_inv is not None and rep2_inv["id"] == "i-new"
        assert rep2_mem is None and rep2_reason == "not_found"

        from servonaut.screens.memory_drift import _drift_unresolved_message
        assert "device where it is configured" not in _drift_unresolved_message("server", "custom_id")

        assert resolve_drift_target(app, "synced-unknown") == (None, None)

        # Lightweight hosts that only implement get_all_modules (no list_all) also resolve cleanly.
        mods_only_app = SimpleNamespace(
            demo_mode=False,
            instances=[],
            memory_service=SimpleNamespace(get_all_modules=lambda iid, _p="": {"os": {}} if iid == "mem-only" else {}),
        )
        inv2, mem2 = resolve_drift_target(mods_only_app, "mem-only")
        assert inv2 is None and mem2 is not None and mem2["id"] == "mem-only" and mem2["memory_only"] is True

    @pytest.mark.asyncio
    async def test_drift_screen_open_server_memory_sync_and_missing_target_guards(self):
        from servonaut.app import ServonautApp
        from servonaut.screens.memory import MemoryScreen
        from servonaut.screens.memory_drift import DriftDiffScreen
        from servonaut.screens.server_actions import ServerActionsScreen

        class _StyledDriftHost(_DriftDiffApp):
            CSS_PATH = CSS_FILES
            vault_available = False
            vault_update_required = False
            connection_service = SimpleNamespace(resolve_profile=lambda _inst: None)
            memory_service = None

        ev_inv = _drift_event("e1", "os")
        ev_missing = SimpleNamespace(
            id="e2", instance_id="remote-only", module="os", severity="medium",
            detected_at="2026-01-01T00:00:00Z", acknowledged_at=None,
            old_hash="a" * 12, new_hash="b" * 12, old_envelope_id=None, new_envelope_id="env-e2",
        )
        app = _StyledDriftHost([ev_inv, ev_missing])
        app.instances = [{"id": "web-1", "name": "web-1", "provider": "aws", "state": "running", "public_ip": "1.1.1.1"}]
        app.memory_sync_service = SimpleNamespace(is_configured=True)
        app.open_memory_sync = MagicMock(spec=lambda *, push=False: None)
        notifications: list[str] = []
        app.notify = lambda msg, **kw: notifications.append(str(msg))  # type: ignore[method-assign]

        async with app.run_test(size=(100, 30)) as pilot:
            await wait_until(lambda: app.screen.query_one("#drift-table").row_count == 2)
            app.memory_sync_service.is_configured = False
            app.screen._sync_open_sync_button()

            assert app.screen.query_one("#btn-drift-open-server").display is True
            assert app.screen.query_one("#btn-drift-open-sync").display is True
            assert app.screen.check_action("open_server", ()) is True
            assert app.screen.check_action("open_memory", ()) is True

            # Open Memory Sync button delegates with push=True
            await click_action(pilot, "#btn-drift-open-sync")
            app.open_memory_sync.assert_called_once_with(push=True)

            # Row 0 (in local inventory) -> pressing 'o' opens ServerActionsScreen
            table = app.screen.query_one("#drift-table")
            table.focus()
            table.move_cursor(row=0)
            await wait_until(lambda: app.screen.query_one("#btn-drift-open-server").disabled is False)
            await pilot.press("o")
            await wait_until(lambda: isinstance(app.screen, ServerActionsScreen))
            await pilot.press("escape")
            await wait_until(lambda: app.screen.query("#drift-table") and isinstance(app.screen.check_action("open_server", ()), bool))

            # DriftDiffScreen offers o/m bindings and re-resolves on button/key press
            app.screen.action_view_diff()
            diff_screen = await wait_for_screen_ready(
                app,
                DriftDiffScreen,
                required=("#drift-diff-content", "#drift-diff-open-server", "#drift-diff-open-memory"),
            )
            assert diff_screen.check_action("open_server", ()) is True
            assert diff_screen.check_action("open_memory", ()) is True
            # Mounted is not laid out: a click before layout lands at the screen's corner.
            button = await wait_for_click_target(app, "#drift-diff-open-memory", center=True)
            assert await pilot.click(button, offset=(button.region.width // 2, button.region.height // 2))
            await wait_until(lambda: isinstance(app.screen, MemoryScreen))
            assert not any(isinstance(s, DriftDiffScreen) for s in app.screen_stack)
            await pilot.press("escape")
            await wait_until(lambda: bool(app.screen.query("#drift-table")))

            # Row 1 (remote-only) dynamically disables o/m buttons and bindings; direct call warns safely
            table.move_cursor(row=1)
            await wait_until(lambda: app.screen.query_one("#btn-drift-open-server").disabled is True)
            assert app.screen.query_one("#btn-drift-open-memory").disabled is True
            assert app.screen.check_action("open_server", ()) is False
            assert app.screen.check_action("open_memory", ()) is False
            app.screen.action_open_server()
            app.screen.action_open_memory()
            assert any("not in local inventory" in m for m in notifications)
            assert any("No local memory or inventory entry" in m for m in notifications)

    @pytest.mark.asyncio
    async def test_fleet_memory_drift_tab_gates_open_actions_to_drift_tab(self, tmp_path):
        from servonaut.config.manager import ConfigManager
        from servonaut.config.schema import AppConfig
        from servonaut.screens.fleet_memory import FleetMemoryScreen
        from servonaut.screens.memory import MemoryScreen
        from servonaut.screens.server_actions import ServerActionsScreen
        from servonaut.services.custom_server_service import CustomServerService

        class _FleetDriftApp(App):
            CSS_PATH = CSS_FILES
            demo_mode = False
            redaction_service = None
            vault_available = False
            vault_update_required = False
            memory_service = None
            fleet_service = None
            fleet_scan_service = None
            shared_memory_reader = None
            export_service = None
            connection_service = SimpleNamespace(resolve_profile=lambda _inst: None)

            def __init__(self) -> None:
                super().__init__()
                cm = ConfigManager(config_path=str(tmp_path / "config.json"))
                cm.save(AppConfig())
                self.config_manager = cm
                self.custom_server_service = CustomServerService(cm)
                self.instances = [
                    {"id": "web-1", "name": "web-1", "provider": "aws", "state": "running", "public_ip": "1.1.1.1"},
                ]
                self.auth_service = _auth_with_feature({"memory_sync": True, "memory_drift": True})
                self.memory_sync_service = SimpleNamespace(is_configured=True, is_enrolled_locally=lambda: True)
                self.drift_service = _make_drift_service([
                    _drift_event("e1", "os"),
                    SimpleNamespace(
                        id="e2", instance_id="remote-only", module="os", severity="low",
                        detected_at="2026-01-01T00:00:00Z", acknowledged_at=None,
                        old_hash="a" * 12, new_hash="b" * 12, old_envelope_id=None, new_envelope_id="env-e2",
                    ),
                ])

        app = _FleetDriftApp()
        async with app.run_test(size=(160, 50)) as pilot:
            screen = FleetMemoryScreen()
            await app.push_screen(screen)
            await wait_until(lambda: bool(screen.query("#memory_tabs")))
            assert screen.check_action("drift_open_server", ()) is False
            assert screen.check_action("drift_open_memory", ()) is False

            screen.activate_tab("drift")
            table = screen.query_one("#drift-table")
            await wait_until(lambda: table.row_count == 2 and screen.check_action("drift_open_server", ()) is True)
            assert screen.check_action("drift_open_memory", ()) is True

            # Pressing o / m on paired Row 0 navigates directly to ServerActionsScreen / MemoryScreen
            table.focus()
            await pilot.press("o")
            await wait_until(lambda: isinstance(app.screen, ServerActionsScreen))
            await pilot.press("escape")
            await wait_until(lambda: app.screen is screen)

            table.focus()
            await pilot.press("m")
            await wait_until(lambda: isinstance(app.screen, MemoryScreen))
            await pilot.press("escape")
            await wait_until(lambda: app.screen is screen)

            # Unresolved Row 1 dynamically disables both actions
            table.move_cursor(row=1)
            await wait_until(lambda: screen.check_action("drift_open_server", ()) is False)
            assert screen.check_action("drift_open_memory", ()) is False

    @pytest.mark.asyncio
    async def test_demo_mode_memory_only_opens_from_drift_and_diff(self):
        from servonaut.screens.memory import MemoryScreen
        from servonaut.screens.memory_drift import DriftDiffScreen
        from servonaut.services.redaction_service import RedactionService

        ev_mem = SimpleNamespace(
            id="e-mem", instance_id="mem-only", module="os", severity="medium",
            detected_at="2026-01-01T00:00:00Z", acknowledged_at=None,
            old_hash="a" * 12, new_hash="b" * 12, old_envelope_id=None, new_envelope_id="env-mem",
        )

        class _DemoDriftHost(_DriftDiffApp):
            CSS_PATH = CSS_FILES
            demo_mode = True
            redaction_service = RedactionService()
            vault_available = False
            vault_update_required = False
            memory_service = SimpleNamespace(
                list_all=lambda: [{"instance_id": "mem-only", "name": "cache-1", "provider": "aws"}],
                get_all_modules=lambda _iid, _prov="": {},
            )

        app = _DemoDriftHost([ev_mem])
        app.instances = []
        app.memory_sync_service = SimpleNamespace(is_configured=True)
        async with app.run_test(size=(100, 30)) as pilot:
            await wait_until(lambda: app.screen.query_one("#drift-table").row_count == 1)
            table = app.screen.query_one("#drift-table")
            table.focus()
            await wait_until(lambda: app.screen.check_action("open_memory", ()) is True)
            assert app.screen.check_action("open_server", ()) is False

            await pilot.press("m")
            await wait_until(lambda: isinstance(app.screen, MemoryScreen))
            assert app.screen._instance["real_id"] == "mem-only"
            await pilot.press("escape")
            await wait_until(lambda: bool(app.screen.query("#drift-table")))

            app.screen.action_view_diff()
            diff_screen = await wait_for_screen_ready(
                app, DriftDiffScreen, required=("#drift-diff-open-memory",),
            )
            await pilot.press("m")
            await wait_until(lambda: isinstance(app.screen, MemoryScreen))

    @pytest.mark.asyncio
    async def test_fleet_memory_drift_cursor_preserved_and_target_lookup_cached(self, tmp_path):
        from servonaut.config.manager import ConfigManager
        from servonaut.config.schema import AppConfig
        from servonaut.screens.fleet_memory import FleetMemoryScreen
        from servonaut.services.custom_server_service import CustomServerService
        from servonaut.widgets.upsell_modal import UpsellModal
        from textual.screen import ModalScreen

        list_all_calls = 0

        def _count_list_all():
            nonlocal list_all_calls
            list_all_calls += 1
            return [{"instance_id": "mem-only", "name": "cache-1", "provider": "aws"}]

        class _CountingHost(App):
            CSS_PATH = CSS_FILES
            demo_mode = False
            redaction_service = None
            vault_available = False
            vault_update_required = False
            fleet_service = None
            fleet_scan_service = None
            shared_memory_reader = None
            export_service = None
            connection_service = SimpleNamespace(resolve_profile=lambda _inst: None)

            def __init__(self) -> None:
                super().__init__()
                cm = ConfigManager(config_path=str(tmp_path / "config.json"))
                cm.save(AppConfig())
                self.config_manager = cm
                self.custom_server_service = CustomServerService(cm)
                self.instances = [{"id": "web-1", "name": "web-1", "provider": "aws", "state": "running"}]
                self.auth_service = _auth_with_feature({"memory_sync": True, "memory_drift": True})
                self.memory_sync_service = SimpleNamespace(is_configured=True, is_enrolled_locally=lambda: True)
                self.memory_service = SimpleNamespace(
                    list_all=_count_list_all,
                    get_all_modules=lambda _iid, _prov="": {},
                )
                self.drift_service = _make_drift_service([
                    _drift_event("e1", "os"),
                    SimpleNamespace(
                        id="e2", instance_id="mem-only", module="os", severity="low",
                        detected_at="2026-01-01T00:00:00Z", acknowledged_at=None,
                        old_hash="a" * 12, new_hash="b" * 12, old_envelope_id=None, new_envelope_id="env-e2",
                    ),
                    SimpleNamespace(
                        id="e3", instance_id="remote-only", module="os", severity="low",
                        detected_at="2026-01-01T00:00:00Z", acknowledged_at=None,
                        old_hash="a" * 12, new_hash="b" * 12, old_envelope_id=None, new_envelope_id="env-e3",
                    ),
                ])

        class _DummyModal(ModalScreen[None]):
            def compose(self):
                from textual.widgets import Static
                yield Static("ok")

        app = _CountingHost()
        async with app.run_test(size=(160, 50)) as pilot:
            screen = FleetMemoryScreen()
            await app.push_screen(screen)
            await wait_until(lambda: bool(screen.query("#memory_tabs")))
            screen.activate_tab("drift")
            table = screen.query_one("#drift-table")
            await wait_until(lambda: table.row_count == 3 and table.has_focus)

            table.move_cursor(row=1)
            await wait_until(lambda: table.cursor_row == 1 and screen.check_action("drift_open_memory", ()) is True)
            calls_after_row1 = list_all_calls
            for _ in range(5):
                screen.check_action("drift_open_server", ())
                screen.check_action("drift_open_memory", ())
            table.move_cursor(row=0)
            await wait_until(lambda: table.cursor_row == 0)
            table.move_cursor(row=1)
            await wait_until(lambda: table.cursor_row == 1)
            assert list_all_calls == calls_after_row1

            modal = _DummyModal()
            await app.push_screen(modal)
            await wait_until(lambda: app.screen is modal)
            modal.dismiss(None)
            await wait_until(lambda: app.screen is screen)
            assert table.cursor_row == 1

            screen._populate_table()
            screen.query_one("#memory_drift_pane")._cursor_drift_target_detail()
            assert list_all_calls == calls_after_row1 + 1

            # Dismantling screen skips activate_tab / UpsellModal push.
            app.auth_service = _auth_with_feature({})
            with (
                patch.object(screen, "is_being_dismantled", return_value=True),
                patch.object(app, "push_screen") as push_spy,
            ):
                screen.activate_tab("export")
                push_spy.assert_not_called()
                assert not isinstance(app.screen, UpsellModal)


# ---------------------------------------------------------------------------
# MemoryExportScreen
# ---------------------------------------------------------------------------


class _ExportApp(App):
    """Host that mounts MemoryExportScreen."""

    def __init__(self, has_export_feature: bool = True) -> None:
        super().__init__()
        self.auth_service = _auth_with_feature(
            {"memory_compliance_export": has_export_feature}
        )
        self.export_service = MagicMock()
        self.export_service.export = AsyncMock(return_value="/tmp/test-export.tar.gz")
        self.export_service.verify_export = AsyncMock(return_value=True)
        self.upsell_pushes: list = []

    def on_mount(self) -> None:
        from servonaut.screens.memory_export import MemoryExportScreen
        self.push_screen(MemoryExportScreen())

    def push_screen(self, screen, callback=None):
        from servonaut.widgets.upsell_modal import UpsellModal
        if isinstance(screen, UpsellModal):
            self.upsell_pushes.append(screen)
        return super().push_screen(screen, callback)


class TestMemoryExportScreen:
    @pytest.mark.asyncio
    async def test_renders_with_entitlement(self):
        app = _ExportApp(has_export_feature=True)
        async with app.run_test(size=(100, 30)):
            await wait_until(lambda: len(app.screen.query("#export-container")) == 1)

    @pytest.mark.asyncio
    async def test_tier_gate_pushes_upsell_when_no_feature(self):
        app = _ExportApp(has_export_feature=False)
        async with app.run_test(size=(100, 30)):
            await wait_until(lambda: len(app.upsell_pushes) == 1)

    @pytest.mark.asyncio
    async def test_start_export_button_present(self):
        app = _ExportApp(has_export_feature=True)
        async with app.run_test(size=(100, 30)):
            await wait_until(lambda: len(app.screen.query("#btn-export-start")) == 1)

    @pytest.mark.asyncio
    async def test_export_presets_sync_bridge_and_preflight_validation(self, tmp_path):
        from datetime import datetime, timedelta, timezone
        from servonaut.app import ServonautApp
        from servonaut.services.api_client import APIClient
        from servonaut.services.memory.export_service import MemoryExportService
        from servonaut.services.memory.rate_limiter import RateLimiter

        class _StyledExportApp(_ExportApp):
            CSS_PATH = CSS_FILES
            demo_mode = False
            redaction_service = None
            vault_available = False
            vault_update_required = False

            def __init__(self, *, sync_configured: bool = False, sync_state: str = "idle") -> None:
                super().__init__(has_export_feature=True)
                self.memory_sync_service = SimpleNamespace(
                    is_configured=sync_configured,
                    status=SimpleNamespace(state=sync_state),
                )
                self.open_memory_sync = MagicMock(spec=lambda *, push=False: None)

        # Unconfigured sync -> Open Memory Sync button visible, status explains setup, routes with push=True
        app = _StyledExportApp(sync_configured=False)
        api = MagicMock(spec=APIClient)
        api.get_bytes = AsyncMock(return_value=(b"tarbytes", {"content-disposition": 'attachment; filename="ok.tar.gz"'}))
        limiter = MagicMock(spec=RateLimiter)
        limiter.acquire = AsyncMock()
        real_export = MemoryExportService(api_client=api, rate_limiter=limiter, auth_service=app.auth_service)
        real_export.EXPORT_DIR = tmp_path / "exports"
        real_export.SIGNING_KEY_CACHE = tmp_path / "keys.json"
        real_export.verify_export = AsyncMock(return_value=True)
        app.export_service = real_export

        async with app.run_test(size=(100, 30)) as pilot:
            await wait_until(lambda: bool(app.screen.query("#btn-export-open-sync")))
            sync_btn = app.screen.query_one("#btn-export-open-sync")
            status = app.screen.query_one("#export-status")
            assert sync_btn.display is True
            assert "Memory Sync is not set up" in str(status.content)
            await click_action(pilot, "#btn-export-open-sync")
            app.open_memory_sync.assert_called_once_with(push=True)

            # Presets populate UTC YYYY-MM-DD bounds; All time clears both
            today = datetime.now(timezone.utc).date()
            from_in = app.screen.query_one("#export-from-input")
            to_in = app.screen.query_one("#export-to-input")
            for bid, days in (
                ("#btn-export-preset-7d", 7),
                ("#btn-export-preset-30d", 30),
                ("#btn-export-preset-90d", 90),
            ):
                await click_action(pilot, bid)
                expected_from = (today - timedelta(days=days)).isoformat()
                expected_to = today.isoformat()
                await wait_until(lambda ef=expected_from, et=expected_to: from_in.value == ef and to_in.value == et)
            await click_action(pilot, "#btn-export-preset-all")
            await wait_until(lambda: from_in.value == "" and to_in.value == "")

            # Invalid date & inverted range fail pre-flight without touching rate limiter or API
            start_btn = app.screen.query_one("#btn-export-start")
            from_in.value = "not-a-date"
            to_in.value = ""
            await click_action(pilot, "#btn-export-start")
            await wait_until(lambda: "Invalid ISO-8601 date" in str(status.content))
            limiter.acquire.assert_not_awaited()
            api.get_bytes.assert_not_awaited()

            await wait_until(lambda: not start_btn.has_class("-active"))
            from_in.value = "2026-05-10"
            to_in.value = "2026-05-01"
            await click_action(pilot, "#btn-export-start")
            await wait_until(lambda: "From date must not be after To date" in str(status.content))
            limiter.acquire.assert_not_awaited()
            api.get_bytes.assert_not_awaited()

            # Valid naive + Z timestamps normalize to canonical UTC Z bounds
            await wait_until(lambda: not start_btn.has_class("-active"))
            from_in.value = "2026-05-01T00:00:00"
            to_in.value = "2026-05-01T23:59:59Z"
            await click_action(pilot, "#btn-export-start")
            await wait_until(lambda: api.get_bytes.await_count == 1)
            assert limiter.acquire.await_count == 1
            api.get_bytes.assert_awaited_once_with(
                "/api/v1/memory/export",
                params={"from": "2026-05-01T00:00:00Z", "to": "2026-05-01T23:59:59Z"},
            )

            # Date-only bounds normalize to midnight UTC start and 23:59:59Z end of day
            await wait_until(lambda: not start_btn.has_class("-active"))
            from_in.value = "2026-05-02"
            to_in.value = "2026-05-02"
            await click_action(pilot, "#btn-export-start")
            await wait_until(lambda: api.get_bytes.await_count == 2)
            assert limiter.acquire.await_count == 2
            api.get_bytes.assert_awaited_with(
                "/api/v1/memory/export",
                params={"from": "2026-05-02T00:00:00Z", "to": "2026-05-02T23:59:59Z"},
            )

        # Configured & healthy hides button; configured & locked/error shows it
        healthy = _StyledExportApp(sync_configured=True, sync_state="idle")
        async with healthy.run_test(size=(160, 50)):
            await wait_until(lambda: bool(healthy.screen.query("#btn-export-open-sync")))
            assert healthy.screen.query_one("#btn-export-open-sync").display is False

        locked = _StyledExportApp(sync_configured=True, sync_state="locked")
        async with locked.run_test(size=(160, 50)):
            await wait_until(lambda: bool(locked.screen.query("#btn-export-open-sync")))
            assert locked.screen.query_one("#btn-export-open-sync").display is True

    @pytest.mark.asyncio
    async def test_export_worker_is_exclusive(self):
        app = _ExportApp(has_export_feature=True)
        async with app.run_test(size=(100, 30)):
            await wait_until(lambda: len(app.screen.query("#export-container")) == 1)
            with patch.object(app.screen, "run_worker") as run_worker:
                app.screen.action_start_export()
                assert len(run_worker.call_args_list) == 1
                coro = run_worker.call_args_list[0].args[0]
                coro.close()
                assert run_worker.call_args_list[0].kwargs.get("exclusive") is True
                assert run_worker.call_args_list[0].kwargs.get("group") == "memory_export"


# ---------------------------------------------------------------------------
# SettingsScreen — Memory Sync section
# (Replaces the deleted MemorySettingsScreen tests after consolidation.)
# ---------------------------------------------------------------------------


def _make_sync_service(*, configured: bool) -> MagicMock:
    """Mock memory_sync_service exposing only what the settings gate inspects."""
    sync = MagicMock()
    sync.is_configured = configured
    return sync


class _SettingsApp(App):
    """Host that mounts the real SettingsScreen with mocked dependencies.

    Loads the production CSS bundle (styles/) so tests catch layout regressions
    (e.g. a Container collapsing to height=1 because no `height: auto`
    rule exists for it).
    """

    CSS_PATH = CSS_FILES

    def __init__(
        self,
        *,
        has_memory_sync_feature: bool,
        sync_configured: bool,
    ) -> None:
        super().__init__()
        from servonaut.config.schema import AppConfig
        # Real config object — settings.py touches a lot of attributes
        # during _load_settings and _populate_*.
        self._config = AppConfig()
        self.config_manager = MagicMock()
        self.config_manager.get = MagicMock(return_value=self._config)
        self.auth_service = _auth_with_feature(
            {"memory_sync": has_memory_sync_feature}
        )
        self.memory_settings_service = _make_settings_service()
        self.memory_sync_service = _make_sync_service(configured=sync_configured)
        # OVH and config_sync nav are unrelated; the screen only needs
        # them to exist as either a service or None.
        self.ovh_service = None
        self.config_sync_service = None

    def on_mount(self) -> None:
        from servonaut.screens.settings import SettingsScreen
        self.push_screen(SettingsScreen())


async def _open_memory_sync_panel(app, pilot) -> None:
    """Switch the settings shell to the Memory Sync panel.

    Post-refactor the settings screen is a master/detail shell that mounts
    each category as a panel (hidden unless active). The Memory Sync panel is
    not the default, so we activate it via the shell's switch before asserting.
    """
    app.screen._switch_to("memory_sync")
    await pilot.pause()
    await pilot.pause()


class TestSettingsScreenMemorySync:
    """Verify the Memory Sync panel's gating + load path.

    Gate: the form section is visible ONLY for authenticated users with the
    ``memory_sync`` entitlement. Non-entitled users get the discovery
    affordance via the sidebar, and the panel itself says why the form is missing, in the same words as the
    Memory screen's banner.
    """

    @pytest.mark.asyncio
    async def test_section_hidden_when_not_entitled(self):
        app = _SettingsApp(has_memory_sync_feature=False, sync_configured=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await _open_memory_sync_panel(app, pilot)
            section = app.screen.query_one("#settings_msync_section")
            assert section.display is False
            note = app.screen.query_one("#settings_msync_gate_note")
            assert note.display is True
            assert "available with the Solo plan" in note.render().plain

    @pytest.mark.asyncio
    async def test_section_visible_but_disabled_when_entitled_not_configured(self):
        app = _SettingsApp(has_memory_sync_feature=True, sync_configured=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await _open_memory_sync_panel(app, pilot)
            section = app.screen.query_one("#settings_msync_section")
            assert section.display is True
            # Regression: without `height: auto` on the section container it
            # collapses to height=1 and renders all children on a single row —
            # display=True but invisible to the user. The section needs enough
            # rows for the note + status banner + 3 setting rows + button row.
            assert section.size.height >= 10, (
                f"Section visually collapsed: height={section.size.height}"
            )
            # Inputs + buttons must be disabled so the user cannot edit
            # values that have no backing keypair to encrypt against.
            for wid in (
                "#settings_msync_digest",
                "#settings_msync_mercure",
                "#settings_msync_ai_mode",
                "#btn_msync_save",
                "#btn_msync_reload",
            ):
                assert app.screen.query_one(wid).disabled is True
            status = app.screen.query_one("#settings_msync_status", Static)
            assert "Memory Sync is locked" in str(status.render())

    @pytest.mark.asyncio
    async def test_section_loads_settings_when_entitled_and_configured(self):
        app = _SettingsApp(has_memory_sync_feature=True, sync_configured=True)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await _open_memory_sync_panel(app, pilot)
            await pilot.pause()  # let the load worker run
            await pilot.pause()
            section = app.screen.query_one("#settings_msync_section")
            assert section.display is True
            # Inputs come from the mocked settings_service (digest=weekly,
            # mercure=True, ai_consent_mode="off")
            digest = app.screen.query_one("#settings_msync_digest", Select)
            assert digest.value == "weekly"
            mercure = app.screen.query_one("#settings_msync_mercure", Switch)
            assert mercure.value is True
            assert app.memory_settings_service.get_settings.await_count == 1

    @pytest.mark.asyncio
    async def test_auto_sync_switch_loads_from_settings(self):
        """The auto-sync switch value is populated from MemorySettings.auto_sync_enabled."""
        app = _SettingsApp(has_memory_sync_feature=True, sync_configured=True)
        # Override the settings service to return auto_sync_enabled=True.
        app.memory_settings_service = _make_settings_service(auto_sync=True)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await _open_memory_sync_panel(app, pilot)
            await pilot.pause()
            await pilot.pause()
            auto_sync_sw = app.screen.query_one("#settings_msync_auto_sync", Switch)
            assert auto_sync_sw.value is True

    @pytest.mark.asyncio
    async def test_auto_sync_switch_defaults_false_from_settings(self):
        """The auto-sync switch is False when settings returns auto_sync_enabled=False."""
        app = _SettingsApp(has_memory_sync_feature=True, sync_configured=True)
        app.memory_settings_service = _make_settings_service(auto_sync=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await _open_memory_sync_panel(app, pilot)
            await pilot.pause()
            await pilot.pause()
            auto_sync_sw = app.screen.query_one("#settings_msync_auto_sync", Switch)
            assert auto_sync_sw.value is False

    @pytest.mark.asyncio
    async def test_auto_sync_delta_sent_on_save(self):
        """Toggling auto-sync and saving sends auto_sync_enabled in the PATCH delta."""
        from unittest.mock import call
        from servonaut.services.memory.interfaces import MemorySettings

        # Start with auto_sync=False so toggling to True produces a delta.
        app = _SettingsApp(has_memory_sync_feature=True, sync_configured=True)
        updated_settings = MemorySettings(
            digest_frequency="weekly",
            mercure_push_enabled=True,
            anomaly_rules={},
            raw={},
            ai_consent_mode="off",
            auto_sync_enabled=True,
        )
        svc = _make_settings_service(auto_sync=False)
        svc.patch_settings = AsyncMock(return_value=updated_settings)
        app.memory_settings_service = svc
        # Provide a no-op _refresh_memory_sync_loop so the panel's await doesn't crash.
        async def _noop_refresh():
            pass
        app._refresh_memory_sync_loop = _noop_refresh

        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await _open_memory_sync_panel(app, pilot)
            await pilot.pause()
            await pilot.pause()
            # Toggle the switch on.
            auto_sync_sw = app.screen.query_one("#settings_msync_auto_sync", Switch)
            auto_sync_sw.value = True
            # Click Save.
            await click_action(pilot, "#btn_msync_save")
            await pilot.pause()
            await pilot.pause()

        # patch_settings must have been called with the delta including auto_sync_enabled.
        patch_calls = svc.patch_settings.call_args_list
        assert len(patch_calls) >= 1
        last_call_kwargs = patch_calls[-1].kwargs if patch_calls[-1].kwargs else {}
        last_call_args = patch_calls[-1].args
        # patch_settings is called as svc.patch_settings(delta_dict)
        sent_delta = last_call_args[0] if last_call_args else last_call_kwargs.get("delta", {})
        assert "auto_sync_enabled" in sent_delta
        assert sent_delta["auto_sync_enabled"] is True

    @pytest.mark.asyncio
    async def test_auto_unlock_status_refreshes_after_manage_screen_back(self):
        """Returning from Manage refreshes the device-local unlock status."""
        from dataclasses import replace
        from types import SimpleNamespace

        from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

        with patch(
            "servonaut.services.memory.passphrase_store.keyring_available",
            return_value=True,
        ):
            app = _SettingsApp(
                has_memory_sync_feature=True,
                sync_configured=True,
            )
            app.memory_sync_service.status = SimpleNamespace(
                last_sync_at=None,
                quota=None,
                pending_envelopes=0,
            )
            app.memory_sync_service.get_key_material.return_value = None
            async with app.run_test(size=(140, 48)) as pilot:
                await pilot.pause()
                app.screen._switch_to("memory")
                await pilot.pause()
                panel = app.screen._panels["memory"]
                status = panel.query_one(
                    "#memory_device_auto_unlock_status", Static
                )
                assert status.render().plain == "Off"

                await pilot.click("#memory_manage_device_auto_unlock")
                await pilot.pause()
                assert isinstance(app.screen, MemorySyncSetupScreen)

                app._config.memory = replace(
                    app._config.memory,
                    sync_remember_device=True,
                )
                await pilot.press("escape")
                await pilot.pause()
                assert status.render().plain == "On (30-day re-prompt)"


# ---------------------------------------------------------------------------
# ShareInstanceModal
# ---------------------------------------------------------------------------


class _ShareApp(App):
    """Host that mounts ShareInstanceModal."""

    CSS_PATH = CSS_FILES

    def __init__(self, has_share_feature: bool = True) -> None:
        super().__init__()
        self.auth_service = _auth_with_feature(
            {"memory_team_share": has_share_feature}
        )
        self.team_memory_service = MagicMock()
        self.team_memory_service.list_team_member_keys = AsyncMock(return_value=[])
        self.team_memory_service.share_instance = AsyncMock(return_value=MagicMock())
        self.dismissed_value = "__sentinel__"
        self.upsell_pushes: list = []
        self._instance = {
            "id": "i-test123",
            "name": "test-server",
            "provider": "aws",
        }

    def on_mount(self) -> None:
        from servonaut.screens.memory_share import ShareInstanceScreen
        self.push_screen(ShareInstanceScreen(self._instance))

    def push_screen(self, screen, callback=None):
        from servonaut.widgets.upsell_modal import UpsellModal
        if isinstance(screen, UpsellModal):
            self.upsell_pushes.append(screen)
        return super().push_screen(screen, callback)


class TestShareInstanceScreen:
    @pytest.mark.asyncio
    async def test_renders_with_entitlement(self):
        app = _ShareApp(has_share_feature=True)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            container = app.screen.query("#share-container")
            assert len(container) == 1
            # Sidebar must be present — this is the whole point of the
            # ModalScreen → Screen conversion.
            assert len(app.screen.query("Sidebar")) == 1

    @pytest.mark.asyncio
    async def test_instance_name_in_title(self):
        app = _ShareApp(has_share_feature=True)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            title = app.screen.query_one("#share-title", Static)
            assert "test-server" in str(title.render())

    @pytest.mark.asyncio
    async def test_cancel_pops_screen(self):
        app = _ShareApp(has_share_feature=True)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            stack_depth_before = len(app.screen_stack)
            await click_action(pilot, "#share-btn-cancel")
            await pilot.pause()
            assert len(app.screen_stack) == stack_depth_before - 1

    @pytest.mark.asyncio
    async def test_escape_pops_screen(self):
        app = _ShareApp(has_share_feature=True)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            stack_depth_before = len(app.screen_stack)
            await pilot.press("escape")
            await pilot.pause()
            assert len(app.screen_stack) == stack_depth_before - 1


def _share_app_with_team() -> "_ShareApp":
    app = _ShareApp(has_share_feature=True)
    app.auth_service.list_teams = AsyncMock(
        return_value=[{"name": "Ops", "slug": "ops"}],
    )
    return app


class TestShareInstanceModuleSelection:
    """Only the modules the user leaves ticked reach share_instance."""

    @pytest.mark.asyncio
    async def test_picker_offers_real_module_names(self):
        from textual.widgets import SelectionList
        from servonaut.services.memory.modules import default_module_names

        app = _share_app_with_team()
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.pause()
            sel = app.screen.query_one("#share-modules-list", SelectionList)
            values = [sel.get_option_at_index(i).value for i in range(sel.option_count)]
            assert values == default_module_names() + ["annotations", "findings"]
            # The probed modules earlier releases offered, plus notes and
            # findings (the form says what they hold); the rest are opt-in.
            assert set(sel.selected) == {
                "os", "runtimes", "services", "git", "logs", "annotations", "findings",
            }

    @pytest.mark.asyncio
    async def test_deselected_module_is_not_shared(self):
        from textual.widgets import SelectionList

        app = _share_app_with_team()
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.pause()
            sel = app.screen.query_one("#share-modules-list", SelectionList)
            sel.deselect("git")
            sel.select("databases")
            app.screen.query_one("#share-btn-confirm").press()
            await pilot.pause(0.3)
        kwargs = app.team_memory_service.share_instance.call_args.kwargs
        assert kwargs["team_slug"] == "ops"
        assert sorted(kwargs["modules"]) == [
            "annotations", "databases", "findings", "logs", "os", "runtimes", "services",
        ]

    @pytest.mark.asyncio
    async def test_empty_selection_shares_nothing(self):
        from textual.widgets import SelectionList

        app = _share_app_with_team()
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.pause()
            sel = app.screen.query_one("#share-modules-list", SelectionList)
            sel.deselect_all()
            app.screen.query_one("#share-btn-confirm").press()
            await pilot.pause(0.3)
            status = app.screen.query_one("#share-status", Static)
            assert "at least one module" in str(status.render())
        app.team_memory_service.share_instance.assert_not_called()


# ---------------------------------------------------------------------------
# Manual sync / FleetMemoryScreen tab-gates mount & dismantle race guards
# ---------------------------------------------------------------------------


class _ManualSyncRaceApp(App):
    """Minimal host driving MemorySyncSetupScreen manual sync against FleetMemoryScreen."""

    CSS_PATH = CSS_FILES
    demo_mode = False
    redaction_service = None
    instances: list = []
    fleet_scan_service = None
    team_service = None
    memory_key_custody = None

    def __init__(self) -> None:
        super().__init__()
        from servonaut.config.manager import ConfigManager
        from servonaut.services.memory.service import MemoryService
        from servonaut.services.memory.sync_service import MemorySyncService

        self.config_manager = MagicMock(spec=ConfigManager)
        self.config_manager.get.return_value = SimpleNamespace(
            memory=SimpleNamespace(
                enabled=True,
                auto_scan_enabled=False,
                sync_disabled=False,
                sync_remember_device=False,
            ),
            theme="dark",
        )
        self.auth_service = _auth_with_feature(
            {
                "memory_sync": True,
                "memory_drift": True,
                "memory_compliance_export": True,
            }
        )
        self.auth_service.plan = "teams"
        self.memory_service = MagicMock(spec=MemoryService)
        self.memory_service.list_all.return_value = []
        self.memory_sync_service = MagicMock(spec=MemorySyncService)
        self.memory_sync_service.is_configured = True
        self.memory_sync_service.key_source = "passphrase"
        self.memory_sync_service.status = SimpleNamespace(
            pending_envelopes=0,
            last_error=None,
            halted_reason=None,
            last_sync_at=None,
            quota=None,
        )
        self.memory_sync_service.backfill_from_local_store.return_value = 0
        self.notices: list[tuple[str, str]] = []

    def notify(self, message: str, *, severity: str = "information", **_kw) -> None:
        self.notices.append((severity, str(message)))


class TestFleetMemoryTabGatesRace:
    @pytest.mark.asyncio
    async def test_manual_sync_finishing_while_fleet_memory_mounts_does_not_crash(self):
        import asyncio
        from textual.widgets import TabbedContent
        from textual.widgets._tabbed_content import ContentTabs
        from servonaut.screens.fleet_memory import FleetMemoryScreen
        from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen
        from tests._async_bounds import wait_for_screen_ready, wait_until

        drain_entered = asyncio.Event()
        drain_gate = asyncio.Event()

        async def slow_drain():
            drain_entered.set()
            await drain_gate.wait()
            return SimpleNamespace(accepted=[], rejected=[])

        app = _ManualSyncRaceApp()
        app.memory_sync_service.drain_now = slow_drain

        async with app.run_test(size=(120, 40)):
            sync_screen = MemorySyncSetupScreen()
            await app.push_screen(sync_screen)
            await wait_for_screen_ready(app, sync_screen)

            sync_screen._start_sync_now()
            await asyncio.wait_for(drain_entered.wait(), timeout=5.0)
            assert getattr(app, "_memory_manual_sync_in_progress", False) is True

            fleet = FleetMemoryScreen()
            app.push_screen(fleet)

            async def _unpopulated_tabs() -> bool:
                try:
                    ct = fleet.query_one(ContentTabs)
                except Exception:
                    return False
                return not list(ct.query("Tab"))

            await wait_until(lambda: bool(fleet.query("#memory_tabs")))
            # Yield until ContentTabs attaches before its Tab children finish mounting.
            for _ in range(30):
                if await _unpopulated_tabs():
                    break
                await asyncio.sleep(0)
            assert not fleet.is_mounted

            drain_gate.set()
            await app.workers.wait_for_complete()
            await wait_until(
                lambda: fleet.is_mounted
                and fleet.query_one("#memory_tabs", TabbedContent)
                .get_tab("mem_tab_drift")
                .display
                is True
                and fleet.query_one("#memory_tabs", TabbedContent)
                .get_tab("mem_tab_export")
                .display
                is True
            )

            assert app._exception is None
            assert app.is_running is True
            assert getattr(app, "_memory_manual_sync_in_progress", False) is False

    @pytest.mark.asyncio
    async def test_refresh_visible_sync_screen_skips_dismantling_fleet_memory(self):
        import asyncio
        from servonaut.screens.fleet_memory import FleetMemoryScreen
        from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen
        from tests._async_bounds import wait_for_screen_ready

        drain_entered = asyncio.Event()
        drain_gate = asyncio.Event()

        async def slow_drain():
            drain_entered.set()
            await drain_gate.wait()
            return SimpleNamespace(accepted=[], rejected=[])

        app = _ManualSyncRaceApp()
        app.memory_sync_service.drain_now = slow_drain

        async with app.run_test(size=(120, 40)):
            sync_screen = MemorySyncSetupScreen()
            await app.push_screen(sync_screen)
            await wait_for_screen_ready(app, sync_screen)

            fleet = FleetMemoryScreen()
            await app.push_screen(fleet)
            await wait_for_screen_ready(app, fleet)

            sync_screen._start_sync_now()
            await asyncio.wait_for(drain_entered.wait(), timeout=5.0)

            with (
                patch.object(fleet, "is_being_dismantled", return_value=True),
                patch.object(fleet, "refresh_memory_sync_progress") as refresh_spy,
            ):
                drain_gate.set()
                await app.workers.wait_for_complete()

            refresh_spy.assert_not_called()
            assert app._exception is None
            assert app.is_running is True

    @pytest.mark.asyncio
    async def test_manual_sync_worker_logs_and_surfaces_unexpected_error_without_crashing(self):
        from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen
        from tests._async_bounds import wait_for_screen_ready, wait_until

        app = _ManualSyncRaceApp()
        app.memory_sync_service.drain_now = AsyncMock(
            return_value=SimpleNamespace(accepted=[], rejected=[])
        )
        app.memory_service.list_all.side_effect = RuntimeError("unexpected boom")

        async with app.run_test(size=(120, 40)):
            sync_screen = MemorySyncSetupScreen()
            await app.push_screen(sync_screen)
            await wait_for_screen_ready(app, sync_screen)

            sync_screen._start_sync_now()
            await app.workers.wait_for_complete()
            await wait_until(
                lambda: not getattr(app, "_memory_manual_sync_in_progress", False)
            )

            assert app._exception is None
            assert app.is_running is True
            assert any(
                severity == "error" and "unexpected boom" in msg
                for severity, msg in app.notices
            )

    @pytest.mark.asyncio
    async def test_memory_screen_manual_sync_error_does_not_crash(self, monkeypatch):
        from servonaut.screens.memory import MemoryScreen
        from tests._async_bounds import wait_until

        screen = object.__new__(MemoryScreen)
        screen._instance = {"name": "web-1"}
        app = _ManualSyncRaceApp()
        monkeypatch.setattr(MemoryScreen, "app", property(lambda _self: app))

        async with app.run_test(size=(120, 40)):
            with patch.object(
                screen,
                "_do_sync_now",
                AsyncMock(side_effect=RuntimeError("per-server boom")),
            ):
                screen.action_sync_now()
                await app.workers.wait_for_complete()
                await wait_until(
                    lambda: not getattr(app, "_memory_manual_sync_in_progress", False)
                )

            assert app._exception is None
            assert app.is_running is True
            assert any(
                severity == "error" and "per-server boom" in msg
                for severity, msg in app.notices
            )
