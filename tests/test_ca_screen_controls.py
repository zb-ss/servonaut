"""SSH CA screen: labels keep their own row above a Select; actions are key-hinted buttons."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from textual.app import App
from textual.widgets import Select

from servonaut.screens.ca import CaScreen
from servonaut.styles import CSS_FILES
from servonaut.widgets.action_button import ActionButton

SIZES = [(160, 50), (100, 30)]
ACTION_KEYS = {
    "ca_enable": "s", "ca_refresh": "r", "ca_audit": "a",
    "ca_enroll": "e", "ca_krl": "k", "ca_break_glass_scan": "b",
}


class _Harness(App):
    CSS_PATH = CSS_FILES

    def __init__(self) -> None:
        super().__init__()
        self.vault_command_service = None
        self.config_manager = SimpleNamespace(get=lambda: SimpleNamespace())

    def on_mount(self) -> None:
        self.push_screen(CaScreen())


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_each_label_keeps_its_own_row_above_its_select(size: tuple[int, int]) -> None:
    app = _Harness()
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        setup = app.screen.query_one("#ca_setup")
        labels = list(setup.query(".access_field_label"))
        selects = list(setup.query(Select))
        assert len(labels) == len(selects) == 3
        for label, select in zip(labels, selects):
            assert label.region.height == 1
            assert not label.region.overlaps(select.region)
            assert label.region.bottom <= select.region.y


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_actions_are_hinted_buttons_at_natural_width(size: tuple[int, int]) -> None:
    app = _Harness()
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        for button_id, key in ACTION_KEYS.items():
            button = app.screen.query_one(f"#{button_id}", ActionButton)
            assert button.label.plain.endswith(f"\u2590{key}\u258c")
            if button.display:
                assert button.region.width <= button.natural_width(short=False, hint=True)
                # Natural width: never stretched across the report beside it.
                assert button.region.width < app.screen.query_one("#ca_report").region.width


@pytest.mark.asyncio
async def test_action_keys_press_only_buttons_that_could_be_clicked(monkeypatch: pytest.MonkeyPatch) -> None:
    app = _Harness()
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        pressed: list[str | None] = []
        monkeypatch.setattr(screen, "_run_button", pressed.append)
        await pilot.press("a")  # Audit is disabled until a team is chosen
        await pilot.press("s")  # Switch on is hidden until a team reports it is off
        assert pressed == []
        screen.query_one("#ca_audit").disabled = False
        await pilot.press("a")
        assert pressed == ["ca_audit"]


@pytest.mark.asyncio
async def test_new_keys_show_their_caps_and_press_like_the_click(monkeypatch: pytest.MonkeyPatch) -> None:
    app = _Harness()
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        for button_id, key in {
            "ca_open_teams": "t", "ca_share_servers": "h", "ca_open_vault": "v",
            "ca_revoke": "c", "ca_refresh_host": "f", "ca_unenroll": "u",
        }.items():
            assert screen.query_one(f"#{button_id}", ActionButton).label.plain.endswith(f"▐{key}▌")
        pressed: list[str | None] = []
        monkeypatch.setattr(screen, "_run_button", pressed.append)
        await pilot.press("v")  # the vault bridge is hidden until vault setup is needed
        assert pressed == []
        for bridge in ("ca_setup_bridges", "ca_open_teams", "ca_open_vault"):
            screen.query_one(f"#{bridge}").display = True
        await pilot.press("t", "v")
        assert pressed == ["ca_open_teams", "ca_open_vault"]
        pressed.clear()
        await pilot.press("c", "f", "u")  # disabled until a team and server are chosen
        assert pressed == []
        screen.query_one("#ca_revoke").disabled = False
        await pilot.press("c")
        assert pressed == ["ca_revoke"]


class _ModalHost(App):
    CSS_PATH = CSS_FILES

    def __init__(self, modal) -> None:
        super().__init__()
        self._modal = modal
        self.results: list = []

    def on_mount(self) -> None:
        self.push_screen(self._modal, self.results.append)


@pytest.mark.asyncio
async def test_y_confirms_the_enable_dialog_while_cancel_has_focus() -> None:
    from servonaut.screens.ca import CaEnableConfirmModal

    app = _ModalHost(CaEnableConfirmModal("Engineering"))
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        assert app.focused.id == "ca_enable_cancel"
        await pilot.press("y")
        await pilot.pause()
        assert app.results == [True]


@pytest.mark.asyncio
async def test_enter_in_the_revoke_fields_presses_review_with_its_own_validation() -> None:
    from textual.widgets import Input

    from servonaut.screens.ca import CaRevokeModal

    app = _ModalHost(CaRevokeModal())
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        modal = app.screen
        modal.query_one("#ca_revoke_serial", Input).focus()
        await pilot.press("enter")  # empty serial: refused by the button's validation
        await pilot.pause()
        assert app.results == [] and app.screen is modal
        await pilot.press("4", "2", "enter")
        await pilot.pause()
        assert app.results == [(42, None)]
