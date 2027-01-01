"""The screen where a team member's changed memory key is confirmed."""

from __future__ import annotations

from typing import Any, List, Optional
from unittest.mock import MagicMock

import pytest
from textual.app import App
from textual.widgets import Button, Checkbox, Static

from servonaut.screens.memory_key_change import MemberKeyChangeScreen
from servonaut.services.memory.crypto import short_fingerprint
from servonaut.widgets.action_button import label_words
from servonaut.services.memory.team_wraps import KeyChange
from tests._async_bounds import wait_for_screen_ready, wait_until

pytestmark = pytest.mark.asyncio

NEW_FP = "ab" * 32
OLD_FP = "cd" * 32


def _change(uid: int = 2, name: str = "Lee", **kw: Any) -> KeyChange:
    return KeyChange("team-a", uid, name, kw.pop("fingerprint", NEW_FP),
                     kw.pop("previous_fingerprint", OLD_FP),
                     kw.pop("rotated_at", "2026-10-30T10:15:00Z"))


class _Host(App):
    def __init__(self, changes: List[KeyChange], mode: str = "share", *, again: bool = False,
                 demo: bool = False) -> None:
        super().__init__()
        self._screen = MemberKeyChangeScreen(changes, mode=mode, again=again)
        self.result: Any = "unset"
        self.demo_mode = demo
        if demo:
            self.redaction_service = MagicMock()
            self.redaction_service.redact_name = lambda n: "stand-in"
            self.redaction_service.scrub_stream = lambda t: t

    def on_mount(self) -> None:
        self.push_screen(self._screen, lambda value: setattr(self, "result", value))


async def _opened(app: _Host) -> MemberKeyChangeScreen:
    """The screen once it is mounted: the host pushes it from on_mount without waiting."""
    return await wait_for_screen_ready(
        app, MemberKeyChangeScreen, required=("#keychange-btn-confirm", "#keychange-btn-cancel"),
    )


async def _dismissed(app: _Host) -> Any:
    """What the screen returned; dismiss reaches the host's callback a few messages later."""
    await wait_until(lambda: app.result != "unset")
    return app.result


def _text(screen, selector: str) -> str:
    if selector == "#keychange-list":
        return "\n".join(str(w.render()) for w in screen.query(".keychange-details"))
    return str(screen.query_one(selector, Static).render())


def test_the_short_fingerprint_is_what_memory_sync_shows():
    assert short_fingerprint(NEW_FP) == NEW_FP[:24] + "…"


async def test_it_shows_the_member_and_both_keys_and_when_it_changed():
    app = _Host([_change()])
    async with app.run_test(size=(120, 50)):
        await _opened(app)
        text = _text(app.screen, "#keychange-list")
        assert "Lee" in text
        assert f"New key: {short_fingerprint(NEW_FP)}" in text
        assert f"Previous key: {short_fingerprint(OLD_FP)}" in text
        assert "Changed on: 2026-10-30 10:15 UTC" in text
        body = _text(app.screen, "#keychange-body")
        assert "Memory Sync" in body and "Key fingerprint" in body


async def test_an_unknown_previous_key_or_time_is_left_out():
    app = _Host([_change(previous_fingerprint=None, rotated_at=None)])
    async with app.run_test(size=(120, 50)):
        await _opened(app)
        text = _text(app.screen, "#keychange-list")
        assert "Previous key" not in text and "Changed on" not in text


async def test_share_mode_needs_every_member_ticked():
    app = _Host([_change(2, "Lee"), _change(3, "Kim")], "share")
    async with app.run_test(size=(120, 50)):
        screen = await _opened(app)
        confirm = screen.query_one("#keychange-btn-confirm", Button)
        boxes = list(screen.query(Checkbox))
        assert label_words(confirm) == "Trust and share" and confirm.disabled
        # Each tick reaches the screen as a message, so wait for the button to follow.
        boxes[0].value = True
        boxes[1].value = True
        await wait_until(lambda: not confirm.disabled)
        boxes[0].value = False  # one member left unticked
        await wait_until(lambda: confirm.disabled)
        boxes[0].value = True
        await wait_until(lambda: not confirm.disabled)
        confirm.press()
        assert [c.user_id for c in await _dismissed(app)] == [2, 3]


async def test_share_again_has_its_own_button_label():
    app = _Host([_change()], "share", again=True)
    async with app.run_test(size=(120, 50)):
        await _opened(app)
        assert label_words(app.screen.query_one("#keychange-btn-confirm", Button)) == "Trust and share again"


async def test_catch_up_mode_needs_one_and_returns_only_the_ticked():
    app = _Host([_change(2, "Lee"), _change(3, "Kim")], "catch_up")
    async with app.run_test(size=(120, 50)):
        screen = await _opened(app)
        confirm = screen.query_one("#keychange-btn-confirm", Button)
        boxes = list(screen.query(Checkbox))
        assert label_words(confirm) == "Trust checked keys" and confirm.disabled
        boxes[1].value = True
        await wait_until(lambda: not confirm.disabled)
        boxes[1].value = False  # none ticked again
        await wait_until(lambda: confirm.disabled)
        boxes[1].value = True
        await wait_until(lambda: not confirm.disabled)
        confirm.press()
        assert [c.user_id for c in await _dismissed(app)] == [3]


async def test_cancel_has_focus_and_escape_and_the_button_dismiss_with_nothing():
    app = _Host([_change()])
    async with app.run_test(size=(120, 50)) as pilot:
        await _opened(app)
        await wait_until(lambda: app.focused is not None and app.focused.id == "keychange-btn-cancel")
        await pilot.press("escape")
        assert await _dismissed(app) is None
    app = _Host([_change()])
    async with app.run_test(size=(120, 50)):
        screen = await _opened(app)
        screen.query_one("#keychange-btn-cancel", Button).press()
        assert await _dismissed(app) is None


async def test_names_are_literal_and_stand_ins_in_demo_mode():
    app = _Host([_change(name="[bold]Odd[/bold]")])
    async with app.run_test(size=(120, 50)):
        await _opened(app)
        assert "[bold]Odd[/bold]" in _text(app.screen, "#keychange-list")
    app = _Host([_change(name="Real Person")], demo=True)
    async with app.run_test(size=(120, 50)):
        await _opened(app)
        shown = _text(app.screen, "#keychange-list") + str(app.screen.query_one(Checkbox).label)
        assert "Real Person" not in shown and "stand-in" in shown


async def test_a_member_without_a_name_is_told_by_number():
    app = _Host([_change(7, "")])
    async with app.run_test(size=(120, 50)):
        await _opened(app)
        assert "member 7" in _text(app.screen, "#keychange-list")


async def test_the_buttons_stay_on_screen_when_the_list_is_long_on_a_small_terminal():
    """Screen tests load no CSS by default: mount the real stylesheet and measure."""
    from servonaut.styles import CSS_FILES

    class Styled(_Host):
        CSS_PATH = [str(p) for p in CSS_FILES]

    changes = [_change(uid, f"Member {uid}") for uid in range(2, 8)]
    app = Styled(changes, "share")
    async with app.run_test(size=(100, 30)):
        screen = await _opened(app)
        buttons = [screen.query_one(b, Button) for b in ("#keychange-btn-cancel", "#keychange-btn-confirm")]
        scroll = screen.query_one("#keychange-scroll")
        # Measure once the stylesheet has laid the screen out.
        await wait_until(lambda: all(b.region.height > 0 for b in buttons) and scroll.size.height > 0)
        for button in buttons:
            assert button.region.bottom <= 30, (button.id, button.region)
        assert scroll.max_scroll_y > 0  # the body scrolls instead of pushing the buttons away


async def test_toggling_demo_mode_redraws_names_and_keeps_the_ticks():
    app = _Host([_change(name="Real Person")])
    async with app.run_test(size=(120, 50)):
        await _opened(app)
        screen = app.screen
        screen.query_one(Checkbox).value = True
        assert "Real Person" in _text(screen, "#keychange-list")
        app.demo_mode = True
        app.redaction_service = MagicMock()
        app.redaction_service.redact_name = lambda n: "stand-in"
        app.redaction_service.scrub_stream = lambda t: t
        screen.refresh_after_demo_toggle()
        await wait_until(lambda: "stand-in" in str(screen.query_one(Checkbox).label))
        shown = _text(screen, "#keychange-list") + str(screen.query_one(Checkbox).label)
        assert "Real Person" not in shown and "stand-in" in shown
        assert screen.query_one(Checkbox).value is True


async def test_service_text_in_a_fingerprint_is_shown_literally_and_never_breaks_the_screen():
    app = _Host([
        _change(2, "Lee", previous_fingerprint="[/bold]"),
        _change(3, "Kim", previous_fingerprint="[link=https://example.test", fingerprint="[@click=app.quit]x"),
    ])
    async with app.run_test(size=(120, 50)):
        await _opened(app)
        text = _text(app.screen, "#keychange-list")
        assert "Previous key: [/bold]" in text
        assert "[link=https://example.te" in text and "[@click=app.quit]x" in text
        assert app.screen.__class__ is MemberKeyChangeScreen


async def test_demo_mode_offers_no_confirmation_of_the_stand_in_keys():
    app = _Host([_change()], demo=True)
    app.redaction_service.redact_key_fingerprint = lambda value: value[::-1]
    async with app.run_test(size=(120, 50)) as pilot:
        screen = await _opened(app)
        box = screen.query_one("#keychange-check-0", Checkbox)
        confirm = screen.query_one("#keychange-btn-confirm", Button)
        note = screen.query_one("#keychange-demo-note", Static)
        assert box.disabled and confirm.disabled and note.display
        await pilot.press("ctrl+s")
        assert app.result == "unset"

        app.demo_mode = False
        screen.refresh_after_demo_toggle()
        assert not box.disabled and not note.display and confirm.disabled
        box.value = True
        await wait_until(lambda: not confirm.disabled)

        # Ticked against the real keys, then hidden: no confirmation meanwhile.
        app.demo_mode = True
        screen.refresh_after_demo_toggle()
        assert confirm.disabled
