"""Tests for the AI tool-call confirmation modals.

Uses Textual's ``App.run_test`` pilot pattern (matches
``tests/test_ai_picker_modal.py``) so we exercise real widget IDs and
dismiss values rather than introspecting ``compose()`` output.

Regression focus: the dangerous typed-confirm modal must NEVER silently
deny on Enter — a wrong/empty value re-prompts and stays open; only
Escape / Cancel deny; an exact (whitespace-tolerant) ``RUN`` confirms.
"""
from __future__ import annotations

import pytest
from textual.app import App
from textual.widgets import Input, Static

from servonaut.screens.tool_confirm_modal import (
    DangerousToolConfirmModal,
    ToolConfirmModal,
)
from tests._async_bounds import wait_until


class _WrapperApp(App):
    """Minimal host app to push a modal and capture its dismiss value."""

    def __init__(self, modal) -> None:
        super().__init__()
        self._modal = modal
        self.dismissed = []

    def on_mount(self) -> None:
        self.push_screen(self._modal, callback=self.dismissed.append)


# ---------------------------------------------------------------------------
# Dangerous typed-confirm modal
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dangerous_modal_confirms_on_exact_run():
    app = _WrapperApp(DangerousToolConfirmModal("deploy", {"target": "prod"}))
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        app._modal.query_one("#dangerous_confirm_input", Input).value = "RUN"
        await pilot.press("enter")
        await pilot.pause()
    assert app.dismissed == [True]


@pytest.mark.asyncio
async def test_dangerous_modal_tolerates_surrounding_whitespace():
    """A trailing space is not intent to cancel — it still confirms."""
    app = _WrapperApp(DangerousToolConfirmModal("deploy"))
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        app._modal.query_one("#dangerous_confirm_input", Input).value = "RUN "
        await pilot.press("enter")
        await pilot.pause()
    assert app.dismissed == [True]


@pytest.mark.asyncio
async def test_dangerous_modal_enter_on_empty_does_not_dismiss():
    """The core regression: Enter with an empty box must NOT silently deny."""
    app = _WrapperApp(DangerousToolConfirmModal("deploy"))
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        # Modal stayed open (no dismiss) and surfaced the hint.
        assert app.dismissed == []
        err = app._modal.query_one("#dangerous_confirm_error", Static)
        assert "visible" in err.classes
    # After the test block the app tears down; the key assertion is that
    # no dismiss value was recorded while the modal was live.


@pytest.mark.asyncio
async def test_dangerous_modal_enter_on_wrong_word_reprompts():
    app = _WrapperApp(DangerousToolConfirmModal("deploy"))
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        app._modal.query_one("#dangerous_confirm_input", Input).value = "run"  # wrong case
        await pilot.press("enter")
        await pilot.pause()
        assert app.dismissed == []
        assert "visible" in app._modal.query_one("#dangerous_confirm_error", Static).classes


@pytest.mark.asyncio
async def test_dangerous_modal_escape_denies():
    app = _WrapperApp(DangerousToolConfirmModal("deploy"))
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
    assert app.dismissed == [False]


@pytest.mark.asyncio
async def test_dangerous_modal_cancel_button_denies():
    app = _WrapperApp(DangerousToolConfirmModal("deploy"))
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.click("#btn_dangerous_cancel")
        await pilot.pause()
    assert app.dismissed == [False]


# ---------------------------------------------------------------------------
# Standard y/n modal
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_standard_modal_approves_on_y():
    app = _WrapperApp(ToolConfirmModal("run_command", {"command": "uptime"}))
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("y")
        await pilot.pause()
    assert app.dismissed == [True]


@pytest.mark.asyncio
async def test_standard_modal_denies_on_n_and_escape():
    for key in ("n", "escape"):
        app = _WrapperApp(ToolConfirmModal("run_command", {"command": "uptime"}))
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await pilot.press(key)
            await pilot.pause()
        assert app.dismissed == [False], f"key {key!r} should deny"


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_standard_modal_initial_enter_denies(size: tuple[int, int]) -> None:
    """An accidental Enter must not approve an AI-originated operation."""
    app = _WrapperApp(ToolConfirmModal("run_command", {"command": "uptime"}))
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        assert app.dismissed == [False]


# ---------------------------------------------------------------------------
# build_modal_confirm: a prompt past its deadline closes itself
# ---------------------------------------------------------------------------


def _prompt_is_open(app: App) -> bool:
    """True once a tool prompt is the active screen and has finished mounting."""
    return isinstance(app.screen, ToolConfirmModal) and app.screen.is_mounted


@pytest.mark.asyncio
async def test_modal_confirm_closes_the_prompt_when_the_deadline_passes():
    import asyncio
    from types import SimpleNamespace

    from servonaut.screens.tool_confirm_modal import build_modal_confirm

    app = App()
    outcome = []
    opened = []
    async with app.run_test(headless=True) as pilot:
        confirm = build_modal_confirm(app)
        call = SimpleNamespace(
            tool="run_command", args={"command": "uptime"}, guard_level="standard",
        )

        async def _ask():
            prompt = asyncio.ensure_future(confirm(call))
            # The deadline passes only once the prompt is open, however long
            # the machine takes to show it. A zero timeout makes wait_for
            # cancel the pending prompt and raise TimeoutError, exactly as it
            # does when the tool bridge's real deadline expires.
            await wait_until(lambda: _prompt_is_open(app))
            opened.append(app.screen)
            try:
                outcome.append(await asyncio.wait_for(prompt, timeout=0))
            except asyncio.TimeoutError:
                outcome.append("timeout")

        worker = app.run_worker(_ask(), exit_on_error=False)
        await worker.wait()
        await wait_until(lambda: not opened[0].is_attached)
        await pilot.pause()

        assert outcome == ["timeout"]
        assert not isinstance(app.screen, ToolConfirmModal)


@pytest.mark.asyncio
async def test_modal_confirm_returns_the_answer():
    import asyncio
    from types import SimpleNamespace

    from servonaut.screens.tool_confirm_modal import build_modal_confirm

    app = App()
    outcome = []
    async with app.run_test(headless=True) as pilot:
        confirm = build_modal_confirm(app)
        call = SimpleNamespace(tool="run_command", args={}, guard_level="standard")

        async def _ask():
            outcome.append(await confirm(call))

        worker = app.run_worker(_ask(), exit_on_error=False)
        await wait_until(lambda: _prompt_is_open(app))
        app.screen.dismiss(True)
        await worker.wait()

    assert outcome == [True]


@pytest.mark.asyncio
async def test_cancelled_confirmation_never_pops_another_modal() -> None:
    """Expiry cleanup leaves a newer topmost prompt in place."""
    import asyncio
    from types import SimpleNamespace

    from textual.screen import ModalScreen

    from servonaut.screens.tool_confirm_modal import build_modal_confirm

    app = App()
    async with app.run_test() as pilot:
        call = SimpleNamespace(tool="run_command", args={}, guard_level="standard")
        worker = app.run_worker(build_modal_confirm(app)(call), exit_on_error=False)
        await wait_until(lambda: _prompt_is_open(app))
        original = app.screen
        overlay = ModalScreen()
        app.push_screen(overlay)
        await pilot.pause()
        worker.cancel()
        await wait_until(lambda: worker.is_finished)
        await pilot.pause()
        assert app.screen is overlay and original in app.screen_stack
        overlay.dismiss()
        await pilot.pause()
        assert app.screen is original
        await pilot.press("escape")
        await pilot.pause()
        assert original not in app.screen_stack


@pytest.mark.asyncio
@pytest.mark.parametrize("modal_class,note_id,body_id", [
    (ToolConfirmModal, "tool_confirm_note", "tool_confirm_body"),
    (DangerousToolConfirmModal, "dangerous_confirm_note", "dangerous_confirm_body"),
])
async def test_dialog_shows_the_note_as_literal_text(modal_class, note_id, body_id):
    app = _WrapperApp(modal_class("ssh_exec_readonly", {}, note="[bold]x"))
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        note = app._modal.query_one(f"#{note_id}", Static)
        assert note.render().plain == "[bold]x"
        assert app._modal.query_one(f"#{body_id}", Static) is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("modal_class,note_id", [
    (ToolConfirmModal, "tool_confirm_note"),
    (DangerousToolConfirmModal, "dangerous_confirm_note"),
])
async def test_dialog_without_a_note_has_no_note_line(modal_class, note_id):
    app = _WrapperApp(modal_class("deploy", {}))
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        assert not app._modal.query(f"#{note_id}")


def test_dialog_arguments_show_strings_quoted_so_text_differs_from_booleans():
    from servonaut.screens.tool_confirm_modal import _format_args

    shown = _format_args({"delete_secret": "false", "remove": False, "limit": 5}).plain
    assert 'delete_secret: "false"' in shown
    assert "remove: false" in shown
    assert "limit: 5" in shown


def test_the_approval_note_also_covers_a_listed_command_that_needs_asking():
    from servonaut.services.ai_tool_bridge import READONLY_NOTE_TEXT

    # tail is on the list; following a file is what needs approval.
    assert "not on the read-only command list" in READONLY_NOTE_TEXT
    assert "an option or a path that needs your approval" in READONLY_NOTE_TEXT


def test_dialog_arguments_escape_a_quote_inside_a_text_value():
    from servonaut.screens.tool_confirm_modal import _format_args

    shown = _format_args({"command": 'echo "a"'}).plain
    assert shown == 'command: "echo \\"a\\""'


def test_dialog_arguments_escape_a_backslash_inside_a_text_value():
    from servonaut.screens.tool_confirm_modal import _format_args

    shown = _format_args({"command": 'a\\"b\\'}).plain
    assert shown == 'command: "a\\\\\\"b\\\\"'


@pytest.mark.asyncio
@pytest.mark.parametrize("modal_class", [ToolConfirmModal, DangerousToolConfirmModal])
async def test_a_dialog_closed_while_it_opens_does_not_fail(modal_class) -> None:
    """A confirmation cancelled or expired as its dialog opens closes it cleanly."""
    from textual.screen import Screen

    class Host(App):
        def on_mount(self) -> None:
            modal = modal_class("aws_call", {"service": "ec2"})
            self.push_screen(modal)
            modal.dismiss(False)

    app = Host()
    async with app.run_test(headless=True) as pilot:
        await wait_until(lambda: not isinstance(app.screen, modal_class))
        await pilot.pause()
        assert type(app.screen) is Screen
