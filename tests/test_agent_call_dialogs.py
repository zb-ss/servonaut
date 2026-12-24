"""The dialogs shown for requests of AI agents outside the app.

Nobody was waiting for such a dialog, so it must never take what is being typed
for an answer, and it must close once nobody waits for the answer any more.
"""
from __future__ import annotations

import asyncio
import textwrap
from typing import Any, List

import pytest
from textual.app import App
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Input, Static

from servonaut.screens import tool_confirm_modal
from servonaut.screens.tool_confirm_modal import (
    AgentDangerousToolConfirmModal,
    AgentToolConfirmModal,
    ToolConfirmModal,
    build_agent_call_ask,
    build_modal_confirm,
)
from servonaut.mcp.tool_schemas import TOOL_SCHEMAS
from servonaut.services.ai_tool_bridge import ToolCall
from tests._async_bounds import wait_until

pytestmark = pytest.mark.asyncio

_KINDS = [AgentToolConfirmModal, AgentDangerousToolConfirmModal]


@pytest.fixture(autouse=True)
def _quick_arming(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tool_confirm_modal, "_ARM_SECONDS", 0.05)


def _armed(modal: ModalScreen) -> bool:
    controls = modal.query("Button, Input")
    return bool(controls) and not any(c.disabled for c in controls)


async def _wait_armed(app: App, kind: type = ModalScreen) -> None:
    await wait_until(lambda: isinstance(app.screen, kind) and _armed(app.screen))


class _Host(App):
    """A host whose own keys must not act while a request is open."""

    BINDINGS = [
        Binding("q", "shortcut", "Quit"),
        Binding("question_mark", "shortcut", "Help"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.shortcuts = 0
        self.bells = 0
        self.toasts: List[tuple] = []
        self.answers: List[Any] = []

    def action_shortcut(self) -> None:
        self.shortcuts += 1

    def bell(self) -> None:
        self.bells += 1

    def notify(self, message: str, **options: Any) -> None:
        self.toasts.append((message, options))


def _call(guard_level: str = "standard", **args: Any) -> ToolCall:
    return ToolCall(
        tool_call_id="c1", tool="run_command", guard_level=guard_level,
        args=args or {"instance_id": "web-1", "command": "uptime"},
    )


def _text(screen: ModalScreen, selector: str) -> str:
    return str(screen.query_one(selector, Static).render())


async def _push(app: _Host, pilot: Any, modal: ModalScreen) -> None:
    app.push_screen(modal, callback=app.answers.append)
    await wait_until(lambda: app.screen is modal and modal.is_mounted)
    await wait_until(lambda: _armed(modal))
    await pilot.pause()


@pytest.mark.parametrize("kind", _KINDS)
async def test_typing_at_that_moment_answers_nothing(
    kind: type, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Long enough that a slow machine cannot arm the dialog between two keys.
    monkeypatch.setattr(tool_confirm_modal, "_ARM_SECONDS", 60.0)
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        modal = kind("run_command", {"command": "uptime"}, seconds=60)
        app.push_screen(modal, callback=app.answers.append)
        await wait_until(lambda: app.screen is modal and modal.is_mounted)
        await pilot.pause()
        assert modal.focused is None
        await pilot.press("y", "n", "q", "question_mark", "R", "U", "N", "enter", "space")
        await pilot.press("tab", "enter", "shift+tab", "enter", "tab", "tab", "space")
        await pilot.click("#btn_tool_confirm" if kind is AgentToolConfirmModal
                          else "#btn_dangerous_confirm")
        await pilot.pause()
        assert app.screen is modal
        assert modal.focused is None
        assert app.answers == []
        assert app.shortcuts == 0
        for field in modal.query(Input):
            assert field.value == ""
        shown = {b.binding.key for b in modal.active_bindings.values() if b.binding.show}
        assert not shown & {"y", "n", "q", "question_mark"}


@pytest.mark.parametrize("key", ["tab", "shift+tab"])
async def test_the_keyboard_reaches_cancel_first(key: str) -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await _push(app, pilot, AgentToolConfirmModal("run_command", {}, seconds=60))
        await pilot.press(key, "enter")
        await wait_until(lambda: app.answers)
    assert app.answers == [False]


async def test_typing_at_nothing_disarms_the_controls_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        modal = AgentToolConfirmModal("run_command", {}, seconds=60)
        await _push(app, pilot, modal)
        monkeypatch.setattr(tool_confirm_modal, "_ARM_SECONDS", 60.0)
        await pilot.press("w", "tab", "enter")
        await pilot.pause()
        assert app.screen is modal and app.answers == []
        assert not _armed(modal)


async def test_a_question_popped_by_another_screen_is_reported() -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)):
        ask, _ = build_agent_call_ask(app)
        answers: List[Any] = []

        async def _run() -> None:
            answers.append(await ask(_call(), 60))

        below = ModalScreen()
        app.push_screen(below)
        await wait_until(lambda: app.screen is below)
        app.run_worker(_run())
        await _wait_armed(app, AgentToolConfirmModal)
        # A screen that closes itself pops whatever is on top of it.
        below.dismiss()
        await wait_until(lambda: answers)
    assert answers == [None]


async def test_a_question_that_cannot_be_shown_is_not_a_no(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)):
        ask, _ = build_agent_call_ask(app)

        def _broken(*_args: Any, **_kwargs: Any) -> None:
            raise RuntimeError("no screen")

        monkeypatch.setattr(app, "push_screen", _broken)
        with pytest.raises(RuntimeError, match="no screen"):
            await ask(_call(), 60)


async def test_requests_never_shown_share_one_notice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tool_confirm_modal, "_NOT_SHOWN_BATCH_SECONDS", 0.05)
    app = _Host()
    async with app.run_test(size=(100, 30)):
        _, on_notice = build_agent_call_ask(app)
        for _ in range(3):
            on_notice(_call(), "not_shown")
        await wait_until(lambda: app.toasts)
        on_notice(_call(), "paused")
    (first, _), (second, options) = app.toasts
    assert first.startswith("3 requests") and "could not be shown in time" in first
    assert "without asking for a minute" in second
    assert options["markup"] is False


async def test_notices_fit_the_two_lines_of_a_narrow_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tool_confirm_modal, "_NOT_SHOWN_BATCH_SECONDS", 0.05)
    longest = max(TOOL_SCHEMAS, key=len)
    app = _Host()
    async with app.run_test(size=(100, 30)):
        _, on_notice = build_agent_call_ask(app)
        for kind in ("unanswered", "paused", "not_shown"):
            on_notice(ToolCall(tool_call_id="tc", tool=longest, args={}), kind)
        await wait_until(lambda: len(app.toasts) == 3)
    for message, _ in app.toasts:
        # Half of 100 columns, less the bar and the padding.
        assert len(textwrap.wrap(message, 46)) <= 2, message


@pytest.mark.parametrize("kind", _KINDS)
async def test_escape_refuses(kind: type) -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await _push(app, pilot, kind("run_command", {}, seconds=60))
        await pilot.press("escape")
        await wait_until(lambda: app.answers)
    assert app.answers == [False]


async def test_confirm_by_click_and_by_typing_run() -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await _push(app, pilot, AgentToolConfirmModal("run_command", {}, seconds=60))
        await pilot.click("#btn_tool_confirm")
        await wait_until(lambda: len(app.answers) == 1)
        await _push(app, pilot, AgentDangerousToolConfirmModal("deploy", {}, seconds=60))
        await pilot.click("#dangerous_confirm_input")
        await pilot.press("R", "U", "N", "enter")
        await wait_until(lambda: len(app.answers) == 2)
    assert app.answers == [True, True]


async def test_tab_selects_a_control_and_enter_uses_it() -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        modal = AgentToolConfirmModal("run_command", {}, seconds=60)
        await _push(app, pilot, modal)
        await pilot.press("tab", "tab")
        assert modal.focused is not None and modal.focused.id == "btn_tool_confirm"
        await pilot.press("enter")
        await wait_until(lambda: app.answers)
    assert app.answers == [True]


@pytest.mark.parametrize("kind", _KINDS)
async def test_countdown_follows_the_clock_and_rings_once(kind: type) -> None:
    now = [0.0]
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        modal = kind("run_command", {}, seconds=30, clock=lambda: now[0])
        await _push(app, pilot, modal)
        assert _text(modal, "#agent_ask_countdown").startswith("30 seconds left")
        assert "Settings > Relay" in _text(modal, "#agent_ask_setting")
        now[0] = 29.0
        await wait_until(
            lambda: _text(modal, "#agent_ask_countdown").startswith("1 second left")
        )
        now[0] = 45.0
        await wait_until(
            lambda: _text(modal, "#agent_ask_countdown").startswith("0 seconds left")
        )
    assert app.bells == 1


@pytest.mark.parametrize("level,kind", [
    ("standard", AgentToolConfirmModal),
    ("dangerous", AgentDangerousToolConfirmModal),
])
async def test_ask_picks_the_dialog_and_closes_it_when_cancelled(
    level: str, kind: type,
) -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)):
        ask, _ = build_agent_call_ask(app)
        worker = app.run_worker(ask(_call(level), 60))
        await wait_until(lambda: type(app.screen) is kind)
        worker.cancel()
        await wait_until(lambda: not isinstance(app.screen, ModalScreen))


@pytest.mark.parametrize("build", [
    lambda app: (lambda call: build_agent_call_ask(app)[0](call, 60)),
    build_modal_confirm,
], ids=["agent", "chat"])
async def test_a_covered_question_closes_when_it_is_uncovered(build: Any) -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        worker = app.run_worker(build(app)(_call()))
        await wait_until(lambda: isinstance(app.screen, ToolConfirmModal))
        question = app.screen
        cover = ModalScreen()
        app.push_screen(cover)
        await wait_until(lambda: app.screen is cover)
        worker.cancel()
        await wait_until(lambda: worker.is_finished)
        await pilot.pause()
        # What was opened over it stays.
        assert app.screen is cover
        cover.dismiss()
        await wait_until(lambda: question not in app.screen_stack)
        assert not isinstance(app.screen, ModalScreen)


async def test_demo_mode_changes_only_what_is_shown() -> None:
    app = _Host()
    app.redact_display_text = lambda text: text.replace("web-1", "server-a")
    call = _call(command="ping web-1", hosts=[{"web-1": "web-1"}])
    call.confirm_note = "Runs on web-1"
    async with app.run_test(size=(100, 30)):
        ask, _ = build_agent_call_ask(app)
        worker = app.run_worker(ask(call, 60))
        await wait_until(lambda: isinstance(app.screen, AgentToolConfirmModal))
        await wait_until(lambda: app.screen.query("#tool_confirm_body"))
        shown = _text(app.screen, "#tool_confirm_args")
        note = _text(app.screen, "#tool_confirm_note")
        worker.cancel()
    assert "web-1" not in shown + note
    assert "server-a" in shown and "server-a" in note
    assert call.args == {"command": "ping web-1", "hosts": [{"web-1": "web-1"}]}


async def test_brackets_from_outside_are_shown_as_written() -> None:
    app = _Host()
    call = _call(path="[bold]/srv[/x]")
    call.tool = "read_[red]file"
    async with app.run_test(size=(100, 30)):
        ask, on_notice = build_agent_call_ask(app)
        worker = app.run_worker(ask(call, 60))
        await wait_until(lambda: isinstance(app.screen, AgentToolConfirmModal))
        await wait_until(lambda: app.screen.query("#tool_confirm_args"))
        assert _text(app.screen, "#tool_confirm_title") == "read_[red]file"
        assert "[bold]/srv[/x]" in _text(app.screen, "#tool_confirm_args")
        worker.cancel()
        on_notice(call, "unanswered")
    (message, options), = app.toasts
    assert "read_[red]file" in message and "Not run" in message
    assert options["markup"] is False
    assert options["severity"] == "warning"


async def test_ask_returns_the_answer() -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        ask, _ = build_agent_call_ask(app)
        answers: List[bool] = []

        async def _run() -> None:
            answers.append(await asyncio.wait_for(ask(_call(), 60), 10))

        app.run_worker(_run())
        await wait_until(lambda: isinstance(app.screen, AgentToolConfirmModal))
        await _wait_armed(app, AgentToolConfirmModal)
        await pilot.pause()
        await pilot.click("#btn_tool_confirm")
        await wait_until(lambda: answers)
    assert answers == [True]
