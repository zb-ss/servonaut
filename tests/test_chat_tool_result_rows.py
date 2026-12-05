"""Tool results in the AI chat: short ones in full, long ones folded to one row.

A long result (a server's memory, a log tail) shows as one row naming the
tool, its status and its first line; Enter or a click unfolds the rest. The
notice telling the AI model how to treat server memory is not shown. All of
it is plain text: headings lose their ``#`` signs, nothing is read as markup.
"""

from __future__ import annotations

import json

import pytest
from textual.app import App
from textual.containers import VerticalScroll
from textual.widgets import Collapsible, Static
from textual.widgets._collapsible import CollapsibleTitle

from servonaut.services.memory.trust_notices import MEMORY_TRUST_NOTICE
from servonaut.widgets.chat_tool_result import (
    FOLD_AFTER_LINES,
    FoldedToolResult,
    shown_lines,
    tool_result_widget,
)
from tests._async_bounds import wait_until

MEMORY = (
    f"{MEMORY_TRUST_NOTICE}\n\n"
    "# Memory — web-1 (i-0web1) @ AWS\n\n"
    "## Identity\n"
    "pretty_name: Ubuntu 24.04.1 LTS\n"
    "kernel: 6.8.0-49-generic\n\n"
    "## Services\n"
    "nginx: [bold]active[/bold] [ @click=app.bell]x\n"
)


class _Host(App):
    def __init__(self, *rows) -> None:
        super().__init__()
        self._rows = rows

    def compose(self):
        yield VerticalScroll(*self._rows, id="chat-messages")


def _title(row: FoldedToolResult) -> str:
    return row.query_one(CollapsibleTitle).render().plain


def _body(row: FoldedToolResult) -> Static:
    return row.query_one(".chat-tool-body", Static)


def test_the_model_notice_and_blank_edges_are_not_shown() -> None:
    lines = shown_lines(MEMORY)
    assert lines[0] == "# Memory — web-1 (i-0web1) @ AWS"
    assert lines[-1].startswith("nginx:")
    assert not any("SERVER MEMORY" in line for line in lines)
    assert shown_lines("\n\n  \nok\n\n") == ["ok"]
    # The notice is only dropped where it opens the result.
    assert shown_lines(f"x\n{MEMORY_TRUST_NOTICE}")[1] == MEMORY_TRUST_NOTICE


@pytest.mark.asyncio
async def test_a_short_result_is_shown_in_full_under_the_tool_name() -> None:
    body = "line one\n## Section\nline [two]"
    assert len(shown_lines(body)) == FOLD_AFTER_LINES
    row = tool_result_widget("check_status", "tc_1", "ok", body)
    assert isinstance(row, Static) and not isinstance(row, Collapsible)
    async with _Host(row).run_test(headless=True):
        assert row.render().plain == "check_status (ok)\nline one\nSection\nline [two]"
        assert row.has_class("chat-message-tool")


@pytest.mark.asyncio
async def test_a_result_of_an_unknown_call_is_named_by_its_id() -> None:
    row = tool_result_widget("", "tc_9", "error", "boom")
    async with _Host(row).run_test(headless=True):
        assert row.render().plain == "Tool result tc_9 (error)\nboom"


@pytest.mark.asyncio
async def test_a_long_result_folds_to_its_first_line_and_unfolds_on_enter() -> None:
    row = tool_result_widget("get_server_memory", "tc_1", "ok", MEMORY)
    assert isinstance(row, FoldedToolResult)
    async with _Host(row).run_test(headless=True) as pilot:
        await wait_until(lambda: row.query(CollapsibleTitle))
        assert row.collapsed is True
        assert row.has_class("chat-message-tool")
        # The count comes before the preview, so a narrow chat cuts the preview, not it.
        assert _title(row) == (
            "▸ get_server_memory (ok)  +6 lines  Memory — web-1 (i-0web1) @ AWS"
        )
        assert not _body(row).parent.display or not _body(row).parent.region.height

        row.query_one(CollapsibleTitle).focus()
        await pilot.press("enter")
        await wait_until(lambda: row.collapsed is False)
        await pilot.pause()
        assert _title(row) == "▾ get_server_memory (ok)"
        body = _body(row).render()
        assert body.plain == (
            "Memory — web-1 (i-0web1) @ AWS\n\n"
            "Identity\npretty_name: Ubuntu 24.04.1 LTS\nkernel: 6.8.0-49-generic\n\n"
            "Services\nnginx: [bold]active[/bold] [ @click=app.bell]x"
        )
        # Headings are bold; the rest is literal text with no actions.
        assert any(span.style == "bold" for span in body.spans)
        assert not any("@click" in str(span.style) for span in body.spans)
        assert "SERVER MEMORY" not in body.plain and "SERVER MEMORY" not in _title(row)

        await pilot.press("enter")
        await wait_until(lambda: row.collapsed is True)
        assert "+6 lines" in _title(row)


@pytest.mark.asyncio
async def test_a_click_on_the_row_unfolds_it() -> None:
    row = tool_result_widget("get_logs", "tc_2", "ok", "\n".join(f"line {n}" for n in range(8)))
    async with _Host(row).run_test(headless=True) as pilot:
        await wait_until(lambda: row.query(CollapsibleTitle))
        assert _title(row) == "▸ get_logs (ok)  +7 lines  line 0"
        await pilot.click(CollapsibleTitle)
        await wait_until(lambda: row.collapsed is False)
        assert row.text.splitlines() == ["get_logs (ok)"] + [f"line {n}" for n in range(8)]


@pytest.mark.asyncio
async def test_a_row_run_under_allow_all_says_so() -> None:
    short = tool_result_widget("aws_call", "tc_3", "ok", "17 regions", allowed_for_chat=True)
    long = tool_result_widget(
        "aws_call", "tc_4", "ok", "a\nb\nc\nd\ne", allowed_for_chat=True,
    )
    async with _Host(short, long).run_test(headless=True):
        await wait_until(lambda: long.query(CollapsibleTitle))
        assert short.render().plain == "aws_call (ok) allowed for this chat\n17 regions"
        assert _title(long) == "▸ aws_call (ok) allowed for this chat  +4 lines  a"


# ---------------------------------------------------------------------------
# The chat panel: live rows name the tool; saved rows open the same way
# ---------------------------------------------------------------------------


def _panel_host(messages: list, bridge=None) -> App:
    from servonaut.services.chat_service import ChatSession
    from servonaut.widgets.chat_panel import ChatPanel

    class Trimmed(ChatPanel):
        def compose(self):
            yield VerticalScroll(id="chat-messages")
            yield VerticalScroll(id="chat-history-list")

        def on_mount(self, event):
            event.prevent_default()
            self._session = ChatSession(id="s1", messages=messages)
            self._refresh_messages()

        def _update_stats(self):
            pass

        def _do_focus_input(self):
            pass

        def _get_chat_service(self):
            from types import SimpleNamespace
            from unittest.mock import MagicMock

            return SimpleNamespace(
                create_session=lambda: ChatSession(id="s2", messages=[]),
                save_session=MagicMock(),
                add_message=MagicMock(),
            )

    class Host(App):
        demo_mode = False
        redaction_service = None
        ai_tool_bridge = bridge

        def __init__(self) -> None:
            super().__init__()
            from types import SimpleNamespace
            from unittest.mock import MagicMock

            config = SimpleNamespace(chat_keep_tool_results=True)
            self.config_manager = MagicMock(get=MagicMock(return_value=config))

        def compose(self):
            yield Trimmed()

    return Host()


class _Bridge:
    def __init__(self, unasked=()) -> None:
        self.unasked = set(unasked)
        self.ended = 0

    def ran_without_asking(self, tool_call_id: str) -> bool:
        return tool_call_id in self.unasked

    def end_allow_all(self) -> None:
        self.ended += 1


@pytest.mark.asyncio
async def test_a_live_result_row_names_its_tool_and_is_saved_with_it() -> None:
    from servonaut.widgets.chat_panel import ChatPanel

    app = _panel_host([], bridge=_Bridge(unasked={"tc_7"}))
    async with app.run_test(headless=True) as pilot:
        await wait_until(lambda: app.query(ChatPanel))
        panel = app.query_one(ChatPanel)
        panel._remember_tool_name("tc_7", "get_server_memory")
        panel._render_tool_result_row(
            {"tool_call_id": "tc_7", "status": "ok", "result_summary": MEMORY},
        )
        await wait_until(lambda: app.query(FoldedToolResult) and app.query(CollapsibleTitle))
        row = app.query_one(FoldedToolResult)
        await pilot.pause()
        assert _title(row).startswith("▸ get_server_memory (ok) allowed for this chat  +6 lines  Memory")
        saved = json.loads(panel._session.messages[-1].content)
        assert saved["tool"] == "get_server_memory"
        assert saved["allowed_for_chat"] is True
        assert saved["body"] == MEMORY.strip()  # stored as sent; only the screen drops the notice


@pytest.mark.asyncio
async def test_a_saved_long_result_opens_folded_and_a_short_one_in_full() -> None:
    from servonaut.services.chat_service import ChatMessage

    rows = [
        {"kind": "result", "tool_call_id": "tc_1", "status": "ok", "body": MEMORY,
         "tool": "get_server_memory"},
        {"kind": "result", "tool_call_id": "tc_2", "status": "ok", "body": "up 5 days"},
    ]
    app = _panel_host([ChatMessage(role="tool", content=json.dumps(row)) for row in rows])
    async with app.run_test(headless=True) as pilot:
        await wait_until(lambda: len(app.query(".chat-message-tool")) == 2)
        await pilot.pause()
        folded, short = list(app.query(".chat-message-tool"))
        assert isinstance(folded, FoldedToolResult)
        assert _title(folded).startswith("▸ get_server_memory (ok)  +6 lines  Memory — web-1")
        assert short.render().plain == "Tool result tc_2 (ok)\nup 5 days"


@pytest.mark.asyncio
async def test_a_new_chat_ends_allow_all() -> None:
    from servonaut.widgets.chat_panel import ChatPanel

    bridge = _Bridge()
    app = _panel_host([], bridge=bridge)
    async with app.run_test(headless=True):
        await wait_until(lambda: app.query(ChatPanel))
        panel = app.query_one(ChatPanel)
        panel._new_chat()
        assert bridge.ended == 1
        assert panel._session.id == "s2"
