"""Servonaut AI's chat: "Allow all for this chat" on its yes/no dialog.

The same rules as a chat with the user's own AI key: once chosen, later
yes/no calls of the same chat run without asking; starting, stopping,
rebooting or powering a server still asks, and so does every typed-RUN
call. Another chat, or a new one, asks again. Calls that ran without asking
say so in the audit log.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, List
from unittest.mock import AsyncMock, MagicMock

import pytest
from textual.app import App

from servonaut.services.ai_tool_bridge import AIToolBridge, ToolCall
from servonaut.services.chat_tools import ALLOW_ALL_FOR_CHAT
from tests._async_bounds import wait_until

READ = {"service": "ec2", "operation": "describe_regions"}
WRITE = {"service": "ec2", "operation": "create_tags", "mutate": True,
         "params": {"Resources": ["i-1"], "Tags": []}}


def _bridge(answers: List[Any]):
    confirm = AsyncMock(side_effect=list(answers))
    tools = MagicMock()
    tools.aws_call = AsyncMock(return_value='{"Regions": []}')
    tools.aws_reboot_instance = AsyncMock(return_value="rebooting")
    audit = MagicMock()
    auth = MagicMock()
    auth.has_dangerous_ai_tools = True
    api = MagicMock()
    api.post = AsyncMock(return_value={})
    bridge = AIToolBridge(
        api_client=api,
        relay_executors=MagicMock(),
        mcp_audit=audit,
        confirm_callback=confirm,
        auth_service=auth,
        servonaut_tools=tools,
    )
    return bridge, confirm, tools, audit


def _call(tcid: str, *, tool: str = "aws_call", args=None, conv: str = "conv-1",
          guard: str = "standard") -> ToolCall:
    return ToolCall(
        tool_call_id=tcid, tool=tool, args=dict(args if args is not None else READ),
        guard_level=guard,  # type: ignore[arg-type]
        conversation_id=conv,
    )


def _approval(audit: MagicMock, tcid: str) -> Any:
    for call in audit.log.call_args_list:
        if call.kwargs.get("tool_call_id") == tcid:
            return call.kwargs.get("approval")
    raise AssertionError(f"no audit row for {tcid}")


@pytest.mark.asyncio
async def test_allow_all_runs_the_chats_later_yes_no_calls_without_asking() -> None:
    bridge, confirm, tools, audit = _bridge([ALLOW_ALL_FOR_CHAT])

    first = await bridge.handle_tool_call(_call("tc_1"))
    second = await bridge.handle_tool_call(_call("tc_2"))

    assert (first.status, second.status) == ("ok", "ok")
    assert confirm.await_count == 1
    assert tools.aws_call.await_count == 2
    assert _approval(audit, "tc_1") == "allow_all_for_chat"
    assert _approval(audit, "tc_2") == "allowed_for_chat"
    # The chat marks the row of a call that ran without asking, once.
    assert bridge.ran_without_asking("tc_1") is False
    assert bridge.ran_without_asking("tc_2") is True
    assert bridge.ran_without_asking("tc_2") is False


@pytest.mark.asyncio
async def test_power_actions_and_typed_run_calls_still_ask() -> None:
    bridge, confirm, tools, _audit = _bridge([ALLOW_ALL_FOR_CHAT, True, True])
    await bridge.handle_tool_call(_call("tc_1"))

    await bridge.handle_tool_call(
        _call("tc_2", tool="aws_reboot_instance", args={"instance_id": "i-1"}),
    )
    write = _call("tc_3", args=WRITE)
    await bridge.handle_tool_call(write)

    assert confirm.await_count == 3
    asked = [c.args[0] for c in confirm.await_args_list]
    assert [c.tool for c in asked] == ["aws_call", "aws_reboot_instance", "aws_call"]
    # The writing call was raised to the typed-RUN tier before it was asked.
    assert asked[2].guard_level == "dangerous"
    assert bridge.ran_without_asking("tc_2") is False
    assert bridge.ran_without_asking("tc_3") is False


@pytest.mark.asyncio
async def test_allow_all_belongs_to_one_chat_and_ends_with_it() -> None:
    bridge, confirm, _tools, _audit = _bridge([ALLOW_ALL_FOR_CHAT, True, True])
    await bridge.handle_tool_call(_call("tc_1", conv="conv-1"))

    await bridge.handle_tool_call(_call("tc_2", conv="conv-2"))
    assert confirm.await_count == 2

    bridge.end_allow_all()
    await bridge.handle_tool_call(_call("tc_3", conv="conv-1"))
    assert confirm.await_count == 3


@pytest.mark.asyncio
async def test_a_call_outside_a_known_chat_is_approved_alone() -> None:
    bridge, confirm, _tools, _audit = _bridge([ALLOW_ALL_FOR_CHAT, True])
    await bridge.handle_tool_call(_call("tc_1", conv=""))
    await bridge.handle_tool_call(_call("tc_2", conv=""))
    assert confirm.await_count == 2


@pytest.mark.asyncio
async def test_declining_still_refuses_and_grants_nothing() -> None:
    bridge, confirm, tools, _audit = _bridge([False, True])
    refused = await bridge.handle_tool_call(_call("tc_1"))
    await bridge.handle_tool_call(_call("tc_2"))
    assert refused.status != "ok"
    assert confirm.await_count == 2
    assert tools.aws_call.await_count == 1


@pytest.mark.parametrize(("tool", "guard", "conv", "covered"), [
    ("aws_call", "standard", "c", True),
    ("get_logs", "standard", "c", True),
    ("aws_reboot_instance", "standard", "c", False),
    ("hetzner_power_off", "standard", "c", False),
    ("run_command", "dangerous", "c", False),
    ("aws_call", "standard", "", False),
])
def test_what_allow_all_may_cover(tool, guard, conv, covered) -> None:
    assert AIToolBridge.allow_all_applies(_call("x", tool=tool, guard=guard, conv=conv)) is covered


# ---------------------------------------------------------------------------
# The dialog offers the button only where it would cover the call
# ---------------------------------------------------------------------------


async def _ask(app: App, confirm, call, answer: Any) -> tuple[bool, Any]:
    outcome: list = []

    async def _run():
        outcome.append(await confirm(call))

    worker = app.run_worker(_run(), exit_on_error=False)
    # Built: its Cancel button is there (each dialog has one).
    await wait_until(lambda: app.screen.query("#btn_tool_cancel, #btn_dangerous_cancel"))
    offered = bool(app.screen.query("#btn_tool_allow_all"))
    app.screen.dismiss(answer)
    await worker.wait()
    return offered, outcome[0]


@pytest.mark.asyncio
async def test_servonaut_ai_dialog_offers_allow_all_for_covered_calls_only() -> None:
    from servonaut.screens.tool_confirm_modal import build_modal_confirm

    app = App()
    async with app.run_test(headless=True):
        confirm = build_modal_confirm(app, offer_allow_all=AIToolBridge.allow_all_applies)

        offered, answer = await _ask(app, confirm, _call("tc_1"), ALLOW_ALL_FOR_CHAT)
        assert offered is True and answer == ALLOW_ALL_FOR_CHAT

        offered, answer = await _ask(
            app, confirm, _call("tc_2", tool="aws_reboot_instance"), ALLOW_ALL_FOR_CHAT,
        )
        # Not offered, so the allow-all answer can't come back from it.
        assert offered is False and answer is False

        offered, answer = await _ask(
            app, confirm, _call("tc_3", tool="run_command", guard="dangerous"), True,
        )
        assert offered is False and answer is True


@pytest.mark.asyncio
async def test_the_button_says_what_it_does_and_has_no_key() -> None:
    from textual.widgets import Button, Static

    from servonaut.screens.tool_confirm_modal import ToolConfirmModal

    class Host(App):
        def on_mount(self) -> None:
            self.push_screen(ToolConfirmModal("aws_call", READ, offer_allow_all=True))

    app = Host()
    async with app.run_test(headless=True) as pilot:
        await wait_until(lambda: isinstance(app.screen, ToolConfirmModal))
        button = app.screen.query_one("#btn_tool_allow_all", Button)
        assert str(button.label) == "Allow all for this chat"
        text = app.screen.query_one("#tool_confirm_body", Static).render().plain
        assert "Servonaut AI wants to run this tool." in text
        assert "starting, stopping, rebooting or powering servers on or off still ask" in text
        # A key typed as the dialog opens never grants it ("a" is no binding).
        await pilot.press("a")
        assert isinstance(app.screen, ToolConfirmModal)
