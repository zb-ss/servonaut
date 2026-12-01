"""Own-key chat: a tool that changes state runs only after the user approves it.

The classification is the Servonaut AI chat's (its tool table and the
dangerous name floor); a tool it does not know asks. Without a way to ask,
or without a yes, the tool does not run and the model is told so.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any, List
from unittest.mock import AsyncMock, MagicMock

from servonaut.config.schema import AppConfig

import pytest

from servonaut.config.manager import ConfigManager
from servonaut.services.ai_analysis_service import AIAnalysisService

from servonaut.config.schema import MCPConfig
from servonaut.services.ai_tool_bridge import ToolConfirmDenied
from servonaut.services.chat_tools import ChatToolExecutor, confirmation_tier


def _app_stub():
    """An app double limited to what a Textual app offers."""
    from textual.app import App

    return MagicMock(spec=App)


def _panel_stub(session):
    """A chat panel double limited to what the real panel offers."""
    from servonaut.widgets.chat_panel import ChatPanel

    panel = MagicMock(spec=ChatPanel)
    panel._session = session
    panel.app = _app_stub()
    panel._tools_allowed_for = None
    return panel


def _tools():
    from servonaut.mcp.audit import AuditTrail
    from servonaut.mcp.tools import ServonautTools

    # Specced, so the executor can only use what the real tools offer.
    tools = MagicMock(spec=ServonautTools)
    tools._audit = MagicMock(spec=AuditTrail)
    tools.config_manager.get.return_value = SimpleNamespace(mcp=MCPConfig())
    tools.refusal = MagicMock(return_value=None)
    # web-1 is known to use a POSIX shell (its OS memory says so).
    tools._memory_service = MagicMock()
    tools._memory_service.is_memory_disabled.return_value = False
    tools._memory_service.stale_modules.return_value = []
    tools._memory_service.get_all_modules.return_value = {"os": {"observed": {"kernel": "Linux"}}}
    tools._find_instance = AsyncMock(return_value={"id": "web-1", "name": "web-1"})
    for name in ("list_instances", "run_command", "hetzner_power_off",
                 "remember_server_finding", "block_ip", "ip_ban_set"):
        setattr(tools, name, AsyncMock(return_value=f"{name} ran"))
    return tools


def _executor(level="dangerous"):
    tools = _tools()
    return ChatToolExecutor(tools=tools, guard_level=level), tools


class _Asker:
    def __init__(self, answer: Any = True):
        self.answer = answer
        self.calls: List[Any] = []

    async def __call__(self, call):
        self.calls.append(call)
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


def _run(executor, name, args=None, confirm=None):
    return asyncio.run(executor.execute(name, args or {}, confirm=confirm, conversation_id="s-1"))


def _reasons(tools) -> List[str]:
    return [c.args[4] for c in tools._audit.log.call_args_list]


def test_the_classification_is_the_servonaut_ai_chats():
    assert confirmation_tier("list_instances") == "readonly"
    assert confirmation_tier("remember_server_finding") == "standard"
    assert confirmation_tier("hetzner_power_off") == "standard"  # not in the table: asks
    assert confirmation_tier("block_ip") == "dangerous"
    assert confirmation_tier("ip_ban_set") == "dangerous"         # the dangerous name floor
    assert confirmation_tier("run_command") == "dangerous"        # the floor, as in Servonaut AI
    assert confirmation_tier("a_tool_nobody_knows") == "standard"


def test_a_command_on_the_read_only_list_runs_without_asking():
    executor, tools = _executor()
    asker = _Asker(False)
    assert _run(executor, "run_command", {"instance_id": "web-1", "command": "uptime"}, asker) \
        == "run_command ran"
    assert asker.calls == []


def test_a_listed_command_asks_when_the_shell_of_the_server_is_not_known():
    executor, tools = _executor()
    tools._memory_service.get_all_modules.return_value = {}
    asker = _Asker(False)
    _run(executor, "run_command", {"instance_id": "web-1", "command": "uptime"}, asker)
    [call] = asker.calls
    assert "does not know this server's shell" in call.confirm_note
    tools.run_command.assert_not_awaited()


def test_a_listed_command_asks_when_the_server_cannot_be_resolved():
    executor, tools = _executor()
    tools._find_instance = AsyncMock(side_effect=RuntimeError("ambiguous"))
    asker = _Asker(False)
    _run(executor, "run_command", {"instance_id": "web-1", "command": "uptime"}, asker)
    assert len(asker.calls) == 1
    tools.run_command.assert_not_awaited()


def test_any_other_command_asks_with_the_read_only_note():
    executor, tools = _executor()
    asker = _Asker(False)
    _run(executor, "run_command", {"instance_id": "web-1", "command": "systemctl restart app"}, asker)
    [call] = asker.calls
    assert call.guard_level == "dangerous" and "not on the read-only command list" in call.confirm_note
    tools.run_command.assert_not_awaited()


def test_a_readonly_tool_runs_without_asking():
    executor, tools = _executor()
    asker = _Asker(False)
    assert _run(executor, "list_instances", confirm=asker) == "list_instances ran"
    assert asker.calls == []


@pytest.mark.parametrize("tool,args", [
    ("run_command", {"instance_id": "web-1", "command": "systemctl restart app"}),
    ("hetzner_power_off", {"identifier": "1"}),
    ("remember_server_finding", {"instance_id": "web-1", "title": "t", "body": "b"}),
])
def test_a_state_changing_tool_asks_and_runs_only_on_yes(tool, args):
    executor, tools = _executor()
    asker = _Asker(True)
    assert _run(executor, tool, args, asker) == f"{tool} ran"
    [call] = asker.calls
    assert call.tool == tool and call.guard_level == confirmation_tier(tool)
    assert call.conversation_id == "s-1"
    assert "user_approved" in _reasons(tools)


@pytest.mark.parametrize("tool,args", [
    ("run_command", {"instance_id": "web-1", "command": "systemctl restart app"}),
    ("hetzner_power_off", {"identifier": "1"}),
    ("remember_server_finding", {"instance_id": "web-1", "title": "t", "body": "b"}),
])
def test_a_declined_tool_does_not_run(tool, args):
    executor, tools = _executor()
    result = _run(executor, tool, args, _Asker(False))
    getattr(tools, tool).assert_not_awaited()
    assert result.startswith("Not run: the user declined") and "Do not call it again" in result
    assert _reasons(tools) == ["user_declined"]


@pytest.mark.parametrize("tool,args", [
    ("run_command", {"instance_id": "web-1", "command": "systemctl restart app"}),
    ("hetzner_power_off", {"identifier": "1"}),
    ("remember_server_finding", {"instance_id": "web-1", "title": "t", "body": "b"}),
])
def test_without_a_prompt_nothing_that_changes_state_runs(tool, args):
    executor, tools = _executor()
    result = _run(executor, tool, args, None)
    getattr(tools, tool).assert_not_awaited()
    assert "could not be asked" in result
    assert _reasons(tools) == ["confirm_unavailable"]


@pytest.mark.parametrize("failure,reason", [
    (RuntimeError("dialog broke"), "confirm_error:RuntimeError"),
    (ToolConfirmDenied("the chat moved on", reason="session_changed"), "session_changed"),
])
def test_a_failing_or_refusing_prompt_means_not_run(failure, reason):
    executor, tools = _executor()
    result = _run(executor, "remember_server_finding", {}, _Asker(failure))
    tools.remember_server_finding.assert_not_awaited()
    assert result.startswith("Not run:") and _reasons(tools) == [reason]


def test_a_non_boolean_answer_is_not_a_yes():
    executor, tools = _executor()
    _run(executor, "remember_server_finding", {}, _Asker(None))
    tools.remember_server_finding.assert_not_awaited()


def test_a_cancelled_prompt_never_runs_the_tool():
    executor, tools = _executor()
    with pytest.raises(asyncio.CancelledError):
        _run(executor, "hetzner_power_off", {}, _Asker(asyncio.CancelledError()))
    tools.hetzner_power_off.assert_not_awaited()
    assert _reasons(tools) == ["confirm_cancelled"]


def test_a_dangerous_tool_asks_for_the_typed_confirmation():
    from servonaut.screens.tool_confirm_modal import DangerousToolConfirmModal, build_modal_confirm

    executor, tools = _executor()
    app = _app_stub()
    pushed = []

    async def push_screen_wait(modal):
        pushed.append(modal)
        return False

    app.push_screen_wait = push_screen_wait
    _run(executor, "block_ip", {"ip": "9.9.9.9"}, build_modal_confirm(app))
    assert isinstance(pushed[0], DangerousToolConfirmModal)
    tools.block_ip.assert_not_awaited()


def test_the_guard_level_still_limits_which_tools_exist():
    executor, tools = _executor("readonly")
    asker = _Asker(True)
    assert _run(executor, "remember_server_finding", {}, asker).startswith("Blocked")
    assert asker.calls == []


def test_the_chat_loop_hands_the_prompt_down_and_continues_after_a_decline(tmp_path):
    from servonaut.services.chat_service import ChatService

    executor, tools = _executor()
    replies = iter([
        {"content": "", "stop_reason": "tool_use", "raw_message": {
            "role": "assistant", "content": None, "tool_calls": [{
                "id": "t1", "type": "function",
                "function": {"name": "remember_server_finding", "arguments": "{}"},
            }]}},
        {"content": "ok, not saved", "stop_reason": "end_turn", "raw_message": None},
    ])
    seen = []

    async def chat(messages, system_prompt="", tools=None):
        seen.append(messages)
        return next(replies)

    ai = MagicMock(spec=AIAnalysisService)
    ai.chat = AsyncMock(side_effect=chat)
    config = AppConfig()
    config.ai_provider.provider = "openai"
    config.chat_history_path = str(tmp_path)
    config.chat_max_history_messages = 20
    config.chat_max_tool_iterations = 5
    config.chat_system_prompt = ""
    manager = MagicMock(spec=ConfigManager)
    manager.get.return_value = config
    svc = ChatService(manager, ai, executor)
    session = svc.create_session()
    stats = asyncio.run(svc.send_message(session, "save that", confirm_tool=_Asker(False)))
    assert stats["content"] == "ok, not saved"
    tools.remember_server_finding.assert_not_awaited()
    assert "the user declined remember_server_finding" in str(seen[1][-1])


def test_the_panel_prompt_refuses_once_the_session_changed():
    from servonaut.widgets.chat_panel import ChatPanel

    session = object()
    panel = _panel_stub(session)
    panel._tool_confirm_seconds = lambda: 5.0

    async def answer(modal):
        panel._session = object()  # the user opened another conversation meanwhile
        return True

    panel.app.push_screen_wait = answer
    confirm = ChatPanel._own_key_confirm(panel, session)
    call = SimpleNamespace(tool="remember_server_finding", args={}, guard_level="standard",
                           confirm_note="", checked_command=None)
    with pytest.raises(ToolConfirmDenied) as raised:
        asyncio.run(confirm(call))
    assert raised.value.reason == "session_changed"


def test_the_panel_prompt_times_out_to_a_refusal():
    from servonaut.widgets.chat_panel import ChatPanel

    session = object()
    panel = _panel_stub(session)
    panel._tool_confirm_seconds = lambda: 0.05

    async def never(modal):
        await asyncio.sleep(10)

    panel.app.push_screen_wait = never
    panel.app.screen = None
    confirm = ChatPanel._own_key_confirm(panel, session)
    call = SimpleNamespace(tool="remember_server_finding", args={}, guard_level="standard",
                           confirm_note="", checked_command=None)
    with pytest.raises(ToolConfirmDenied) as raised:
        asyncio.run(confirm(call))
    assert raised.value.reason == "confirm_timeout"


# ---------------------------------------------------------------------------
# chat_tool_auto_approve and "Allow all for this chat"
# ---------------------------------------------------------------------------

from servonaut.services.chat_tools import ALLOW_ALL_FOR_CHAT, APPROVED_FOR_CHAT  # noqa: E402


def _auto(level, guard="dangerous"):
    tools = _tools()
    return ChatToolExecutor(tools=tools, guard_level=guard, auto_approve=lambda: level), tools


def _audit_rows(tools):
    return [(c.args[4], c.kwargs.get("approved_by")) for c in tools._audit.log.call_args_list]


def test_auto_approve_readonly_asks_for_everything_that_changes_state():
    executor, tools = _auto("readonly")
    asker = _Asker(False)
    _run(executor, "remember_server_finding", {}, asker)
    assert len(asker.calls) == 1 and executor.auto_approve_level == "readonly"


def test_auto_approve_standard_runs_standard_tools_but_dangerous_still_asks():
    executor, tools = _auto("standard")
    asker = _Asker(False)
    assert _run(executor, "remember_server_finding", {}, asker) == "remember_server_finding ran"
    assert asker.calls == []
    assert _audit_rows(tools) == [("auto_approved", "setting")]
    _run(executor, "block_ip", {"ip": "9.9.9.9"}, asker)
    assert [c.guard_level for c in asker.calls] == ["dangerous"]
    tools.block_ip.assert_not_awaited()


def test_auto_approve_dangerous_runs_everything_the_guard_level_allows():
    executor, tools = _auto("dangerous")
    asker = _Asker(False)
    assert _run(executor, "block_ip", {"ip": "9.9.9.9"}, asker) == "block_ip ran"
    assert _run(executor, "hetzner_power_off", {}, None) == "hetzner_power_off ran"
    assert asker.calls == []
    assert set(_audit_rows(tools)) == {("auto_approved", "setting")}


@pytest.mark.parametrize("bad", ["everything", "", None, 3, "STANDARDISH"])
def test_an_invalid_auto_approve_value_means_readonly(bad):
    executor, tools = _auto(bad)
    assert executor.auto_approve_level == "readonly"
    asker = _Asker(False)
    _run(executor, "remember_server_finding", {}, asker)
    assert len(asker.calls) == 1


def test_auto_approve_never_widens_the_guard_level():
    executor, tools = _auto("dangerous", guard="readonly")
    assert _run(executor, "remember_server_finding", {}, None).startswith("Blocked")
    tools.remember_server_finding.assert_not_awaited()


def test_a_blocklisted_command_is_refused_even_at_dangerous():
    executor, tools = _auto("dangerous", guard="dangerous")
    result = _run(executor, "run_command", {"instance_id": "web-1", "command": "mkfs.ext4 /dev/sdb1"}, None)
    assert result.startswith("Blocked")
    tools.run_command.assert_not_awaited()


def test_the_auto_approve_setting_is_read_live_from_config():
    from servonaut.config.schema import AppConfig

    config = AppConfig()
    manager = MagicMock(spec=ConfigManager)
    manager.get.return_value = config
    executor = ChatToolExecutor.from_config(_tools(), manager)
    assert executor.auto_approve_level == "readonly"  # the default
    config.chat_tool_auto_approve = "standard"
    assert executor.auto_approve_level == "standard"


def test_an_allow_all_answer_runs_a_standard_call_and_is_audited():
    executor, tools = _executor()
    assert _run(executor, "remember_server_finding", {}, _Asker(ALLOW_ALL_FOR_CHAT)) \
        == "remember_server_finding ran"
    [row] = tools._audit.log.call_args_list
    assert row.args[4] == "user_approved" and row.kwargs["allow_all_for_chat"] is True
    executor, tools = _executor()
    _run(executor, "remember_server_finding", {}, _Asker(APPROVED_FOR_CHAT))
    assert _audit_rows(tools) == [("auto_approved", "chat")]


@pytest.mark.parametrize("answer", [ALLOW_ALL_FOR_CHAT, APPROVED_FOR_CHAT])
def test_a_chat_wide_approval_never_covers_a_dangerous_call(answer):
    executor, tools = _executor()
    result = _run(executor, "block_ip", {"ip": "9.9.9.9"}, _Asker(answer))
    tools.block_ip.assert_not_awaited()
    assert result.startswith("Not run")


def _panel(session, answers):
    from servonaut.widgets.chat_panel import ChatPanel

    panel = _panel_stub(session)
    panel._tool_confirm_seconds = lambda: 5.0
    pushed = []

    async def push_screen_wait(modal):
        pushed.append(type(modal).__name__)
        return answers.pop(0)

    panel.app.push_screen_wait = push_screen_wait
    return panel, pushed, ChatPanel._own_key_confirm


def _call(tier):
    return SimpleNamespace(tool="remember_server_finding", args={}, guard_level=tier,
                           confirm_note="", checked_command=None)


def test_allow_all_covers_later_standard_calls_of_the_same_chat_only():
    session = object()
    panel, pushed, build = _panel(session, [ALLOW_ALL_FOR_CHAT, False, True])
    confirm = build(panel, session)
    assert asyncio.run(confirm(_call("standard"))) == ALLOW_ALL_FOR_CHAT
    assert asyncio.run(confirm(_call("standard"))) == APPROVED_FOR_CHAT  # no dialog
    assert pushed == ["ToolConfirmModal"]
    # A dangerous call still gets the typed dialog.
    assert asyncio.run(confirm(_call("dangerous"))) is False
    assert pushed == ["ToolConfirmModal", "DangerousToolConfirmModal"]
    # A new conversation asks again.
    fresh = object()
    panel._session = fresh
    assert asyncio.run(build(panel, fresh)(_call("standard"))) is True
    assert pushed[-1] == "ToolConfirmModal"


def test_the_allow_all_button_is_offered_only_when_asked_for():
    from servonaut.screens.tool_confirm_modal import ToolConfirmModal, build_modal_confirm

    # No key reaches it (see test_allow_all_is_button_only); only the button.
    assert all(binding.action != "allow_all" for binding in ToolConfirmModal.BINDINGS)
    app = _app_stub()

    async def answer(modal):
        return ALLOW_ALL_FOR_CHAT

    app.push_screen_wait = answer
    # The Servonaut AI chat never offers it, so a stray answer is not a yes.
    assert asyncio.run(build_modal_confirm(app)(_call("standard"))) is False
    assert asyncio.run(build_modal_confirm(app, offer_allow_all=True)(_call("standard"))) \
        == ALLOW_ALL_FOR_CHAT


def test_named_read_tools_run_unprompted_and_really_only_read():
    from servonaut.config.schema import MCPConfig
    from servonaut.mcp.guards import CommandGuard
    from servonaut.services.ai_tool_bridge import _TOOL_GUARDS
    from servonaut.services.chat_tools import (
        _LOCAL_READ_TOOLS, CHAT_TOOLS, confirmation_tier,
    )

    readonly = CommandGuard(MCPConfig(guard_level="readonly"))
    offered = {tool["name"] for tool in CHAT_TOOLS}
    for name in sorted(_LOCAL_READ_TOOLS):
        assert name in offered, name
        assert name not in _TOOL_GUARDS, name  # the table decides for those
        assert readonly.check_tool(name)[0], name
        assert confirmation_tier(name) == "readonly", name
    # Every offered tool that runs unprompted is read-only for the guard too.
    for name in sorted(offered):
        if confirmation_tier(name) == "readonly":
            assert readonly.check_tool(name)[0], name
    assert confirmation_tier("a_tool_added_later") != "readonly"
