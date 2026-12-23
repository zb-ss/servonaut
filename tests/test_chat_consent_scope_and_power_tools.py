"""Chat consent versions and the limits of "Allow all for this chat".

* "Allow all for this chat" never covers starting, stopping, rebooting or
  powering a server on or off: those ask every time, and their dialog has no
  "Allow all" button. Every other yes/no tool stays covered.
* Consent to server memory in chats is versioned. A user who accepted the
  first wording keeps its scope (probed facts and own findings) until they
  accept the current one; the chat asks once, and declining keeps that scope.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any, List
from unittest.mock import AsyncMock, MagicMock

from servonaut.services.memory.service import MemoryService

import pytest

from servonaut.config.manager import ConfigManager
from servonaut.services.ai_analysis_service import AIAnalysisService

from servonaut.config.schema import AppConfig, MCPConfig, MemoryConfig
from servonaut.services.chat_tools import (
    ALLOW_ALL_FOR_CHAT,
    APPROVED_FOR_CHAT,
    POWER_TOOLS,
    ChatToolExecutor,
    allow_all_covers,
    confirmation_tier,
)
from servonaut.services.memory.memory_consent import (
    MEMORY_CONSENT_VERSION,
    MemoryScope,
    consent_question,
    memory_scope,
)


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Power and lifecycle tools
# ---------------------------------------------------------------------------

#: Every yes/no (``standard``) chat tool that "Allow all for this chat" may
#: cover, reviewed one by one: none of them starts, stops, reboots or powers a
#: server. A new yes/no chat tool fails the test below until it is reviewed
#: and added here, or listed in POWER_TOOLS.
REVIEWED_COVERED_TOOLS = frozenset({
    "aws_call",  # its writes are dangerous (argument_tier), so never covered
    "build_server_memory",
    "db_processlist",
    "db_setup_remove",
    "db_setup_save",
    "db_setup_scan",
    "db_top_queries",
    "get_logs",
    "refresh_server_memory",
    "remember_server_finding",
})


#: Power tools listed ahead of the hosted tool catalog, so not offered to the
#: chat yet; each must already need a yes/no of its own.
POWER_TOOLS_NOT_YET_IN_CHAT = frozenset({"server_reboot", "server_start", "server_stop"})


def test_every_yes_no_chat_tool_was_reviewed_for_allow_all():
    from servonaut.mcp.tool_schemas import chat_tool_names

    standard = {name for name in chat_tool_names() if confirmation_tier(name) == "standard"}
    unreviewed = standard - REVIEWED_COVERED_TOOLS - POWER_TOOLS
    assert not unreviewed, f"review for 'Allow all for this chat': {sorted(unreviewed)}"
    assert POWER_TOOLS <= standard | POWER_TOOLS_NOT_YET_IN_CHAT
    assert all(confirmation_tier(name) == "standard" for name in POWER_TOOLS_NOT_YET_IN_CHAT)
    assert not REVIEWED_COVERED_TOOLS & POWER_TOOLS


@pytest.mark.parametrize("tool", sorted(POWER_TOOLS))
def test_allow_all_never_covers_a_power_tool(tool):
    assert not allow_all_covers(tool, "standard")


def test_allow_all_still_covers_other_yes_no_tools():
    assert allow_all_covers("remember_server_finding", "standard")
    assert allow_all_covers("db_setup_remove", "standard")
    assert not allow_all_covers("run_command", "dangerous")


def _tools():
    from servonaut.mcp.audit import AuditTrail
    from servonaut.mcp.tools import ServonautTools

    tools = MagicMock(spec=ServonautTools)
    tools._audit = MagicMock(spec=AuditTrail)
    tools.config_manager = MagicMock()
    tools.config_manager.get.return_value = SimpleNamespace(mcp=MCPConfig())
    tools.refusal = MagicMock(return_value=None)
    for name in ("hetzner_power_off", "aws_stop_instance", "remember_server_finding"):
        setattr(tools, name, AsyncMock(return_value=f"{name} ran"))
    return tools


class _Asker:
    def __init__(self, answer: Any):
        self.answer = answer
        self.calls: List[Any] = []

    async def __call__(self, call):
        self.calls.append(call)
        return self.answer


@pytest.mark.parametrize("answer", [ALLOW_ALL_FOR_CHAT, APPROVED_FOR_CHAT])
@pytest.mark.parametrize("tool,args", [
    ("hetzner_power_off", {"identifier": "1"}),
    ("aws_stop_instance", {"instance_id": "i-1"}),
])
def test_a_chat_wide_approval_does_not_run_a_power_tool(answer, tool, args):
    tools = _tools()
    executor = ChatToolExecutor(tools=tools, guard_level="dangerous")
    result = run(executor.execute(tool, args, confirm=_Asker(answer), conversation_id="c"))
    getattr(tools, tool).assert_not_awaited()
    assert result.startswith("Not run")


def test_a_chat_wide_approval_still_runs_a_finding():
    tools = _tools()
    executor = ChatToolExecutor(tools=tools, guard_level="standard")
    note = {"instance_id": "web-1", "title": "t", "body": "b"}
    assert run(executor.execute("remember_server_finding", note,
                                confirm=_Asker(APPROVED_FOR_CHAT), conversation_id="c")) \
        == "remember_server_finding ran"


def _panel(session, answers):
    from textual.app import App

    from servonaut.widgets.chat_panel import ChatPanel

    panel = MagicMock(spec=ChatPanel)
    panel._session = session
    panel.app = MagicMock(spec=App)
    panel._tools_allowed_for = None
    panel._tool_confirm_seconds = lambda: 5.0
    modals: List[Any] = []

    async def push_screen_wait(modal):
        modals.append(modal)
        return answers.pop(0)

    panel.app.push_screen_wait = push_screen_wait
    return panel, modals


def _call(tool, tier="standard"):
    return SimpleNamespace(tool=tool, args={}, guard_level=tier, confirm_note="",
                           checked_command=None, readonly_check="")


def test_after_allow_all_a_power_tool_still_asks_without_the_button():
    from servonaut.widgets.chat_panel import ChatPanel

    session = object()
    panel, modals = _panel(session, [ALLOW_ALL_FOR_CHAT, True])
    confirm = ChatPanel._own_key_confirm(panel, session)
    assert run(confirm(_call("remember_server_finding"))) == ALLOW_ALL_FOR_CHAT
    assert modals[0]._offer_allow_all is True
    # Covered: no dialog for the next finding.
    assert run(confirm(_call("remember_server_finding"))) == APPROVED_FOR_CHAT
    # Not covered: asks, and its dialog does not offer the button.
    assert run(confirm(_call("hetzner_power_off"))) is True
    assert len(modals) == 2 and modals[1]._offer_allow_all is False


def test_allow_all_chosen_on_a_power_tool_dialog_grants_nothing():
    from servonaut.widgets.chat_panel import ChatPanel

    session = object()
    panel, modals = _panel(session, [ALLOW_ALL_FOR_CHAT, False])
    confirm = ChatPanel._own_key_confirm(panel, session)
    run(confirm(_call("hetzner_power_off")))
    assert panel._tools_allowed_for is None
    run(confirm(_call("remember_server_finding")))
    assert len(modals) == 2


@pytest.mark.asyncio
async def test_the_dialog_hint_names_what_still_asks():
    from textual.app import App
    from textual.widgets import Static

    from servonaut.screens.tool_confirm_modal import ToolConfirmModal

    class Host(App):
        def on_mount(self) -> None:
            self.push_screen(ToolConfirmModal("remember_server_finding", {}, offer_allow_all=True))

    app = Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        body = str(app.screen.query_one("#tool_confirm_body", Static).render())
    assert "starting, stopping, rebooting or powering servers on or off still ask" in body


# ---------------------------------------------------------------------------
# Consent versions
# ---------------------------------------------------------------------------


def _config(decision="allowed", inject=True, version=0, declined=(), destinations=("*",)):
    return AppConfig(
        chat_inject_server_memory_decision=decision,
        chat_inject_server_memory=inject,
        chat_inject_server_memory_version=version,
        chat_inject_server_memory_declined_destinations=list(declined),
        chat_inject_server_memory_destinations=(
            list(destinations) if isinstance(version, int) and version >= 2 else []
        ),
    )


def test_the_scope_follows_the_accepted_wording():
    assert memory_scope(_config(version=0)) is MemoryScope.PROBED_AND_FINDINGS
    assert memory_scope(_config(version=MEMORY_CONSENT_VERSION)) is MemoryScope.FULL
    assert memory_scope(_config(decision="denied")) is MemoryScope.NONE
    assert memory_scope(_config(decision="unset")) is MemoryScope.NONE
    assert memory_scope(_config(inject=False, version=2)) is MemoryScope.NONE
    assert memory_scope(_config(version="2")) is MemoryScope.PROBED_AND_FINDINGS


def test_the_current_wording_is_asked_about_once_per_destination():
    assert consent_question(_config(version=0), "servonaut") == "update"
    assert consent_question(_config(version=0, declined=["servonaut"]), "servonaut") == ""
    assert consent_question(_config(version=0, declined=["servonaut"]), "openai") == "update"
    assert consent_question(_config(version=2), "servonaut") == ""
    assert consent_question(_config(decision="denied"), "servonaut") == ""


def test_an_older_acceptance_sends_no_notes_and_nothing_a_team_shares():
    from servonaut.services.ai_memory_injector import InstanceScope, build_memory_context
    from servonaut.services.memory.shared_view import SharedMemory, combine_shared

    memory = MagicMock()
    memory.get_all_modules.return_value = {"os": {"observed": {"distro": "Debian"}, "probed_at": "2026-01-01"}}
    memory.read_annotations.return_value = "MY-NOTE"
    memory.list_findings.return_value = [{"id": "f", "title": "MY-FINDING", "confidence": 0.9}]
    body, _t = build_memory_context(
        instances=[InstanceScope("i-1", "web-1", "aws")], prompt="", memory_service=memory,
        config_memory=MemoryConfig(), include_notes=False,
    )
    assert "Debian" in body and "MY-FINDING" in body and "MY-NOTE" not in body
    _ = combine_shared, SharedMemory  # the team part is withheld by the callers


def _chat_service(tmp_path, config):
    from servonaut.services.chat_service import ChatService

    ai = MagicMock(spec=AIAnalysisService)
    ai.build_server_memory_block = AsyncMock(return_value="<block>")
    config.chat_history_path = str(tmp_path)
    manager = MagicMock(spec=ConfigManager)
    manager.get.return_value = config
    return ChatService(manager, ai, None, memory_service=MagicMock(spec=MemoryService)), ai


def test_own_key_chat_keeps_the_earlier_scope(tmp_path):
    svc, ai = _chat_service(tmp_path, _config(version=0))
    team = object()
    run(svc._build_memory_block("i-1", "web-1", "aws", shared_memory=team))
    kwargs = ai.build_server_memory_block.await_args.kwargs
    assert kwargs.get("include_notes") is False and "shared" not in kwargs


def test_own_key_chat_with_the_current_wording_sends_everything(tmp_path):
    svc, ai = _chat_service(tmp_path, _config(version=2))
    team = object()
    run(svc._build_memory_block("i-1", "web-1", "aws", shared_memory=team))
    kwargs = ai.build_server_memory_block.await_args.kwargs
    assert kwargs.get("shared") is team and kwargs.get("include_notes", True) is True


def _consent_panel(config, answer=None, in_scope=True):
    """A chat panel double whose consent dialog answers *answer*."""
    from textual.app import App

    from servonaut.widgets.chat_panel import ChatPanel

    panel = MagicMock(spec=ChatPanel)
    panel.app = MagicMock(spec=App)
    panel.app.config_manager = MagicMock(spec=ConfigManager)
    panel.app.config_manager.get.return_value = config
    shown: List[Any] = []

    async def ask_consent(modal):
        shown.append(modal)
        return answer

    panel._ask_consent = ask_consent
    panel._memory_destination = lambda: "Servonaut AI"
    panel._consent_scopes = lambda instance, prompt: ["web-1"] if in_scope else []
    panel._destination_key = lambda: "servonaut"
    panel._record_consent_answer = (
        lambda a, kind, destination: ChatPanel._record_consent_answer(panel, a, kind, destination)
    )
    return panel, shown


def _settle(panel):
    from servonaut.widgets.chat_panel import ChatPanel

    run(ChatPanel._settle_memory_consent(panel, {"id": "web-1"}, "hi"))


@pytest.mark.parametrize("answer,expected", [
    # Recorded for this chat's destination; the earlier wording holds elsewhere.
    ("allowed", {"chat_inject_server_memory_version": 0, "chat_inject_server_memory": True,
                 "chat_inject_server_memory_destinations": ["servonaut"]}),
    ("denied", {"chat_inject_server_memory_declined_destinations": ["servonaut"]}),
])
def test_the_chat_asks_once_waits_and_records_the_answer(answer, expected):
    panel, shown = _consent_panel(_config(version=0), answer)
    _settle(panel)
    [modal] = shown
    assert modal._update is True
    fields = panel.app.config_manager.update.call_args.kwargs
    for key, value in expected.items():
        assert fields[key] == value
    if answer == "denied":
        # Declining keeps the earlier scope: memory is not switched off.
        assert "chat_inject_server_memory_decision" not in fields
        assert "chat_inject_server_memory" not in fields


def test_escape_saves_nothing_and_asks_again_next_time():
    panel, shown = _consent_panel(_config(version=0), None)
    _settle(panel)
    _settle(panel)
    assert len(shown) == 2
    panel.app.config_manager.update.assert_not_called()


@pytest.mark.parametrize("config", [
    _config(version=2), _config(version=0, declined=["servonaut"]), _config(decision="denied"),
])
def test_the_chat_does_not_ask_otherwise(config):
    panel, shown = _consent_panel(config, "allowed")
    _settle(panel)
    assert shown == []


def test_nothing_is_asked_when_the_turn_carries_no_server_memory():
    panel, shown = _consent_panel(_config(decision="unset", inject=False), "allowed", in_scope=False)
    _settle(panel)
    assert shown == []


@pytest.mark.parametrize("answer,decision", [("allowed", "allowed"), ("denied", "denied")])
def test_the_first_run_dialog_waits_and_records_the_answer(answer, decision):
    panel, shown = _consent_panel(_config(decision="unset", inject=False), answer)
    _settle(panel)
    [modal] = shown
    assert modal._update is False
    fields = panel.app.config_manager.update.call_args.kwargs
    assert fields["chat_inject_server_memory_decision"] == decision
    if answer == "allowed":
        assert fields["chat_inject_server_memory_version"] == MEMORY_CONSENT_VERSION


def test_the_cli_keeps_the_earlier_scope_and_never_asks(monkeypatch):
    import servonaut.cli.ai as cli_ai
    from tests.test_cli_ai import _available, _team_chat_setup, _TeamLookup

    lookup = _TeamLookup([_available()])
    memory_service = _team_chat_setup(monkeypatch, lookup=lookup)
    import servonaut.cli.memory as cli_memory

    config, _svc, _fleet = cli_memory._init_headless_services()
    config.chat_inject_server_memory_version = 0
    config.chat_inject_server_memory_destinations = []  # the earlier wording only
    memory_service.read_annotations.return_value = "MY-NOTE"
    body = cli_ai._build_cli_memory_block("what os?", ["i-owner-1"])
    assert "Debian 11" in body and "Debian 12" not in body and "MY-NOTE" not in body
    assert lookup.calls == []


@pytest.mark.asyncio
async def test_switching_memory_on_in_settings_accepts_the_current_wording(tmp_path):
    from textual.widgets import Switch

    from servonaut.screens.settings.panels.ai_chat import AiChatPanel
    from tests.test_settings_panels_roundtrip import _PanelHost, _reload, _temp_config_manager

    manager = _temp_config_manager(tmp_path, _config(decision="denied", inject=False))
    app = _PanelHost(AiChatPanel, manager)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.panel.query_one("#ai_chat_inject_server_memory", Switch).value = True
        app.panel.persist()
        await pilot.pause()
    assert _reload(tmp_path).chat_inject_server_memory_version == MEMORY_CONSENT_VERSION


@pytest.mark.asyncio
async def test_saving_settings_with_memory_already_on_keeps_the_earlier_wording(tmp_path):
    from textual.widgets import Static

    from servonaut.screens.settings.panels.ai_chat import AiChatPanel
    from tests.test_settings_panels_roundtrip import _PanelHost, _reload, _temp_config_manager

    manager = _temp_config_manager(tmp_path, _config(version=0))
    app = _PanelHost(AiChatPanel, manager)
    async with app.run_test() as pilot:
        await pilot.pause()
        note = app.panel.query_one("#ai_chat_memory_scope_note", Static)
        assert "earlier consent wording" in str(note.render())
        app.panel.persist()
        await pilot.pause()
    assert _reload(tmp_path).chat_inject_server_memory_version == 0


async def _panel_with(tmp_path, config):
    from servonaut.screens.settings.panels.ai_chat import AiChatPanel
    from tests.test_settings_panels_roundtrip import _PanelHost, _temp_config_manager

    return _PanelHost(AiChatPanel, _temp_config_manager(tmp_path, config))


@pytest.mark.asyncio
@pytest.mark.parametrize("config", [_config(version=2), _config(decision="denied", inject=False),
                                    _config(decision="unset", inject=False)])
async def test_the_include_button_is_hidden_while_nothing_is_left_to_include(tmp_path, config):
    app = await _panel_with(tmp_path, config)
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app.panel.query_one("#ai_chat_memory_scope_row").display is False


@pytest.mark.asyncio
async def test_the_include_button_records_the_current_version_on_save(tmp_path):
    from textual.widgets import Button, Static

    from tests.test_settings_panels_roundtrip import _reload

    app = await _panel_with(tmp_path, _config(version=0))
    async with app.run_test(size=(160, 80)) as pilot:
        await pilot.pause()
        panel = app.panel
        assert panel.query_one("#ai_chat_memory_scope_row").display is True
        button = panel.query_one("#btn_ai_chat_include_team_memory", Button)
        button.scroll_visible(animate=False)
        await pilot.pause()
        button.press()
        await pilot.pause()
        assert "once you save" in str(panel.query_one("#ai_chat_memory_scope_note", Static).render())
        assert button.disabled
        # Like every field of the panel, it applies on Save.
        assert _reload(tmp_path).chat_inject_server_memory_version == 0
        assert panel.is_dirty()  # the Save marker shows a pending change
        panel.persist()
        await pilot.pause()
        assert panel.query_one("#ai_chat_memory_scope_row").display is False
    saved = _reload(tmp_path)
    assert saved.chat_inject_server_memory_version == MEMORY_CONSENT_VERSION
    assert saved.chat_inject_server_memory is True
