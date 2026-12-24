"""Put the chat into each of its states and print the text it shows.

Run as a child process: see ``tests/i18n/_child.py``.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import webbrowser
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

from tests.i18n._child import page_texts, warnings

from textual.app import ComposeResult
from textual.screen import ModalScreen, Screen

from servonaut.services.ai_provider_preference import (
    ProviderDecision, ProviderPreferenceEvent, ProviderPreferenceResolver,
)
from servonaut.services.chat_service import ChatMessage, ChatSession
from servonaut.services.memory.private_address import PrivateMatch, WithheldTeam
from servonaut.services.memory.service import BuildReport, MemoryService
from servonaut.services.memory.shared_lookup import SharedLookup, SharedState
from servonaut.services.voice_setup_service import VoiceSetupService
from servonaut.widgets import chat_panel
from servonaut.widgets.chat_panel import ChatPanel
from tests.i18n._crawl import idle, shown_now
from tests.i18n._team_ai_samples import FLEET, STAMP, Host, _service

VALUES = [
    "web-1", "chat-1", "app-1", "model-1", "team-1", "team-2", "tool-1", "note-1", "answer-1", "service-1",
    "https://example.net/pricing",
    # Products and companies.
    "Servonaut AI", "Servonaut", "OpenAI", "Anthropic", "Gemini", "Ollama", "openai", "ollama", "Stripe",
    "MCP", "AWS", "SSH", "CI/CD",
]
SERVICE_WORDS: list[str] = []
Step = Callable[["ChatHost", ChatPanel], Any]


class ChatPage(Screen):
    """A page of a server with the chat beside it."""

    _instance = FLEET[0]

    def compose(self) -> ComposeResult:
        yield ChatPanel()


class ChatHost(Host):
    """The app of a person who chats about one server."""

    def start_over(self) -> None:
        super().start_over()
        config = self.config_manager.get.return_value
        config.voice.enabled = True
        self.auth_service._token = SimpleNamespace(entitlements={})
        self.memory_service = _service(MemoryService, get_all_modules={"os": {}}, stale_modules=[])
        self.chat_service.create_session.return_value = ChatSession(id="chat-1", title="chat-1")
        self.chat_service.load_session.return_value = None
        self.provider_preference_resolver = _service(ProviderPreferenceResolver, is_provider_configured=True)
        self.decide("openai")
        self.servonaut_provider = self.ai_tool_bridge = None
        self.voice_input_service = Mock(is_recording=False, supports_streaming=False, hit_recording_cap=False)
        self.voice_input_service.is_available.return_value = True
        self.voice_input_service.unavailable_reason.return_value = ""
        self.voice_setup_service = _service(
            VoiceSetupService, probe=SimpleNamespace(model_usable=True), is_vad_model_present=True,
        )
        self.voice_conversation_service, self.voice_output_service = Mock(), Mock()

    def decide(self, provider: str, *events: ProviderPreferenceEvent) -> None:
        self.provider_preference_resolver.resolve.return_value = ProviderDecision(provider, list(events))


def _messages(_app: ChatHost, panel: ChatPanel) -> None:
    results = [
        {"kind": "result", "tool": "tool-1", "tool_call_id": "note-1", "status": status, "body": "note-1\n" * 30}
        for status in ("ok", "error", "timeout", "denied")
    ]
    results += [
        {**results[0], "tool": "", "body": "note-1\n" * 10, "allowed_for_chat": True},
        {"kind": "skipped", "tool": "tool-1", "reason": ""},
    ]
    panel._session = ChatSession(id="chat-1", messages=[
        ChatMessage(role="user", content="note-1"), ChatMessage(role="assistant", content="answer-1"),
        *(ChatMessage(role="tool", content=json.dumps(row)) for row in results),
    ])
    panel._total_tokens, panel._total_cost = 1200, 0.01
    panel._refresh_messages()


def _decision(provider: str, *events: str) -> Step:
    def step(app: ChatHost, panel: ChatPanel) -> None:
        app.decide(provider, *(getattr(ProviderPreferenceEvent, event) for event in events))
        panel._check_provider_decision_events()
        panel._update_stats()

    return step


def _set(**state: Any) -> Step:
    """What the bar below the messages says while the panel is in *state*."""
    def step(_app: ChatHost, panel: ChatPanel) -> None:
        for name, value in state.items():
            setattr(panel, name, value)
        panel._update_stats()

    return step


def _balance(**balance: Any) -> Step:
    def step(app: ChatHost, panel: ChatPanel) -> None:
        app.decide("servonaut")
        app.auth_service._token.entitlements = {"balance": {"currency": "USD", **balance}}
        panel._last_debit_micros = 20_000
        panel._update_stats()

    return step


def _quota(app: ChatHost, panel: ChatPanel) -> None:
    app.decide("servonaut")
    app.auth_service._token.entitlements = {
        "quota": {"tokens_used": 40_000, "tokens_limit": 100_000, "tokens_topup_remaining": 500, "resets_at": STAMP},
    }
    panel._update_stats()


def _guard(level: str) -> Step:
    def step(app: ChatHost, panel: ChatPanel) -> None:
        app.chat_service.tool_guard_level = level
        panel._update_stats()

    return step


def _memory(modules: dict, stale: list[str]) -> Step:
    def step(app: ChatHost, panel: ChatPanel) -> None:
        app.memory_service.get_all_modules.return_value = modules
        app.memory_service.stale_modules.return_value = stale
        panel._stale_cache.clear()
        panel._update_memory_banner()

    return step


def _team_memory(app: ChatHost, panel: ChatPanel) -> None:
    server = FLEET[0]["id"]
    match = Mock(spec=PrivateMatch, own_id=server, own_name="web-1", team_name="team-1")
    withheld = WithheldTeam("team-2", "team-2", server, "web-1")
    panel._team_lookups = {server: SharedLookup(None, SharedState.AVAILABLE, None, ("team-1",), (match,), (withheld,))}
    panel._update_memory_banner()


def _team_memory_without_a_name(_app: ChatHost, panel: ChatPanel) -> None:
    panel._team_lookups = {FLEET[0]["id"]: SharedLookup(None, SharedState.AVAILABLE)}
    panel._update_memory_banner()


def _build(**report: Any) -> Step:
    def step(app: ChatHost, panel: ChatPanel) -> None:
        facts = {"unsaved_message": "", "has_any_success": False, "unreached_message": "", "overall_reason": "", "count": 2}
        app.memory_service.build_report = AsyncMock(return_value=Mock(spec=BuildReport, **{**facts, **report}))
        panel.action_build_memory()

    return step


def _build_fails(app: ChatHost, panel: ChatPanel) -> None:
    app.memory_service.build_report = AsyncMock(side_effect=OSError("note-1"))
    panel.action_build_memory()


def _no_server(app: ChatHost, panel: ChatPanel) -> None:
    app.screen._instance = None
    panel.action_refresh_memory()


def _history(app: ChatHost, panel: ChatPanel) -> None:
    app.chat_service.list_sessions.return_value = [
        {"id": f"chat-{month}", "title": "chat-1", "updated_at": f"2026-{month:02}-02T03:04:05"} for month in range(1, 13)
    ]
    panel._populate_history()


def _voice(call: Callable[[ChatPanel], Any], **state: Any) -> Step:
    """Use the microphone while the panel is in *state*."""
    def step(_app: ChatHost, panel: ChatPanel) -> Any:
        for name, value in state.items():
            setattr(panel, name, value)
        return call(panel)

    return step


def _voice_off(app: ChatHost, panel: ChatPanel) -> None:
    app.config_manager.get.return_value.voice.enabled = False
    panel._toggle_recording()
    panel._toggle_conversation()


def _no_voice(app: ChatHost, panel: ChatPanel) -> None:
    app.voice_input_service = app.voice_conversation_service = None
    panel._sync_mic_affordance()
    panel._toggle_recording()
    panel._toggle_conversation()


async def _no_microphone(app: ChatHost, panel: ChatPanel) -> None:
    app.voice_input_service.is_available.return_value = False
    panel._sync_mic_affordance()
    await panel._do_start_recording(app.voice_input_service)


def _no_model(app: ChatHost, panel: ChatPanel) -> None:
    app.voice_setup_service.probe.return_value = SimpleNamespace(model_usable=False)
    panel._sync_mic_affordance()


async def _recording_fails(app: ChatHost, panel: ChatPanel) -> None:
    app.voice_input_service.start_recording.side_effect = OSError()
    await panel._do_start_recording(app.voice_input_service)


def _dictation(text: str | Exception, *, seconds: int | None = None, thinking: bool = False) -> Step:
    async def step(app: ChatHost, panel: ChatPanel) -> None:
        voice = app.config_manager.get.return_value.voice
        voice.auto_submit, voice.max_recording_seconds = True, seconds
        app.voice_input_service.hit_recording_cap = True
        app.voice_input_service.stop_and_transcribe.side_effect = [text]
        panel._thinking = thinking
        await panel._do_transcribe(app.voice_input_service)
        panel._thinking = False

    return step


async def _speech_fails(app: ChatHost, panel: ChatPanel) -> None:
    app.voice_output_service.speak.side_effect = OSError("note-1")
    await panel._do_speak(app.voice_output_service, "answer-1")


def _start_conversation(_app: ChatHost, panel: ChatPanel) -> None:
    panel._toggle_conversation()


def _conversation_fails(app: ChatHost, panel: ChatPanel) -> None:
    app.voice_conversation_service.start.side_effect = OSError()
    panel._toggle_conversation()


def _what_a_conversation_needs(app: ChatHost, _panel: ChatPanel) -> None:
    ready = {"voice_enabled": True, "input_available": True, "vad_model_ok": True, "output_available": True}
    for missing in (
        {"voice_enabled": False}, {"input_available": False}, {"input_available": False, "input_reason": "note-1"},
        {"stt_model_ok": False}, {"vad_model_ok": False}, {"output_available": False},
        {"output_available": False, "output_reason": "note-1"},
    ):
        app.notify(chat_panel.resolve_conversation_start(**{**ready, **missing}))


def _heard_in_a_dialog(_app: ChatHost, panel: ChatPanel) -> None:
    panel._modal_blocking = lambda: True
    panel._handle_convo_transcript("note-1")


def _switch_provider(**configured: Any) -> Step:
    def step(app: ChatHost, panel: ChatPanel) -> None:
        if configured.get("missing"):
            app.provider_preference_resolver = None
        elif configured.get("none"):
            app.auth_service.has_feature.return_value = False
            app.provider_preference_resolver.is_provider_configured.return_value = False
        panel._toggle_provider_override()

    return step


async def _choose_provider(app: ChatHost, panel: ChatPanel) -> None:
    panel._toggle_provider_override()
    await app.workers.wait_for_complete()
    app.screen.dismiss("openai")


async def _first_choice(app: ChatHost, panel: ChatPanel) -> None:
    panel._push_first_run_modal()
    await app.workers.wait_for_complete()
    app.screen.dismiss("servonaut")


def _unavailable(fallback: str) -> Step:
    def step(app: ChatHost, panel: ChatPanel) -> None:
        app.config_manager.get.return_value.ai_provider.local_fallback_provider = fallback
        app.provider_preference_resolver.has_any_non_servonaut_configured.return_value = True
        panel._record_upstream_failure()
        panel._record_upstream_failure()
        panel._maybe_offer_fallback()

    return step


def _consent(_app: ChatHost, panel: ChatPanel) -> None:
    for answer in ("allowed", "denied"):
        for kind in ("first_run", "update", "destination"):
            panel._record_consent_answer(answer, kind)


async def _no_consent_answer(_app: ChatHost, panel: ChatPanel) -> None:
    panel._tool_confirm_seconds = lambda: 0
    await panel._ask_consent(ModalScreen())


async def _team_memory_is_slow(app: ChatHost, panel: ChatPanel) -> None:
    said: list[str] = []
    panel._update_thinking_status = said.append

    async def slow(*_args: Any, **_options: Any) -> list:
        await asyncio.sleep(0.5)
        return []

    await panel._await_team_lookup(SimpleNamespace(context_timeout=1, for_servers=slow), [])
    app.notices += said


async def _tools(app: ChatHost, panel: ChatPanel) -> None:
    call = {"tool": "tool-1", "tool_call_id": "note-1", "conversation_id": "chat-1", "args": {}}
    await panel._handle_streamed_tool_call(call)
    app.ai_tool_bridge = Mock(
        handle_tool_call=AsyncMock(return_value=Mock(skipped=True, error="")),
        post_tool_result=AsyncMock(side_effect=OSError("note-1")),
    )
    await panel._handle_streamed_tool_call(call)


async def _failed_turn(app: ChatHost, panel: ChatPanel) -> None:
    await panel._run_servonaut_turn("note-1")
    panel._show_thinking()
    panel._handle_stream_error(OSError("note-1"), "")


async def _top_up(app: ChatHost, panel: ChatPanel) -> None:
    await panel._load_topup_modal("note-1")
    await panel._do_topup_checkout("note-1")
    app.servonaut_provider = Mock(topup_packs=AsyncMock(), topup_checkout=AsyncMock())
    packs, checkout = app.servonaut_provider.topup_packs, app.servonaut_provider.topup_checkout
    for packs.side_effect in (OSError("note-1"), OSError(), [[]]):
        await panel._load_topup_modal("note-1")
    for checkout.side_effect in (OSError("note-1"), OSError(), ["https://example.net/pricing"]):
        await panel._do_topup_checkout("note-1")
    webbrowser.open = Mock(side_effect=[webbrowser.Error(), True, False])
    checkout.side_effect = ["https://checkout.stripe.com/c/pay/note-1"]
    await panel._do_topup_checkout("note-1")
    panel._open_billing_topup("https://example.net/pricing")
    panel._open_billing_topup("https://example.net/pricing")


def _saved_chats(app: ChatHost, panel: ChatPanel) -> None:
    panel.load_local_session("chat-1")
    app.ai_conversations_client.get = AsyncMock(side_effect=OSError("note-1"))
    panel.load_remote_conversation("chat-1")


def _no_cloud(app: ChatHost, panel: ChatPanel) -> None:
    app.ai_conversations_client = None
    panel.load_remote_conversation("chat-1")


def _resubscribe(_app: ChatHost, panel: ChatPanel) -> None:
    webbrowser.open = Mock(side_effect=webbrowser.Error())
    panel.query_one("#btn-pinned-resubscribe").press()


STEPS: dict[str, Step] = {
    "new": lambda _app, _panel: None,
    "messages": _messages,
    "no usable provider": _decision("", "PINNED_ERROR_NO_PROVIDER"),
    "resubscribe": _resubscribe,
    "paying twice": _decision("openai", "SHOW_PAYING_TWICE_BANNER"),
    "what the plan adds": _decision("openai", "SHOW_CAPABILITY_BANNER"),
    "no model": _set(_model=""),
    "recording": _set(_recording=True, _model="model-1"),
    "transcribing": _set(_transcribing=True),
    "speaking": _set(_speaking=True),
    **{f"conversation, {state}": _set(_conversation_state=state) for state in ("listening", "thinking", "speaking")},
    "faster model": _set(_last_soft_capped=True),
    "no tokens left": _set(_last_hard_capped=True),
    **{f"tools, {level}": _guard(level) for level in ("readonly", "standard", "dangerous")},
    "balance": _balance(display={"remaining": "$4.20"}, state="ok", approx_requests_remaining=1),
    "balance, team": _balance(
        display={"remaining": "$4.20", "member_limit": "$5.00", "member_spent": "$1.00"}, payer_type="team",
        state="degraded", approx_requests_remaining=20,
    ),
    "balance, blocked": _balance(display={"remaining": "$0.00"}, state="blocked"),
    "balance, unknown": _balance(),
    "quota": _quota,
    "no memory": _memory({}, []),
    "old memory": _memory({"os": {}}, ["app-1", "service-1"]),
    "team memory": _team_memory,
    "team memory without a name": _team_memory_without_a_name,
    "memory built": _build(has_any_success=True),
    "memory not built": _build(),
    "memory not built, reason": _build(overall_reason="note-1"),
    "memory fails": _build_fails,
    "no server": _no_server,
    "history": _history,
    "voice off": _voice_off,
    "no voice": _no_voice,
    "no microphone": _no_microphone,
    "no speech model": _no_model,
    "microphone in use": _voice(ChatPanel._toggle_recording, _conversation_active=True),
    "recording stopped elsewhere": _voice(ChatPanel._toggle_recording, _recording=True),
    "recording during a reply": _voice(ChatPanel._toggle_recording, _thinking=True),
    "recording fails": _recording_fails,
    "dictation too long": _dictation("", seconds=30),
    "dictation too long, no number": _dictation("note-1", thinking=True),
    "dictation fails": _dictation(OSError()),
    "speech fails": _speech_fails,
    "conversation during dictation": _voice(ChatPanel._toggle_conversation, _recording=True),
    "conversation starts": _start_conversation,
    "conversation fails": _conversation_fails,
    "conversation needs": _what_a_conversation_needs,
    "heard in a dialog": _heard_in_a_dialog,
    "heard during a reply": _voice(lambda panel: panel._handle_convo_transcript("note-1"), _thinking=True),
    "conversation error": lambda _app, panel: panel._handle_convo_error(""),
    "conversation idle": lambda _app, panel: panel._handle_convo_stopped("idle_timeout"),
    "conversation off": lambda _app, panel: panel._handle_convo_stopped("user"),
    "switch provider": _switch_provider(),
    "switch provider, none": _switch_provider(none=True),
    "switch provider, not ready": _switch_provider(missing=True),
    "provider chosen": _choose_provider,
    "first choice": _first_choice,
    "service unavailable": _unavailable(""),
    "service unavailable, local model": _unavailable("ollama"),
    "consent": _consent,
    "consent not answered": _no_consent_answer,
    "team memory is slow": _team_memory_is_slow,
    "tools": _tools,
    "failed turn": _failed_turn,
    "top-up": _top_up,
    "saved chats": _saved_chats,
    "no cloud chats": _no_cloud,
}


async def _collect() -> dict[str, object]:
    app = ChatHost()
    shown: dict[str, object] = {}
    async with app.run_test(size=(160, 50)) as pilot:
        for name, step in STEPS.items():
            app.start_over()
            page = ChatPage()
            await app.push_screen(page)
            await idle(app, pilot)
            waiting = step(app, page.query_one(ChatPanel))
            if inspect.isawaitable(waiting):
                await waiting
            await idle(app, pilot)
            dialog = {} if app.screen is page else shown_now(app)
            texts = page_texts(page)
            shown[name] = {**texts, "statics": texts["statics"] + app.notices}
            if dialog:
                shown[f"{name}, dialog"] = dialog
            while page in app.screen_stack:
                await app.pop_screen()
    return {"dialogs": shown, "values": VALUES, "service_words": SERVICE_WORDS, "warnings": warnings}


if __name__ == "__main__":
    # Nothing outside the test is reached.
    webbrowser.open = Mock(return_value=False)
    print(json.dumps(asyncio.run(_collect())))
