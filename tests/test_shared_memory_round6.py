"""Team-shared memory: finding bodies redacted before they are cut, a way back
after declining memory for one destination, and the shared names of where
chats send memory.
"""
from __future__ import annotations

import asyncio
from unittest.mock import MagicMock

import pytest

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig, MemoryConfig
from servonaut.services.memory.shared_view import SharedMemory, combine_shared

NEW = "2026-10-20T08:00:00+00:00"

# A long key block assembled at run time: written out in the source, its
# armour line would be flagged by secret scanners, although the body is not
# a key. About 1 kB of text comes first, so a body cut at its cap (4,000
# characters) ends inside the key, before the END line.
_ARMOUR = "-" * 5
_KIND = " ".join(["RSA", "PRIVATE", "KEY"])
KEY_LINE = "not-a-real-key-" + "q" * 49
KEY_BLOCK = "\n".join([
    f"{_ARMOUR}BEGIN {_KIND}{_ARMOUR}",
    *[KEY_LINE] * 60,
    f"{_ARMOUR}END {_KIND}{_ARMOUR}",
])
BODY = "Seen while checking the backups. " * 32 + "\n" + KEY_BLOCK


def run(coro):
    return asyncio.run(coro)


def _team() -> SharedMemory:
    return SharedMemory("team-a", "Team A", {
        "findings": {"findings": [{
            "id": "f-key", "title": "Backup key", "body": BODY, "confidence": 0.9,
            "tags": ["backup"], "source": "agent", "created_at": "2026-10-01T00:00:00+00:00",
        }], "probed_at": NEW},
    })


def _no_key(text: str) -> None:
    assert len(BODY) > 4000 and "Seen while checking" in text
    assert "not-a-real-key-" not in text, text[:400]


# ---------------------------------------------------------------------------
# Team finding bodies are redacted before any cut
# ---------------------------------------------------------------------------


def test_mcp_full_redacts_a_long_key_in_a_team_finding():
    from tests.test_team_authored_readers import OWN_NEWER_OS, _mcp_tools

    tools = _mcp_tools(OWN_NEWER_OS, teams={"team-a": _team()})
    _no_key(str(run(tools.get_server_memory("web-1", format="full"))))


def test_recall_redacts_a_long_key_in_a_team_finding():
    from tests.test_mcp_team_shared_readers import _reader, _row, _tools

    tools = _tools(_reader({"team-a": _team()}), [_row()])
    _no_key(run(tools.recall_server_findings("web-1")))


@pytest.mark.parametrize("kw", [{"format": "json"}, {"format": "summary", "module": "findings"}])
def test_cli_redacts_a_long_key_in_a_team_finding(monkeypatch, capsys, kw):
    import tests.test_team_authored_readers as readers

    monkeypatch.setattr(readers, "_team_a", _team)
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: (_ for _ in ()).throw(AssertionError()))
    assert readers._cli(monkeypatch, readers.OWN_NEWER_OS, **kw) == 0
    _no_key(capsys.readouterr().out)


def test_the_ai_context_redacts_a_long_key_in_a_team_finding():
    from servonaut.services.ai_memory_injector import InstanceScope, build_memory_context
    from servonaut.services.memory.service import MemoryService

    memory = MagicMock(spec=MemoryService)
    memory.get_all_modules.return_value = {"os": {"observed": {"d": 1}, "probed_at": NEW}}
    memory.read_annotations.return_value = ""
    memory.list_findings.return_value = []
    body, _t = build_memory_context(
        instances=[InstanceScope("i-1", "web-1", "aws")], prompt="backup", memory_service=memory,
        config_memory=MemoryConfig(), shared={"i-1": combine_shared([_team()])}, boundary="FENCE",
    )
    assert "not-a-real-key-" not in body


def test_a_finding_is_cut_after_redaction():
    from servonaut.services.memory.shared_authored import BODY_CAP, model_finding

    raw = _team().modules["findings"]["findings"][0]
    assert "not-a-real-key-" in model_finding(raw, "Team A")["body"]  # not asked to redact
    shown = model_finding(raw, "Team A", scrub=True)
    assert "not-a-real-key-" not in shown["body"] and "<redacted:" in shown["body"]
    assert len(shown["body"]) <= BODY_CAP


# ---------------------------------------------------------------------------
# After declining memory for one destination, Settings offers the way back
# ---------------------------------------------------------------------------


def _declined_servonaut() -> AppConfig:
    """Accepted for OpenAI, declined for Servonaut AI (no earlier wording)."""
    from servonaut.services.memory import memory_consent as consent

    config = AppConfig()
    for fields in (consent.accepted_fields(config, "openai"),
                   consent.declined_destination_fields(config, "servonaut")):
        for key, value in fields.items():
            setattr(config, key, value)
    return config


def test_the_decline_toast_names_the_settings_action():
    from textual.app import App

    from servonaut.services.memory import memory_consent as consent
    from servonaut.widgets.chat_panel import ChatPanel

    config = AppConfig()
    for key, value in consent.accepted_fields(config, "openai").items():
        setattr(config, key, value)
    panel = MagicMock(spec=ChatPanel)
    panel.app = MagicMock(spec=App)
    panel.app.config_manager = MagicMock(spec=ConfigManager)
    panel.app.config_manager.get.return_value = config
    panel._memory_destination = lambda: "Servonaut AI"
    ChatPanel._record_consent_answer(panel, "denied", "destination", "servonaut")
    toast = panel.app.notify.call_args.args[0]
    assert "\"Include notes and teammates' memory\" in Settings → AI chat" in toast


@pytest.mark.asyncio
async def test_settings_offer_include_after_a_destination_was_declined(tmp_path):
    from textual.widgets import Button, Static

    from servonaut.screens.settings.panels.ai_chat import AiChatPanel
    from servonaut.services.memory.memory_consent import MemoryScope, memory_scope
    from tests.test_settings_panels_roundtrip import _PanelHost, _reload, _temp_config_manager

    app = _PanelHost(AiChatPanel, _temp_config_manager(tmp_path, _declined_servonaut()))
    async with app.run_test(size=(160, 80)) as pilot:
        await pilot.pause()
        panel = app.panel
        assert panel.query_one("#ai_chat_memory_scope_row").display is True
        note = str(panel.query_one("#ai_chat_memory_scope_note", Static).render())
        assert "Chats with OpenAI include" in note and "no server memory" in note
        button = panel.query_one("#btn_ai_chat_include_team_memory", Button)
        # The toast names this button.
        assert str(button.label) == "Include notes and teammates' memory"
        button.scroll_visible(animate=False)
        await pilot.pause()
        button.press()
        await pilot.pause()
        panel.persist()
        await pilot.pause()
        assert panel.query_one("#ai_chat_memory_scope_row").display is False
    saved = _reload(tmp_path)
    assert memory_scope(saved, "servonaut") is MemoryScope.FULL
    assert saved.chat_inject_server_memory_declined_destinations == []


@pytest.mark.asyncio
async def test_settings_name_the_earlier_wording_where_it_still_holds(tmp_path):
    from textual.widgets import Static

    from servonaut.screens.settings.panels.ai_chat import AiChatPanel
    from servonaut.services.memory import memory_consent as consent
    from tests.test_settings_panels_roundtrip import _PanelHost, _temp_config_manager

    config = AppConfig(chat_inject_server_memory_decision="allowed", chat_inject_server_memory=True)
    for key, value in consent.accepted_fields(config, "anthropic").items():
        setattr(config, key, value)
    app = _PanelHost(AiChatPanel, _temp_config_manager(tmp_path, config))
    async with app.run_test(size=(160, 80)) as pilot:
        await pilot.pause()
        note = str(app.panel.query_one("#ai_chat_memory_scope_note", Static).render())
        assert "Chats with Anthropic include" in note and "earlier consent wording" in note


# ---------------------------------------------------------------------------
# Combining marks by category
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mark", ["҉", "҃", "ً", "゙", "\U0001d167"])
def test_any_combining_mark_cannot_split_a_tag_or_a_marker(mark):
    from servonaut.services.ai_memory_injector import _MARKER_WORDS_RE
    from servonaut.services.chat_service import _MEMORY_MARKER_RE
    from servonaut.services.memory.shared_authored import neutralise_context_tags

    assert "&lt;" in neutralise_context_tags(f"<{mark}/CONTEXT>")
    assert _MARKER_WORDS_RE.search(f"TEAM{mark} SHARED{mark} DATA")
    assert _MEMORY_MARKER_RE.search(f"SERVONAUT{mark} SERVER{mark} MEMORY")


# ---------------------------------------------------------------------------
# The Ollama dialog points at the AI provider settings
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_ollama_dialog_names_the_ai_provider_settings():
    from tests.test_shared_memory_round4 import _consent_text

    text = await _consent_text(destination="Ollama")
    assert "Ollama server set in Settings → AI provider" in text


# ---------------------------------------------------------------------------
# The dialog and the consent check name the same destination
# ---------------------------------------------------------------------------


def _panel_for(active: str, configured: str):
    from textual.app import App

    from servonaut.widgets.chat_panel import ChatPanel

    config = AppConfig()
    config.ai_provider.provider = configured
    panel = MagicMock(spec=ChatPanel)
    panel.app = MagicMock(spec=App)
    panel.app.config_manager = MagicMock(spec=ConfigManager)
    panel.app.config_manager.get.return_value = config
    panel._active_provider_name = lambda: active
    panel._destination_key = ChatPanel._destination_key.__get__(panel)
    return panel, config


@pytest.mark.parametrize("active,configured,expected", [
    ("anthropic", "openai", "openai"),     # a session choice; the request uses the config
    ("openai", "openai", "openai"),
    ("servonaut", "openai", "servonaut"),
])
def test_the_dialog_and_the_check_read_the_same_destination(active, configured, expected):
    from servonaut.services.memory.memory_consent import own_key_destination
    from servonaut.widgets.chat_panel import ChatPanel

    panel, config = _panel_for(active, configured)
    assert ChatPanel._destination_key(panel) == expected
    if expected != "servonaut":
        # What the own-key chat service checks (and where the request goes).
        assert own_key_destination(config) == expected
    from servonaut.services.memory.memory_consent import destination_label

    assert ChatPanel._memory_destination(panel) == destination_label(expected)


def test_the_own_key_chat_checks_the_configured_destination(tmp_path):
    from servonaut.services.memory import memory_consent as consent
    from tests.test_own_key_chat_memory_message import BLOCK, _send, _service, _text_of

    svc, calls = _service(tmp_path, "openai")
    config = svc._config_manager.get.return_value
    config.chat_inject_server_memory_destinations = ["anthropic"]
    _send(svc)
    assert not any(BLOCK in _text_of(m) for m in calls[0]["messages"])
    assert consent.own_key_destination(config) == "openai"
