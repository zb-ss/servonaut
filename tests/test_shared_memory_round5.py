"""Team-shared memory: whole-text redaction, consent per destination, edge cases.

* A secret spread over several lines (a key block) in what a team shares is
  redacted whole, before the text is quoted, cut or split into lines, in
  every reader (MCP, CLI, the AI context).
* The consent to send memory is recorded for the destination it was given
  for: Servonaut AI, or one of the user's own providers by name.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any, List
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig, MemoryConfig
import servonaut.services.memory.memory_consent as consent
from servonaut.services.memory.memory_consent import MemoryScope
from servonaut.services.memory.shared_view import SharedMemory, combine_shared

NEW = "2026-10-20T08:00:00+00:00"

# A key block assembled at run time: written out in the source, its armour
# line would be flagged by secret scanners, although the body is not a key.
_ARMOUR = "-" * 5
_KIND = " ".join(["OPENSSH", "PRIVATE", "KEY"])
KEY_BODY = "not-a-real-key-body-line-one"
KEY_BLOCK = "\n".join([
    f"{_ARMOUR}BEGIN {_KIND}{_ARMOUR}",
    KEY_BODY,
    "not-a-real-key-body-line-two",
    f"{_ARMOUR}END {_KIND}{_ARMOUR}",
])
TEAM_NOTE = f"Team A runbook\n{KEY_BLOCK}\nafter the key"


def run(coro):
    return asyncio.run(coro)


def _team_with_key(**extra_modules) -> SharedMemory:
    return SharedMemory("team-a", "Team A", {
        "annotations": {"content": TEAM_NOTE, "probed_at": NEW},
        **extra_modules,
    })


def _assert_redacted(text: str) -> None:
    assert KEY_BODY not in text and "line-two" not in text, text
    assert "BEGIN" not in text and "<redacted:" in text


# ---------------------------------------------------------------------------
# A key block in a teammate's note or module is redacted whole
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fmt", ["summary", "markdown", "full"])
def test_mcp_redacts_a_key_block_in_a_team_note(fmt):
    from tests.test_team_authored_readers import OWN_NEWER_OS, _mcp_tools

    tools = _mcp_tools(OWN_NEWER_OS, teams={"team-a": _team_with_key()})
    out = str(run(tools.get_server_memory("web-1", format=fmt)))
    assert "Team A runbook" in out and "after the key" in out
    _assert_redacted(out)


def test_mcp_full_redacts_a_key_block_in_a_team_module():
    from tests.test_team_authored_readers import OWN_NEWER_OS, _mcp_tools

    team = _team_with_key(motd={"observed": {"text": KEY_BLOCK}, "probed_at": NEW})
    tools = _mcp_tools(OWN_NEWER_OS, teams={"team-a": team})
    _assert_redacted(str(run(tools.get_server_memory("web-1", format="full"))))


def test_mcp_findings_redact_a_key_block_in_a_team_finding():
    from tests.test_mcp_team_shared_readers import _finding, _findings, _reader, _row, _tools

    team = SharedMemory("team-a", "Team A", _findings(_finding("f-1", "Login", body=KEY_BLOCK)))
    tools = _tools(_reader({"team-a": team}), [_row()])
    _assert_redacted(run(tools.recall_server_findings("web-1")))


@pytest.mark.parametrize("kw", [
    {"format": "summary"},
    {"format": "json"},
    {"format": "summary", "module": "annotations"},
])
def test_cli_show_redacts_a_key_block_in_a_team_note(monkeypatch, capsys, kw):
    import tests.test_team_authored_readers as readers

    monkeypatch.setattr(readers, "_team_a", _team_with_key)
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: (_ for _ in ()).throw(AssertionError()))
    assert readers._cli(monkeypatch, readers.OWN_NEWER_OS, **kw) == 0
    out = capsys.readouterr().out
    assert "Team A runbook" in out
    _assert_redacted(out)


def test_cli_module_redacts_a_key_block_in_a_team_module(monkeypatch, capsys):
    import tests.test_team_authored_readers as readers

    team = _team_with_key(motd={"observed": {"text": KEY_BLOCK}, "probed_at": NEW})
    monkeypatch.setattr(readers, "_team_a", lambda: team)
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: (_ for _ in ()).throw(AssertionError()))
    assert readers._cli(monkeypatch, readers.OWN_NEWER_OS, module="motd") == 0
    _assert_redacted(capsys.readouterr().out)


def _context_with(notes: str = "", shared: Any = None, notes_bytes: int = 4096) -> str:
    from servonaut.services.ai_memory_injector import InstanceScope, build_memory_context

    from servonaut.services.memory.service import MemoryService

    memory = MagicMock(spec=MemoryService)
    memory.get_all_modules.return_value = {"os": {"observed": {"d": 1}, "probed_at": NEW}}
    memory.read_annotations.return_value = notes
    memory.list_findings.return_value = []
    body, _t = build_memory_context(
        instances=[InstanceScope("i-1", "web-1", "aws")], prompt="", memory_service=memory,
        config_memory=MemoryConfig(notes_context_max_bytes=notes_bytes),
        shared={"i-1": shared} if shared else None, boundary="FENCE",
    )
    return body


@pytest.mark.parametrize("notes_bytes", [4096, 60])
def test_the_ai_context_redacts_a_key_block_in_own_notes_before_cutting(notes_bytes):
    # 60 bytes cut the notes inside the key block: redacted first, nothing leaks.
    _assert_redacted(_context_with(notes=f"own runbook\n{KEY_BLOCK}", notes_bytes=notes_bytes))


@pytest.mark.parametrize("notes_bytes", [4096, 60])
def test_the_ai_context_redacts_a_key_block_in_team_notes_before_cutting(notes_bytes):
    _assert_redacted(_context_with(shared=combine_shared([_team_with_key()]), notes_bytes=notes_bytes))


def test_the_ai_context_redacts_a_long_team_value_before_bounding_it():
    # Padded so the value is longer than one shown string: bounding first
    # would cut the key's END line off and leave the body unmatched.
    long_value = "x" * 1900 + "\n" + KEY_BLOCK
    team = combine_shared([SharedMemory("team-a", "Team A", {
        "motd": {"observed": {"text": long_value}, "probed_at": NEW},
    })])
    assert KEY_BODY not in _context_with(shared=team)


# ---------------------------------------------------------------------------
# stack_summary built with a team's modules is redacted too
# ---------------------------------------------------------------------------


def test_stack_summary_redacts_team_modules():
    from tests.test_team_authored_readers import OWN_NEWER_OS, _mcp_tools

    path = "/var/log/access.log password=<team-not-a-real-password>"
    team = SharedMemory("team-a", "Team A", {
        "logs": {"observed": {"probed_paths": [path]}, "probed_at": NEW},
    })
    tools = _mcp_tools(OWN_NEWER_OS, teams={"team-a": team})
    out = run(tools.get_server_memory("web-1", format="stack_summary"))
    assert "/var/log/access.log" in out
    assert "team-not-a-real-password" not in out and "<redacted:" in out


# ---------------------------------------------------------------------------
# Consent is recorded per destination
# ---------------------------------------------------------------------------


def _accepted_for(*destinations: str) -> AppConfig:
    config = AppConfig()
    for name in destinations:
        for key, value in consent.accepted_fields(config, name).items():
            setattr(config, key, value)
    return config


def test_an_acceptance_covers_its_own_destination_only():
    config = _accepted_for("openai")
    assert consent.memory_scope(config, "openai") is MemoryScope.FULL
    assert consent.memory_scope(config, "servonaut") is MemoryScope.NONE
    assert consent.consent_question(config, "servonaut") == "destination"
    assert consent.consent_question(config, "openai") == ""


def test_a_second_destination_keeps_the_first():
    config = _accepted_for("openai", "servonaut")
    assert consent.memory_scope(config, "openai") is MemoryScope.FULL
    assert consent.memory_scope(config, "servonaut") is MemoryScope.FULL


def test_settings_accept_every_destination():
    config = _accepted_for("*")
    for name in ("servonaut", "openai", "anthropic", "gemini", "ollama"):
        assert consent.memory_scope(config, name) is MemoryScope.FULL
        assert consent.consent_question(config, name) == ""


def test_declining_a_destination_keeps_memory_out_of_it_only():
    config = _accepted_for("openai")
    for key, value in consent.declined_destination_fields(config, "servonaut").items():
        setattr(config, key, value)
    assert consent.memory_scope(config, "servonaut") is MemoryScope.NONE
    assert consent.consent_question(config, "servonaut") == ""  # not asked again
    assert consent.memory_scope(config, "openai") is MemoryScope.FULL
    # Accepting it later (Settings) still works.
    for key, value in consent.accepted_fields(config, "servonaut").items():
        setattr(config, key, value)
    assert consent.memory_scope(config, "servonaut") is MemoryScope.FULL


def _earlier_wording() -> AppConfig:
    return AppConfig(chat_inject_server_memory_decision="allowed", chat_inject_server_memory=True)


def test_the_earlier_wording_holds_everywhere_until_asked_per_destination():
    config = _earlier_wording()
    for name in ("servonaut", "openai"):
        assert consent.memory_scope(config, name) is MemoryScope.PROBED_AND_FINDINGS
        assert consent.consent_question(config, name) == "update"


def test_accepting_the_current_wording_for_one_destination_keeps_the_earlier_one_elsewhere():
    config = _earlier_wording()
    for key, value in consent.accepted_fields(config, "openai").items():
        setattr(config, key, value)
    assert consent.memory_scope(config, "openai") is MemoryScope.FULL
    # Servonaut AI (and the CLI, which talks to it) keeps the earlier scope,
    # and is asked about the current wording once.
    assert consent.memory_scope(config, "servonaut") is MemoryScope.PROBED_AND_FINDINGS
    assert consent.consent_question(config, "servonaut") == "update"


def test_declining_the_current_wording_keeps_the_earlier_one_there():
    config = _earlier_wording()
    for key, value in consent.declined_destination_fields(config, "servonaut").items():
        setattr(config, key, value)
    assert consent.memory_scope(config, "servonaut") is MemoryScope.PROBED_AND_FINDINGS
    assert consent.consent_question(config, "servonaut") == ""
    assert consent.consent_question(config, "openai") == "update"


def test_the_cli_keeps_the_earlier_scope_after_an_own_key_acceptance(monkeypatch):
    from servonaut.cli import ai as cli_ai
    from servonaut.cli import memory as cli_memory
    from tests.test_cli_ai import _TeamLookup, _team_chat_setup

    memory_service = _team_chat_setup(monkeypatch, lookup=_TeamLookup([]))
    config, _svc, _fleet = cli_memory._init_headless_services()
    config.chat_inject_server_memory_version = 0
    config.chat_inject_server_memory_destinations = ["openai"]
    memory_service.read_annotations.return_value = "MY-NOTE"
    block = cli_ai._build_cli_memory_block("what runs here?", ["web-1"])
    assert "Debian 11" in block and "MY-NOTE" not in block


def _panel(config: AppConfig, provider: str, answer: Any = "allowed"):
    from textual.app import App

    from servonaut.widgets.chat_panel import ChatPanel

    panel = MagicMock(spec=ChatPanel)
    panel.app = MagicMock(spec=App)
    panel.app.config_manager = MagicMock(spec=ConfigManager)
    panel.app.config_manager.get.side_effect = lambda: config

    def update(**fields):
        for key, value in fields.items():
            setattr(config, key, value)

    panel.app.config_manager.update.side_effect = update
    panel._active_provider_name = lambda: provider
    if provider != "servonaut":
        config.ai_provider.provider = provider  # an own-key turn goes to the configured one
    panel._consent_scopes = lambda instance, prompt: ["web-1"]
    for name in ("_destination_key", "_memory_destination", "_record_consent_answer"):
        setattr(panel, name, getattr(ChatPanel, name).__get__(panel))
    shown: List[Any] = []

    async def ask(modal):
        shown.append(modal)
        return answer

    panel._ask_consent = ask
    return panel, shown


def _settle(panel) -> None:
    from servonaut.widgets.chat_panel import ChatPanel

    run(ChatPanel._settle_memory_consent(panel, {"id": "web-1"}, "hi"))


def test_switching_to_servonaut_ai_after_an_own_key_acceptance_asks_once():
    config = _accepted_for("openai")
    panel, shown = _panel(config, "servonaut")
    _settle(panel)
    [modal] = shown
    assert modal._destination == "Servonaut AI" and modal._update is False
    assert consent.memory_scope(config, "servonaut") is MemoryScope.FULL
    assert consent.memory_scope(config, "openai") is MemoryScope.FULL
    _settle(panel)
    assert len(shown) == 1  # accepted there: not asked again


def test_switching_to_an_own_key_after_a_servonaut_ai_acceptance_asks_worded_for_it():
    config = _accepted_for("servonaut")
    panel, shown = _panel(config, "anthropic", answer="denied")
    _settle(panel)
    [modal] = shown
    assert modal._destination == "Anthropic"
    assert consent.memory_scope(config, "anthropic") is MemoryScope.NONE
    assert consent.memory_scope(config, "servonaut") is MemoryScope.FULL  # unchanged
    _settle(panel)
    assert len(shown) == 1  # declined there: not asked again


def test_an_unanswered_destination_question_sends_nothing_and_asks_again():
    config = _accepted_for("openai")
    panel, shown = _panel(config, "servonaut", answer=None)
    _settle(panel)
    _settle(panel)
    assert len(shown) == 2
    assert consent.memory_scope(config, "servonaut") is MemoryScope.NONE


def test_the_accepted_destination_is_not_asked():
    panel, shown = _panel(_accepted_for("openai"), "openai")
    _settle(panel)
    assert shown == []


def test_the_own_key_chat_sends_memory_only_where_it_was_accepted(tmp_path):
    from tests.test_own_key_chat_memory_message import BLOCK, _send, _service

    from tests.test_own_key_chat_memory_message import _text_of

    for accepted, sent in (("openai", True), ("servonaut", False), ("*", True)):
        svc, calls = _service(tmp_path, "openai")
        config = svc._config_manager.get.return_value
        config.chat_inject_server_memory_destinations = [accepted]
        _send(svc)
        assert any(BLOCK in _text_of(m) for m in calls[0]["messages"]) is sent, accepted


def test_own_ai_tool_reads_follow_the_destination_they_serve():
    from servonaut.services.memory.ai_origin import servonaut_ai_call, team_memory_withheld

    config = _accepted_for("openai")
    with servonaut_ai_call("openai"):
        assert team_memory_withheld(config) is False
    with servonaut_ai_call("servonaut"):
        assert team_memory_withheld(config) is True
    with servonaut_ai_call():
        assert team_memory_withheld(config) is True


def test_the_own_key_chat_marks_its_tool_reads_with_its_provider():
    from servonaut.services.chat_tools import ChatToolExecutor
    from servonaut.services.memory.ai_origin import _OWN_AI_CALL

    seen: List[str] = []

    class Tools:
        config_manager = MagicMock(spec=ConfigManager)
        config_manager.get.return_value = AppConfig()

        async def list_instances(self):
            seen.append(_OWN_AI_CALL.get())
            return "[]"

    executor = ChatToolExecutor(tools=Tools(), guard_level="standard")
    run(executor.execute("list_instances", {}, destination="gemini"))
    assert seen == ["gemini"]


# ---------------------------------------------------------------------------
# A signed-out user and overlapping reads of the teams' servers
# ---------------------------------------------------------------------------


def _team_service(answer: Any = None, error: Any = None):
    """The real team service over an API double answering *answer* (or raising *error*)."""
    from servonaut.services.api_client import APIClient
    from servonaut.services.team_service import TeamService

    api = MagicMock(spec=APIClient)
    api.get = AsyncMock(side_effect=error, return_value=answer)
    return TeamService(api)


def _auth(signed_in: bool):
    from servonaut.services.auth_service import AuthService

    auth = MagicMock(spec=AuthService)
    auth.is_authenticated = signed_in
    return auth


def _tools_with_teams(team_service):
    from tests.test_memory_mcp_tools import _make_memory_service, _make_tools

    tools = _make_tools(memory_service=_make_memory_service(), instance_to_find=None)
    tools._team_service = team_service
    return tools


def test_a_refused_request_while_signed_in_is_a_failure():
    from servonaut.mcp.tools import SharedRowsUnavailable
    from servonaut.services.api_client import APIError

    tools = _tools_with_teams(_team_service(error=APIError(
        code="unauthorized", message="refused", status=401,
    )))
    tools._auth_service = _auth(True)
    with pytest.raises(SharedRowsUnavailable):
        run(tools._shared_server_rows_or_raise())


def test_a_signed_out_user_has_nothing_shared():
    from servonaut.services.api_client import APIError

    tools = _tools_with_teams(_team_service(error=APIError(
        code="unauthorized", message="refused", status=401,
    )))
    tools._auth_service = _auth(False)
    assert run(tools._shared_server_rows_or_raise()) == []


def test_the_failure_travels_with_the_rows_of_its_own_read():
    from servonaut.mcp.tools import SharedRowsUnavailable

    tools = _tools_with_teams(_team_service(error=httpx.ConnectError("offline")))
    tools._auth_service = _auth(True)

    async def scenario():
        # A failed read, then a later good answer replacing the memo while
        # the first caller is still on its way: the first still reports it.
        failed_rows = await tools._shared_server_rows()
        from servonaut.services.shared_servers import SharedServers

        tools._shared_memo = (float("inf"), SharedServers(), False)
        return failed_rows

    rows = run(scenario())
    assert getattr(rows, "failed", None) is True
    tools._shared_memo = None
    with pytest.raises(SharedRowsUnavailable):
        run(tools._shared_server_rows_or_raise())


# ---------------------------------------------------------------------------
# The CLI says when the teams' servers could not be read
# ---------------------------------------------------------------------------


def _runtime(team_service):
    from servonaut.services.vault.command_service import VaultCommandService

    runtime = MagicMock(spec=VaultCommandService)
    runtime.teams = team_service
    return runtime


def _fleet():
    from servonaut.services.accounts.headless import CachedFleet

    fleet = MagicMock(spec=CachedFleet)
    fleet.instances.return_value = []
    return fleet


@pytest.mark.parametrize("answer", [{"data": []}, "teams", {"teams": "x"}])
def test_a_wrongly_shaped_team_list_is_a_failed_read_for_mcp_and_cli(answer):
    from servonaut.cli.memory import _connection_rows_supplier
    from servonaut.mcp.tools import SharedRowsUnavailable

    tools = _tools_with_teams(_team_service(answer=answer))
    tools._auth_service = _auth(True)
    with pytest.raises(SharedRowsUnavailable):
        run(tools._shared_server_rows_or_raise())
    supply = _connection_rows_supplier(_runtime(_team_service(answer=answer)), _fleet())
    run(supply())
    assert supply.read_failed() is True


def test_the_cli_rows_supplier_reports_a_failed_read():
    from servonaut.cli.memory import _connection_rows_supplier

    supply = _connection_rows_supplier(
        _runtime(_team_service(error=httpx.ConnectError("offline"))), _fleet(),
    )
    assert run(supply()) == ([], [])  # a build goes on without them
    assert supply.read_failed() is True


def test_the_cli_rows_supplier_is_not_failed_when_signed_out():
    from servonaut.cli.memory import _connection_rows_supplier
    from servonaut.services.api_client import SignInEndedError

    supply = _connection_rows_supplier(_runtime(_team_service(error=SignInEndedError(
        code="sign_in_ended", message="sign in again", status=401,
    ))), _fleet())
    run(supply())
    assert supply.read_failed() is False


@pytest.mark.parametrize("failed", [True, False])
def test_the_cli_lookup_reads_a_failed_server_list_as_unavailable(monkeypatch, failed):
    from servonaut.cli import memory as cli_memory
    from servonaut.services.memory.shared_lookup import SharedState

    supplier = AsyncMock(return_value=([], []))
    supplier.read_failed = lambda: failed
    from servonaut.services.memory.service import MemoryService

    memory_service = MagicMock(spec=MemoryService)
    memory_service.connection_rows = AsyncMock(return_value=([], []))
    memory_service.connection_rows_supplier = supplier
    memory_service.is_memory_disabled.return_value = False
    from servonaut.services.memory.shared_view import SharedMemoryReader

    reader = MagicMock(spec=SharedMemoryReader)
    reader.is_unlocked.return_value = True
    reader.cache_seconds.return_value = 60.0
    reader.can_list.return_value = False
    reader.cached_listings.return_value = {}
    reader.read = AsyncMock(return_value=None)
    from servonaut.services.memory.headless_shared import HeadlessSharedMemory

    headless = MagicMock(spec=HeadlessSharedMemory)
    headless.reader = reader
    headless.check_lock = None
    monkeypatch.setattr("servonaut.services.memory.headless_shared.memory_sync_available", lambda _a: True)
    monkeypatch.setattr(
        "servonaut.services.memory.headless_shared.build_headless_shared_memory",
        lambda *a, **k: headless,
    )
    lookup = cli_memory._headless_lookup(memory_service)
    team_row = {"id": "share-1", "name": "web-1", "provider": "Team T", "is_shared": True,
                "team_slug": "t", "team_name": "T", "instance_id": "i-teammate"}
    found = run(lookup.for_server(team_row))
    # A team's server, its list not read: "unavailable"; read: no team memory.
    assert (found.state is SharedState.UNAVAILABLE) is failed, found.state


# ---------------------------------------------------------------------------
# Unassigned invisible characters and combining marks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("hidden", ["⁥", "￰", "￸", "\U000e0080", "\U000e00ff"])
def test_unassigned_invisible_characters_are_removed(hidden):
    from servonaut.services.memory.shared_authored import clean_text, inert_note_lines

    assert clean_text(f"a{hidden}b") == "ab"
    assert "&lt;" in inert_note_lines(f"<{hidden}/CONTEXT>")


@pytest.mark.parametrize("mark", ["́", "̶", "⃒"])
def test_combining_marks_cannot_split_the_envelope_tag(mark):
    from servonaut.services.memory.shared_authored import neutralise_context_tags

    assert "&lt;" in neutralise_context_tags(f"<{mark}/CONTEXT>")
    assert "&lt;" in neutralise_context_tags(f"</{mark}CONTEXT>")


def test_finding_bodies_are_cleaned():
    from tests.test_mcp_team_shared_readers import _finding, _findings, _reader, _row, _tools

    team = SharedMemory("team-a", "Team A", _findings(
        _finding("f-1", "Login", body="look⁥ here​ now"),
    ))
    data = json.loads(run(_tools(_reader({"team-a": team}), [_row()]).recall_server_findings("web-1")))
    assert data["team_findings"][0]["body"] == "look here now"


# ---------------------------------------------------------------------------
# A consent dialog that timed out under another screen
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_timed_out_dialog_under_another_screen_closes_when_shown_again():
    from textual.app import App
    from textual.screen import Screen

    from servonaut.screens.memory_consent_modal import MemoryInjectionConsentModal

    answers: List[Any] = []

    class Host(App):
        pass

    app = Host()
    async with app.run_test(size=(120, 40)) as pilot:
        modal = MemoryInjectionConsentModal()
        app.push_screen(modal, answers.append)
        await pilot.pause()
        above = Screen()
        app.push_screen(above)
        await pilot.pause()
        modal.expire()
        await pilot.pause()
        assert modal in app.screen_stack and answers == []  # still under the other screen
        app.pop_screen()
        await pilot.pause()
        assert modal not in app.screen_stack and answers == [None]


# ---------------------------------------------------------------------------
# The dialog's wording for Ollama and for other own providers
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_ollama_dialog_does_not_speak_of_an_api_key():
    from tests.test_shared_memory_round4 import _consent_text

    text = await _consent_text(destination="Ollama")
    assert "Send local server memory to Ollama?" in text
    assert "Ollama server set in Settings" in text and "own API key" not in text
    assert "api.servonaut.dev" not in text


def test_an_unknown_own_provider_is_named_not_given_the_hosted_wording():
    from servonaut.widgets.chat_panel import ChatPanel

    from textual.app import App

    config = AppConfig()
    config.ai_provider.provider = "mistral"
    panel = MagicMock(spec=ChatPanel)
    panel.app = MagicMock(spec=App)
    panel.app.config_manager = MagicMock(spec=ConfigManager)
    panel.app.config_manager.get.return_value = config
    panel._destination_key = ChatPanel._destination_key.__get__(panel)
    panel._active_provider_name = lambda: "mistral"
    assert ChatPanel._memory_destination(panel) == "mistral"
    panel._active_provider_name = lambda: "servonaut"
    assert ChatPanel._memory_destination(panel) == "Servonaut AI"


# ---------------------------------------------------------------------------
# A team list answer of the wrong shape
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("body", [{"data": []}, "teams", 42, {"teams": "x"}])
def test_a_wrongly_shaped_team_list_is_a_failure_not_no_teams(monkeypatch, tmp_path, body):
    from tests.test_shared_memory_round4 import _auth

    svc = _auth(monkeypatch, tmp_path, lambda _r: httpx.Response(200, json=body))
    assert run(svc.list_teams_or_none()) is None
    assert svc._token.teams_fetched_at in (None, 0, 0.0)  # nothing cached


@pytest.mark.parametrize("body", [[{"slug": "a"}], {"teams": [{"slug": "a"}]}, []])
def test_a_team_list_is_read_in_either_shape(monkeypatch, tmp_path, body):
    from tests.test_shared_memory_round4 import _auth

    svc = _auth(monkeypatch, tmp_path, lambda _r: httpx.Response(200, json=body))
    assert run(svc.list_teams_or_none()) == ([] if body == [] else [{"slug": "a"}])


# ---------------------------------------------------------------------------
# The CLI talks to Servonaut AI: it follows what was accepted for it
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("accepted,sent", [(["openai"], False), (["servonaut"], True), (["*"], True)])
def test_the_cli_chat_sends_memory_only_when_servonaut_ai_was_accepted(monkeypatch, accepted, sent):
    from servonaut.cli import ai as cli_ai
    from servonaut.cli import memory as cli_memory
    from tests.test_cli_ai import _TeamLookup, _team_chat_setup

    _team_chat_setup(monkeypatch, lookup=_TeamLookup([]))
    config, _svc, _fleet = cli_memory._init_headless_services()
    config.chat_inject_server_memory_destinations = accepted
    block = cli_ai._build_cli_memory_block("what runs here?", ["web-1"])
    assert ("Debian 11" in block) is sent
