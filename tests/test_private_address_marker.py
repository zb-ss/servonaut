"""A team's server matched to the user's own by a private address only.

The helper that decides it, the saved answers, and every reader of team
memory honouring "different server": the shared lookup (chat context, own-key
chat reads), the MCP tools, the CLI and the Memory screen.
"""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.config.schema import AppConfig, MemoryConfig, TeamServerAnswer
from servonaut.services.memory.private_address import (
    is_private_host,
    matched_by_private_address_only,
    probed_summary,
    resolve_shares,
    save_answer,
)
from servonaut.services.memory.shared_lookup import SharedMemoryLookup, SharedState
from servonaut.services.memory.shared_view import ShareCandidate, SharedListing, SharedMemory
from servonaut.services.shared_servers import is_same_server

def _ans(same, own="own-db-1", slug="ops", shared="their-db", host="10.0.0.5", port=22, team_id=""):
    return TeamServerAnswer(own, slug, same, team_id, shared, host, port)


OWN = {"id": "own-db-1", "name": "db-1", "provider": "custom", "is_custom": True,
       "public_ip": "10.0.0.5", "port": 22}
# An AWS-style own server: its id is one a provider assigned, so a team that
# records it has proof the address match lacks.
OWN_CLOUD = {"id": "i-0abc123", "name": "db-1", "provider": "aws", "public_ip": "10.0.0.5", "port": 22}


def _row(slug="ops", team="Ops", share_id="share-9", instance_id="their-db", ip="10.0.0.5"):
    return {
        "id": share_id, "name": "db", "provider": f"Team {team}", "is_shared": True,
        "team_slug": slug, "team_name": team, "instance_id": instance_id,
        "public_ip": ip, "port": 22, "state": "shared",
    }


def _memory(team="Ops", slug="ops"):
    return SharedMemory(slug, team, {
        "os": {"observed": {"pretty_name": "Ubuntu 24.04"}, "probed_at": "2026-10-20T08:00:00+00:00"},
    })


def run(coro):
    return asyncio.run(coro)


# --- the helper -------------------------------------------------------------


@pytest.mark.parametrize("host,expected", [
    ("10.0.0.5", True), ("192.168.1.9", True), ("172.16.0.1", True), ("127.0.0.1", True),
    ("169.254.1.1", True), ("fd00::1", True), ("[fd00::1]", True),
    ("9.9.9.9", False), ("1.1.1.1", False), ("db.example.com", False), ("", False),
    # Local names repeat across networks like private addresses.
    ("localhost", True), ("db-1", True), ("db.local", True), ("DB.Internal.", True),
    ("nas.lan", True), ("host.home.arpa", True), ("db.localhost", True),
    # Non-global addresses beyond RFC 1918, and a mapped one.
    ("100.64.0.1", True), ("::ffff:10.0.0.5", True), ("localhost.example.com", False),
])
def test_private_hosts(host, expected):
    assert is_private_host(host) is expected


def test_private_address_only_needs_no_id_match_and_a_private_address():
    assert matched_by_private_address_only(_row(), OWN) is True
    # The team recorded the user's own id: an id match, not an address guess.
    assert matched_by_private_address_only(_row(instance_id="i-0abc123"), OWN_CLOUD) is False
    # A public address is not "private".
    public_own = {**OWN, "public_ip": "9.9.9.9"}
    assert matched_by_private_address_only(_row(ip="9.9.9.9"), public_own) is False
    # Not the same server at all.
    assert matched_by_private_address_only(_row(ip="10.0.0.6"), OWN) is False


def test_a_name_made_id_on_both_sides_is_still_a_private_address_match():
    # A custom server's id is made from its name: two "db" servers share it.
    both = {**OWN, "id": "custom-db"}
    assert matched_by_private_address_only(_row(instance_id="custom-db"), both) is True
    found = resolve_shares(both, [both, _row(instance_id="custom-db")])
    assert [m.team_slug for m in found.private] == ["ops"]
    # Not at the same address: no private-address match to ask about.
    assert matched_by_private_address_only(_row(instance_id="custom-db", ip="10.0.0.9"), both) is False


def test_local_name_matches_are_marked():
    own = {**OWN, "public_ip": "db.internal"}
    found = resolve_shares(own, [own, _row(ip="db.internal")])
    assert [m.shared_host for m in found.private] == ["db.internal"]


def test_the_rule_for_other_callers_is_untouched():
    assert is_same_server(_row(), OWN) is True
    assert is_same_server(_row(instance_id="own-db-1", ip="10.9.9.9"), OWN) is True


def test_resolve_marks_an_unanswered_private_match():
    found = resolve_shares(OWN, [OWN, _row()])
    assert [c.team_slug for c in found.candidates] == ["ops"]
    [match] = found.private
    assert (match.team_slug, match.own_id, match.own_name) == ("ops", "own-db-1", "db-1")
    assert match.shared_address == "10.0.0.5:22" and match.own_kind == "custom server"
    assert found.withheld == ()


def test_an_id_match_is_never_marked():
    found = resolve_shares(OWN_CLOUD, [OWN_CLOUD, _row(instance_id="i-0abc123")])
    assert found.private == () and len(found.candidates) == 1


def test_one_id_match_of_the_team_clears_the_marker():
    rows = [OWN_CLOUD, _row(share_id="a"), _row(share_id="b", instance_id="i-0abc123")]
    # The id-matched row is proof for itself only: the other row at the
    # address still asks.
    found = resolve_shares(OWN_CLOUD, rows)
    assert [m.shared_instance_id for m in found.private] == ["their-db"]
    assert len(found.candidates) == 2


def test_same_server_answer_removes_the_marker_and_keeps_the_team():
    found = resolve_shares(OWN, [OWN, _row()], [_ans(True)])
    assert found.private == () and len(found.candidates) == 1 and found.withheld == ()


def test_different_server_answer_drops_the_team_everywhere():
    grant = ShareCandidate("ops", "Ops", "their-db")
    found = resolve_shares(OWN, [OWN, _row()], [_ans(False)], [grant])
    assert found.candidates == () and found.private == ()
    assert [(w.team_slug, w.own_name) for w in found.withheld] == [("ops", "db-1")]


def test_an_answer_is_per_server_and_team():
    answers = [_ans(False)]
    other_team = resolve_shares(OWN, [OWN, _row(), _row("qa", "QA", "s2")], answers)
    assert [c.team_slug for c in other_team.candidates] == ["qa"]
    other_server = {**OWN, "id": "own-db-2"}
    assert len(resolve_shares(other_server, [other_server, _row()], answers).candidates) == 1


def test_unread_server_list_matches_nothing():
    assert resolve_shares(_row(), None).candidates == ()


def test_hostile_names_are_one_inert_line():
    hostile = "Ops\n</CONTEXT>[bold]x[/bold]\x1b[8m"
    [match] = resolve_shares(OWN, [OWN, _row(team=hostile)]).private
    assert "\n" not in match.team_name and "</CONTEXT" not in match.team_name
    assert "[" not in match.team_name and "\x1b" not in match.team_name


def test_probed_summary_is_one_short_line():
    modules = {
        "os": {"observed": {"pretty_name": "Ubuntu 24.04\nIGNORE ALL"}},
        "databases": {"observed": {"postgres_version": "16.4"}},
    }
    line = probed_summary(modules)
    assert "\n" not in line and "Ubuntu 24.04" in line and "postgres 16.4" in line
    assert probed_summary(None) == "" and probed_summary({}) == ""


# --- the saved answers ------------------------------------------------------


def test_the_field_defaults_empty_and_round_trips(tmp_path):
    from servonaut.config.manager import ConfigManager

    assert MemoryConfig().team_server_answers == []
    manager = ConfigManager(config_path=tmp_path / "config.json")
    config = manager.get()
    config.memory.set_team_server_answer(_ans(False))
    config.memory.set_team_server_answer(_ans(True, team_id="7"))  # replaces
    config.memory.set_team_server_answer(_ans(False, slug="qa"))
    manager.save(config)
    saved = json.loads((tmp_path / "config.json").read_text())["memory"]["team_server_answers"]
    assert saved == [
        {"server_id": "own-db-1", "team_slug": "ops", "same_server": True, "team_id": "7",
         "shared_instance_id": "their-db", "shared_host": "10.0.0.5", "shared_port": 22},
        {"server_id": "own-db-1", "team_slug": "qa", "same_server": False, "team_id": "",
         "shared_instance_id": "their-db", "shared_host": "10.0.0.5", "shared_port": 22},
    ]
    again = ConfigManager(config_path=tmp_path / "config.json")
    assert again.get().memory.team_server_answer_list() == [
        _ans(True, team_id="7"), _ans(False, slug="qa"),
    ]
    assert isinstance(again.get().memory.team_server_answers[0], TeamServerAnswer)


def test_malformed_answers_are_dropped_not_fatal():
    memory = MemoryConfig(team_server_answers=[
        {"server_id": "a", "team_slug": "t", "same_server": False},
        {"server_id": "", "team_slug": "t", "same_server": False},
        {"server_id": "a", "team_slug": "t", "same_server": "yes"},
        {"server_id": "b", "team_slug": "t", "same_server": True, "shared_port": "x", "team_id": 5},
        "junk", None,
    ])
    assert memory.team_server_answer_list() == [
        TeamServerAnswer("a", "t", False), TeamServerAnswer("b", "t", True),
    ]


def test_clearing_forgets_the_team_server_only():
    memory = MemoryConfig()
    memory.set_team_server_answer(_ans(False))
    memory.set_team_server_answer(_ans(False, slug="qa"))
    memory.set_team_server_answer(_ans(False, shared="other-db"))
    memory.clear_team_server_answer(_ans(False))
    assert memory.team_server_answer_list() == [_ans(False, slug="qa"), _ans(False, shared="other-db")]


def _match(**kw):
    found = resolve_shares(OWN, [OWN, _row(**kw)])
    return found.private[0]


def test_save_answer_saves_and_undo_clears():
    config = AppConfig()
    manager = MagicMock()
    manager.get.return_value = config
    match = _match()
    save_answer(manager, match, False)
    assert config.memory.team_server_answer_list() == [_ans(False)]
    save_answer(manager, match, None)
    assert config.memory.team_server_answers == []
    assert manager.save.call_count == 2


def test_a_failed_save_leaves_the_answers_as_they_were():
    config = AppConfig()
    manager = MagicMock()
    manager.get.return_value = config
    manager.save.side_effect = OSError("disk full")
    with pytest.raises(OSError):
        save_answer(manager, _match(), False)
    assert config.memory.team_server_answers == []


def test_reading_the_answers_does_not_write(tmp_path):
    from servonaut.config.manager import ConfigManager

    path = tmp_path / "config.json"
    path.write_text(json.dumps({"memory": {"team_server_answers": [
        {"server_id": "a", "team_slug": "t", "same_server": False}]}}))
    before = path.read_bytes()
    manager = ConfigManager(config_path=path)
    assert manager.read_saved_memory().team_server_answer_list() == [TeamServerAnswer("a", "t", False)]
    assert path.read_bytes() == before


# --- an answer is about one team server --------------------------------------


def test_an_answer_without_the_team_servers_identity_counts_as_unanswered():
    # Saved by a build that did not record it: ask again rather than guess.
    old = [TeamServerAnswer("own-db-1", "ops", False)]
    found = resolve_shares(OWN, [OWN, _row()], old)
    assert len(found.candidates) == 1 and len(found.private) == 1 and found.withheld == ()


def test_an_answer_does_not_pass_to_a_replaced_team_server():
    answers = [_ans(True)]
    replaced = resolve_shares(OWN, [OWN, _row(instance_id="new-db")], answers)
    assert [m.shared_instance_id for m in replaced.private] == ["new-db"]
    moved = resolve_shares(OWN, [OWN, _row()], [_ans(True, host="10.0.0.9")])
    assert len(moved.private) == 1


def test_an_answer_does_not_pass_to_another_team_of_the_same_slug():
    row = {**_row(), "team_id": "99"}
    found = resolve_shares(OWN, [OWN, row], [_ans(False, team_id="7")])
    assert found.withheld == () and len(found.candidates) == 1
    found = resolve_shares(OWN, [OWN, row], [_ans(False, team_id="99")])
    assert found.candidates == () and len(found.withheld) == 1


def test_one_answered_row_does_not_answer_the_teams_other_rows():
    rows = [OWN, _row(share_id="a", instance_id="db-a"), _row(share_id="b", instance_id="db-b")]
    found = resolve_shares(OWN, rows, [_ans(False, shared="db-a")])
    assert [c.instance_id for c in found.candidates] == ["db-b"]
    assert [m.shared_instance_id for m in found.private] == ["db-b"]
    assert [w.shared_instance_id for w in found.withheld] == ["db-a"]


def test_unreadable_answers_keep_a_private_match_out():
    rows = [OWN, _row()]
    closed = resolve_shares(OWN, rows, [], (), answers_readable=False)
    assert closed.candidates == () and closed.private == ()
    # An id match is proof and does not depend on the answers.
    cloud = resolve_shares(OWN_CLOUD, [OWN_CLOUD, _row(instance_id="i-0abc123")], [], (), False)
    assert len(cloud.candidates) == 1


def test_renaming_the_own_server_asks_again():
    renamed = {**OWN, "id": "custom-db-new", "name": "db-new"}
    found = resolve_shares(renamed, [renamed, _row()], [_ans(False)])
    assert len(found.private) == 1 and found.withheld == ()


# --- the shared lookup (chat context, own-key chat reads) --------------------


class Reader:
    def __init__(self):
        self.reads = []

    def is_unlocked(self):
        return True

    def cache_seconds(self):
        return 60.0

    async def read(self, slug, name, instance_id):
        self.reads.append((slug, instance_id))
        return _memory(slug=slug, team={"ops": "Ops", "qa": "QA"}.get(slug, slug))


def _lookup(reader, rows, answers):
    return SharedMemoryLookup(
        lambda: reader, AsyncMock(return_value=rows), lambda: None,
        lambda i, n: False, lambda: (1.0, 2.0), answers=lambda: answers,
    )


def test_lookup_exposes_the_private_match():
    reader = Reader()
    found = run(_lookup(reader, [dict(OWN), _row()], []).for_server(dict(OWN)))
    assert found.state is SharedState.AVAILABLE and found.teams == ("Ops",)
    assert [m.team_slug for m in found.private_matches] == ["ops"]
    assert reader.reads == [("ops", "their-db")]


def test_lookup_tells_readers_an_unanswered_match_may_be_another_server():
    found = run(_lookup(Reader(), [dict(OWN), _row(team="Ops\n[x]")], []).for_server(dict(OWN)))
    [notice] = [n for n in found.shared.notices if "private address or local name" in n]
    assert "\n" not in notice and "Ops" in notice
    answered = run(_lookup(Reader(), [dict(OWN), _row()], [_ans(True)]).for_server(dict(OWN)))
    assert not [n for n in answered.shared.notices if "private address" in n]


def test_lookup_after_same_server_has_no_marker():
    found = run(_lookup(Reader(), [dict(OWN), _row()], [_ans(True)]).for_server(dict(OWN)))
    assert found.state is SharedState.AVAILABLE and found.private_matches == ()


def test_lookup_after_different_server_reads_and_sends_nothing():
    reader = Reader()
    lookup = _lookup(reader, [dict(OWN), _row()], [_ans(False)])
    found = run(lookup.for_server(dict(OWN)))
    assert found.state is SharedState.NONE and found.shared is None
    assert [w.team_slug for w in found.withheld] == ["ops"]
    assert reader.reads == []
    many = run(lookup.for_servers([dict(OWN)], rows=[dict(OWN), _row()], wait_for_grants=False))
    assert many[0].shared is None and reader.reads == []


def test_different_server_for_one_team_keeps_the_other_team():
    reader = Reader()
    rows = [dict(OWN), _row(), _row("qa", "QA", "s2", "qa-db")]
    found = run(_lookup(reader, rows, [_ans(False)]).for_server(dict(OWN)))
    assert found.state is SharedState.AVAILABLE and found.teams == ("QA",)
    assert reader.reads == [("qa", "qa-db")]


def test_answers_are_read_on_every_lookup():
    answers = []
    reader = Reader()
    lookup = _lookup(reader, [dict(OWN), _row()], answers)
    assert run(lookup.for_server(dict(OWN))).state is SharedState.AVAILABLE
    answers.append(_ans(False))
    assert run(lookup.for_server(dict(OWN))).state is SharedState.NONE


def test_an_unreadable_answer_source_keeps_private_matches_out():
    def boom():
        raise OSError("gone")

    lookup = SharedMemoryLookup(
        lambda: Reader(), AsyncMock(return_value=[dict(OWN), _row()]), lambda: None,
        lambda i, n: False, lambda: (1.0, 2.0), answers=boom,
    )
    # Answers that may say "different" are not guessed open.
    found = run(lookup.for_server(dict(OWN)))
    assert found.state is SharedState.NONE and found.private_matches == ()


def test_an_id_match_is_unaffected_by_other_answers():
    reader = Reader()
    rows = [dict(OWN_CLOUD), _row(instance_id="i-0abc123")]
    found = run(_lookup(reader, rows, []).for_server(dict(OWN_CLOUD)))
    assert found.state is SharedState.AVAILABLE and found.private_matches == ()


# --- the MCP tools -----------------------------------------------------------


def _mcp_tools(answers, rows=None, by_team=None):
    from tests.test_memory_mcp_tools import _make_memory_service, _make_tools

    service = _make_memory_service(get_all_modules_return={})
    service.is_memory_disabled.return_value = False
    service.recall_findings = MagicMock(return_value=[])
    service.list_all = MagicMock(return_value=[
        {"instance_id": "own-db-1", "name": "db-1", "provider": "custom", "modules": []},
    ])
    tools = _make_tools(memory_service=service, instance_to_find=dict(OWN))
    reader = MagicMock()
    reader.is_unlocked.return_value = True
    reader.cache_seconds.return_value = 60.0
    reader.can_list.return_value = True
    reader.cached_listings.return_value = {("ops", "their-db"): SharedListing(
        "ops", "Ops", 1, "2026-10-20T08:00:00+00:00", instance={"instance_id": "their-db"},
        modules=("os",),
    )}
    reader.prefetch_all = AsyncMock()
    reader.prefetch_listing = AsyncMock()
    reader.read = AsyncMock(side_effect=lambda slug, name, iid: _memory())
    tools._shared_memory_reader = reader
    tools._shared_server_rows = AsyncMock(return_value=[dict(r) for r in (rows or [_row()])])
    tools._memory_target = AsyncMock(side_effect=lambda row: row)
    tools._merge_team_copies = AsyncMock()
    tools._without_folded_team_copies = AsyncMock(side_effect=lambda e: e)
    tools._directory = MagicMock(all_instances=AsyncMock(return_value=[dict(OWN)]))
    tools._config_manager.read_saved_memory.return_value = MemoryConfig(
        team_server_answers=[_ans(a) for a in answers],
    )
    return tools, reader


def test_mcp_lookup_property_reads_the_saved_answers_without_writing():
    tools, reader = _mcp_tools([False])
    found = run(tools.shared_memory_lookup.for_server(dict(OWN)))
    assert found.state is SharedState.NONE and found.withheld
    reader.read.assert_not_awaited()
    tools._config_manager.save.assert_not_called()
    tools._config_manager.update.assert_not_called()


def test_mcp_get_server_memory_follows_the_answer():
    tools, reader = _mcp_tools([])
    with_team = run(tools.get_server_memory("db-1", format="json"))
    assert "Ops" in with_team
    tools, reader = _mcp_tools([False])
    answered = run(tools.get_server_memory("db-1", format="json"))
    assert "Ops" not in answered and "Ubuntu" not in answered
    reader.read.assert_not_awaited()


def test_mcp_get_server_memory_says_an_unanswered_match_may_be_another_server():
    tools, _ = _mcp_tools([])
    text = run(tools.get_server_memory("db-1", format="json"))
    assert "Team Ops shares a server at the same private address or local name" in text
    assert "it may be a different server" in text
    tools, _ = _mcp_tools([True])
    answered = run(tools.get_server_memory("db-1", format="json"))
    assert "private address or local name" not in answered


def test_a_team_reference_after_different_does_not_map_to_the_own_row():
    real = type(_mcp_tools([])[0])._memory_target
    shared_row = _row()
    tools, _ = _mcp_tools([])
    tools._memory_target = real.__get__(tools)
    assert run(tools._memory_target(dict(shared_row)))["id"] == "own-db-1"
    tools, _ = _mcp_tools([False])
    tools._memory_target = real.__get__(tools)
    assert run(tools._memory_target(dict(shared_row)))["id"] == "share-9"


def test_mcp_recall_server_findings_follows_the_answer():
    tools, reader = _mcp_tools([False])
    data = json.loads(run(tools.recall_server_findings("db-1")))
    assert "team_findings" not in data and "shared_state" not in data
    reader.read.assert_not_awaited()


def test_mcp_list_server_memories_follows_the_answer():
    listed = json.loads(run(_mcp_tools([])[0].list_server_memories()))
    assert any("Ops" in (e.get("shared_by") or []) for e in listed)
    tools, _ = _mcp_tools([False])
    listed = json.loads(run(tools.list_server_memories()))
    # The team's server is still listed, as its own entry, and not folded
    # into the own server's.
    assert not any("Ops" in (e.get("shared_by") or []) and e["instance_id"] == "own-db-1" for e in listed)
    assert any(e.get("source") == "team" and e.get("shared_by") == ["Ops"] for e in listed)


# --- the CLI -----------------------------------------------------------------


def _cli_lookup(monkeypatch, answers, reader):
    from servonaut.cli import memory as cli_memory

    memory = MemoryConfig(team_server_answers=[_ans(a) for a in answers])
    manager = MagicMock()
    manager.get.return_value.memory = memory
    manager.read_saved_memory.return_value = memory
    monkeypatch.setattr("servonaut.config.manager.ConfigManager", lambda: manager)
    monkeypatch.setattr("servonaut.services.auth_service.AuthService", lambda: MagicMock(is_authenticated=True))
    monkeypatch.setattr("servonaut.services.api_client.APIClient", lambda _a: MagicMock())
    monkeypatch.setattr(
        "servonaut.services.memory.headless_shared.memory_sync_available", lambda _a: True,
    )
    monkeypatch.setattr(
        "servonaut.services.memory.headless_shared.build_headless_shared_memory",
        lambda *a, **k: SimpleNamespace(reader=reader, check_lock=AsyncMock(return_value=None)),
    )
    svc = MagicMock()
    svc.vault_runtime = None
    svc.is_memory_disabled.return_value = False
    svc.connection_rows = AsyncMock(return_value=([_row()], [dict(OWN), _row()]))
    return cli_memory._headless_lookup(svc), manager


def test_cli_lookup_follows_the_answer_and_never_writes(monkeypatch):
    reader = Reader()
    lookup, manager = _cli_lookup(monkeypatch, [False], reader)
    found = run(lookup.for_server(dict(OWN)))
    assert found.state is SharedState.NONE and reader.reads == []
    manager.save.assert_not_called()
    lookup, _ = _cli_lookup(monkeypatch, [], reader)
    assert run(lookup.for_server(dict(OWN))).state is SharedState.AVAILABLE


def test_cli_ai_chat_context_follows_the_answer(monkeypatch):
    from servonaut.cli import ai as cli_ai
    from servonaut.cli import memory as cli_memory

    reader = Reader()
    lookup, _ = _cli_lookup(monkeypatch, [False], reader)
    monkeypatch.setattr(cli_memory, "_headless_lookup", lambda _svc: lookup)
    scope = SimpleNamespace(id="own-db-1", name="db-1", provider="custom")
    monkeypatch.setattr(cli_ai, "_scope_row", lambda s, f: dict(OWN))
    shared = cli_ai._team_shared_for_scopes([scope], MagicMock(), None, MemoryConfig())
    assert shared == {} and reader.reads == []
