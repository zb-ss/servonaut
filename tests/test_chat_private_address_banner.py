"""The chat banner for a team's server matched by a private address only."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

from servonaut.config.schema import AppConfig
from servonaut.services.memory.shared_lookup import SharedLookup
from tests.test_private_address_marker import OWN, _lookup, _row, Reader, run


def test_chat_banner_offers_the_question_and_then_says_it_is_not_used(monkeypatch):
    from servonaut.widgets.chat_panel import ChatPanel
    from servonaut.services.memory.shared_lookup import SharedLookup

    found = run(_lookup(Reader(), [dict(OWN), _row(team="Ops\n[bold]x")], {}).for_server(dict(OWN)))
    monkeypatch.setattr(ChatPanel, "app", property(lambda self: SimpleNamespace(demo_mode=False)))
    panel = ChatPanel.__new__(ChatPanel)
    panel._team_lookups = {"own-db-1": SharedLookup(
        found.shared, found.state, None, found.teams, found.private_matches, found.withheld,
    )}
    line = panel._team_banner_line("own-db-1")
    assert "Using memory shared by" in line
    assert "Matched by private address only · same server?" in line
    assert "@click=action_same_server" in line
    assert "\n[bold]x" not in line

    withheld = run(_lookup(Reader(), [dict(OWN), _row()], {("own-db-1", "ops"): False}).for_server(dict(OWN)))
    panel._team_lookups = {"own-db-1": SharedLookup(withheld=withheld.withheld)}
    assert panel._team_banner_line("own-db-1") == "Not using Ops's memory for db-1"


def _panel(monkeypatch, app):
    from servonaut.widgets.chat_panel import ChatPanel

    monkeypatch.setattr(ChatPanel, "app", property(lambda self: app))
    panel = ChatPanel.__new__(ChatPanel)
    panel._update_memory_banner = MagicMock()
    return panel


def _stored(answers=None):
    found = run(_lookup(Reader(), [dict(OWN), _row()], answers or {}).for_server(dict(OWN)))
    return found, SharedLookup(
        found.shared, found.state, None, found.teams, found.private_matches, found.withheld,
    )


def test_different_server_is_saved_and_the_banner_stops_using_the_team(monkeypatch):
    config = AppConfig()
    manager = MagicMock()
    manager.get.return_value = config
    panel = _panel(monkeypatch, SimpleNamespace(demo_mode=False, config_manager=manager, notify=MagicMock()))
    found, stored = _stored()
    panel._team_lookups = {"own-db-1": stored}
    panel._same_server_answered(found.private_matches[0], "different")
    assert config.memory.team_server_answer_map() == {("own-db-1", "ops"): False}
    assert panel._team_banner_line("own-db-1") == "Not using Ops's memory for db-1"
    assert panel._team_lookups["own-db-1"].shared is None


def test_same_server_is_saved_and_the_link_goes(monkeypatch):
    config = AppConfig()
    manager = MagicMock()
    manager.get.return_value = config
    panel = _panel(monkeypatch, SimpleNamespace(demo_mode=False, config_manager=manager, notify=MagicMock()))
    found, stored = _stored()
    panel._team_lookups = {"own-db-1": stored}
    panel._same_server_answered(found.private_matches[0], "same")
    assert config.memory.team_server_answer_map() == {("own-db-1", "ops"): True}
    line = panel._team_banner_line("own-db-1")
    assert "Using memory shared by Ops" in line and "same server?" not in line


def test_deciding_later_saves_nothing(monkeypatch):
    manager = MagicMock()
    panel = _panel(monkeypatch, SimpleNamespace(demo_mode=False, config_manager=manager, notify=MagicMock()))
    found, stored = _stored()
    panel._team_lookups = {"own-db-1": stored}
    panel._same_server_answered(found.private_matches[0], None)
    manager.save.assert_not_called()
    assert "same server?" in panel._team_banner_line("own-db-1")


def test_demo_mode_redacts_the_banner_names(monkeypatch):
    redaction = SimpleNamespace(redact_name=lambda name: "stand-in")
    panel = _panel(monkeypatch, SimpleNamespace(demo_mode=True, redaction_service=redaction))
    found, stored = _stored()
    panel._team_lookups = {"own-db-1": stored}
    assert "Ops" not in panel._team_banner_line("own-db-1")
    _, withheld = _stored({("own-db-1", "ops"): False})
    panel._team_lookups = {"own-db-1": SharedLookup(withheld=withheld.withheld)}
    line = panel._team_banner_line("own-db-1")
    assert "Ops" not in line and "db-1" not in line and "stand-in" in line
