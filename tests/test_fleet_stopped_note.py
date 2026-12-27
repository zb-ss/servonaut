"""The lasting note for a connector that is not started."""

from __future__ import annotations

from pathlib import Path

import pytest
from textual.widgets import Static

from servonaut.connectors import registration
from servonaut.connectors.registration import RegistrationProblem
from servonaut.screens.fleet_notes_dialog import FleetNotesModal
from servonaut.utils.lasting_notes import STOPPED
from servonaut.widgets.fleet_notes import FleetNotes

from .connectors.test_registration import _clean, _codes, _install  # noqa: F401
from .contract_fakes import (
    FAMILY,
    TITLE,
    registered_fake,  # noqa: F401
    use_private_caches,
)
from .test_instance_list_contract_providers import _app, _running, _status, _until

SHORT, TALL = (100, 30), (160, 50)


@pytest.fixture(autouse=True)
def _private_caches(tmp_path, monkeypatch) -> None:
    use_private_caches(monkeypatch, tmp_path)


def test_a_sync_tells_its_listeners_when_what_is_wrong_changes(tmp_path) -> None:
    folder = _install(tmp_path)
    manifest = (folder / "connector.toml").read_bytes()
    heard = []

    def listener() -> None:
        heard.append([problem.code for problem in registration.problems()])

    registration.subscribe(listener)
    try:
        assert _codes() == {}
        assert heard == []
        (folder / "connector.toml").unlink()
        assert _codes() == {"hostile": "manifest_unreadable"}
        assert heard == [["manifest_unreadable"]]
        _codes()
        assert len(heard) == 1
        (folder / "connector.toml").write_bytes(manifest)
        assert _codes() == {}
        assert heard[-1] == []
    finally:
        registration.unsubscribe(listener)


def _find(code: str) -> RegistrationProblem:
    return RegistrationProblem(FAMILY, TITLE, code, "details for the log")


def _becomes(monkeypatch, *problems: RegistrationProblem) -> None:
    monkeypatch.setattr(registration, "_published", tuple(problems))
    for listener in list(registration._listeners):
        listener()


def _already(monkeypatch, *problems: RegistrationProblem) -> None:
    """As the sync at start found it (the app's own sync finds nothing here)."""
    monkeypatch.setattr(registration, "problems", lambda: problems)


def _line(app) -> str:
    notes = app.screen.query_one(FleetNotes)
    return str(notes.render()) if notes.display else ""


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [SHORT, TALL])
@pytest.mark.parametrize("code, words", [
    ("connector_blocked", "this version was blocked"),
    ("connector_not_listed", "isn't on the list of connectors any more"),
    ("record_outdated", "its files have changed"),
    ("manifest_unreadable", "its files are missing"),
])
async def test_the_state_comes_and_goes_while_the_app_is_open(
    tmp_path: Path, registered_fake, monkeypatch, size, code, words,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app, size) as pilot:
        assert _line(app) == ""
        _becomes(monkeypatch, _find(code))
        await _until(pilot, lambda: words in _line(app))
        assert f"{TITLE} stopped:" in _line(app)
        _becomes(monkeypatch)
        await _until(pilot, lambda: _line(app) == "")


@pytest.mark.asyncio
async def test_a_stopped_connector_is_said_by_the_line_alone(
    tmp_path: Path, registered_fake, monkeypatch,  # noqa: F811
) -> None:
    _already(monkeypatch, _find("connector_blocked"))
    for backend in registered_fake.backends.values():
        backend.fail_with = RuntimeError("blocked")
    app = _app(tmp_path)
    async with _running(app, TALL) as pilot:
        # At start already, with nothing that changed while the app ran.
        assert "this version was blocked" in _line(app)
        app.screen.action_refresh()
        await _until(pilot, lambda: not app.screen._load.active and not app.screen._load_workers)
        assert TITLE not in _status(app)
        assert [note.key for note in app.lasting_notes.all()] == [(FAMILY, STOPPED)]
        assert not any(TITLE in toast for toast in app.toasts)


@pytest.mark.asyncio
@pytest.mark.parametrize("offered", [True, False])
async def test_open_connectors_only_while_the_page_is_offered(
    tmp_path: Path, registered_fake, monkeypatch, offered,  # noqa: F811
) -> None:
    from servonaut.screens import _fleet_notes

    monkeypatch.setattr(_fleet_notes, "is_nav_route_visible", lambda app, target: offered)
    _already(monkeypatch, _find("connector_blocked"))
    app = _app(tmp_path)
    async with _running(app, TALL) as pilot:
        assert ("Open Connectors" in _line(app)) is offered
        await pilot.press("i")
        await _until(pilot, lambda: isinstance(app.screen, FleetNotesModal))
        assert bool(app.screen.query("#note_open_0")) is offered
        text = str(app.screen.query_one(".fleet_note", Static).render())
        assert "Its servers stay in your list" in text


@pytest.mark.asyncio
async def test_a_connector_switched_off_says_nothing(
    tmp_path: Path, registered_fake, monkeypatch,  # noqa: F811
) -> None:
    from servonaut.config.schema import ConnectorProviderConfig

    _already(monkeypatch, _find("connector_blocked"))
    app = _app(tmp_path)
    app.config_manager.get().connectors.providers = [
        ConnectorProviderConfig(family=FAMILY, enabled=False),
    ]
    async with _running(app, TALL):
        assert _line(app) == ""
