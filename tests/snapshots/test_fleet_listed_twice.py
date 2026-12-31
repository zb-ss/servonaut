"""Screenshots of the servers listed twice: the line, the review and the narrow table."""

from __future__ import annotations

from typing import Any, Iterator

import pytest

from servonaut.config.schema import ConnectorProviderConfig, CustomServer
from servonaut.providers.descriptors import (
    ProviderDescriptor,
    register_provider,
    unregister_provider,
)
from servonaut.screens._fleet_notes import incomplete_note
from servonaut.screens.listed_twice import ListedTwiceScreen
from servonaut.services.accounts.fleet import ListingGap
from servonaut.services.custom_server_service import CustomServerService
from servonaut.utils.lasting_notes import STOPPED, LastingNote, NoteTarget
from servonaut.widgets.instance_table import InstanceTable

from . import _harness

FAMILY = "examplecloud"
GAP = ListingGap("", "analytics-lab", "This sign-in cannot read the project analytics-lab.")

sizes = pytest.mark.parametrize("size", list(_harness.SIZES))


@pytest.fixture(autouse=True)
def connector() -> Iterator[None]:
    register_provider(
        ProviderDescriptor(FAMILY, "ExampleCloud (unreviewed)", frozenset({"list"})),
        accounts=lambda _config: [],
    )
    yield
    unregister_provider(FAMILY)


def _twin(number: int, name: str, address: str, username: str) -> dict:
    return {
        "id": f"{FAMILY}:{number}", "name": name, "type": "small", "state": "running",
        "public_ip": address, "private_ip": "", "region": "ams1", "key_name": "",
        "provider": FAMILY, "port": 22, "username": username,
    }


async def add_listed_twice(pilot: Any) -> None:
    """Two hand-added servers that the connector lists too."""
    app = pilot.app
    config = app.config_manager.get()
    added = [
        CustomServer(name="edge-1", host="9.9.9.9", username="root", provider="colo"),
        CustomServer(name="db-main", host="9.9.9.10", username="root", provider="colo"),
    ]
    config.custom_servers = [*config.custom_servers, *added]
    config.connectors.providers = [ConnectorProviderConfig(family=FAMILY)]
    app.config_manager.save(config)
    service = CustomServerService(app.config_manager)
    app.instances = [
        *app.instances,
        *(service.to_instance_dict(server) for server in added),
        _twin(101, "edge-1", "9.9.9.9", "root"),
        _twin(102, "database", "9.9.9.10", "admin"),
    ]
    screen = app.screen
    screen._instances = app.instances
    screen._update_table()
    screen._update_status_bar()
    await pilot.pause()


def _capture(screen_snapshot: Any, size: str, *, others: bool, review: bool) -> None:
    async def run_before(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        await add_listed_twice(pilot)
        if others:
            pilot.app.lasting_notes.put(incomplete_note("gcp", [GAP]))
            pilot.app.lasting_notes.put(LastingNote(
                "otherhost", STOPPED, "OtherHost stopped: this version was blocked.",
                "OtherHost stopped: this version was blocked.",
                target=NoteTarget("Open Connectors", lambda app: None, in_line=True),
            ))
        if review:
            pilot.app.push_screen(ListedTwiceScreen())
            await _harness.wait_until(
                pilot,
                lambda: isinstance(pilot.app.screen, ListedTwiceScreen)
                and getattr(pilot.app.focused, "id", None) == "listed_twice_table"
                and pilot.app.screen.query_one("#listed_twice_table").row_count == 2,
                "the review",
            )
        else:
            pilot.app.screen.query_one(InstanceTable).focus()
        await pilot.pause()
        await pilot.pause()
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(_harness.SnapshotApp(), _harness.SIZES[size], run_before)


@sizes
def test_fleet_listed_twice_line(screen_snapshot, size: str) -> None:
    _capture(screen_snapshot, size, others=False, review=False)


@sizes
def test_fleet_three_kinds_of_note(screen_snapshot, size: str) -> None:
    _capture(screen_snapshot, size, others=True, review=False)


@sizes
def test_fleet_listed_twice_review(screen_snapshot, size: str) -> None:
    _capture(screen_snapshot, size, others=False, review=True)
