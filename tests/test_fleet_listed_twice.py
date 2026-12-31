"""Servers added by hand that a provider lists too, on the server list and its review.

A real app and account registry over the in-memory backends of
``contract_fakes``; nothing here reaches a cloud.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from textual.widgets import DataTable, Input, Static

from servonaut.config.schema import ConnectorProviderConfig, CustomServer
from servonaut.providers.descriptors import (
    ProviderDescriptor,
    register_provider,
    unregister_provider,
)
from servonaut.screens.fleet_notes_dialog import FleetNotesModal
from servonaut.screens.instance_list import FleetChip
from servonaut.screens.listed_twice import ListedTwiceScreen
from servonaut.services.custom_server_service import CustomServerService
from servonaut.widgets.fleet_notes import FleetNotes
from servonaut.widgets.instance_table import InstanceTable

from .contract_fakes import (
    FAMILY,
    TITLE,
    record,
    registered_fake,  # noqa: F401
    use_private_caches,
)
from .test_instance_list_contract_providers import _app, _listed, _running, _until

pytestmark = pytest.mark.asyncio

SHORT, TALL = (100, 30), (160, 50)
SENTENCE = f"1 server you added by hand is also listed by {TITLE}."


@pytest.fixture(autouse=True)
def _private_caches(tmp_path, monkeypatch) -> None:
    use_private_caches(monkeypatch, tmp_path)


def _hand_added(*servers: CustomServer, demo: bool = False, tmp_path: Path):
    """An app with *servers* added by hand; the provider's ``web-1`` is at 9.9.9.9."""
    app = _app(tmp_path, demo=demo)
    config = app.config_manager.get()
    config.custom_servers = list(servers)
    config.connectors.providers = [ConnectorProviderConfig(family=FAMILY)]
    app.config_manager.save(config)
    offline = app._init_services

    def _init_services() -> None:
        offline()
        app.custom_server_service = CustomServerService(app.config_manager)

    app._init_services = _init_services
    return app


def _old_web(name: str = "old-web", host: str = "9.9.9.9") -> CustomServer:
    return CustomServer(name=name, host=host, username="root")


def _line(app) -> str:
    notes = app.screen.query_one(FleetNotes)
    return str(notes.render()) if notes.display else ""


def _names(app) -> list:
    return sorted(row["name"] for row in _listed(app))


@asynccontextmanager
async def _reviewing(app, size=TALL):
    async with _running(app, size) as pilot:
        await _until(pilot, lambda: "also listed" in _line(app))
        await pilot.press("i")
        await _until(pilot, lambda: isinstance(app.screen, FleetNotesModal))
        app.screen.query_one("#note_open_0").press()
        await _until(pilot, lambda: _on_review(app))
        yield pilot


def _on_review(app) -> bool:
    return (
        isinstance(app.screen, ListedTwiceScreen)
        and getattr(app.screen.focused, "id", None) == "listed_twice_table"
    )


async def _back(app, pilot) -> None:
    await pilot.press("escape")
    await _until(pilot, lambda: not isinstance(app.screen, ListedTwiceScreen))
    await pilot.pause()


@pytest.mark.parametrize("size", [SHORT, TALL])
async def test_the_line_counts_them_and_offers_the_review(
    tmp_path: Path, registered_fake, size,  # noqa: F811
) -> None:
    app = _hand_added(_old_web(), tmp_path=tmp_path)
    async with _running(app, size) as pilot:
        await _until(pilot, lambda: SENTENCE in _line(app))
        assert "Review" in _line(app)
        assert app.screen.query_one(FleetNotes).size.height == 1
        assert _names(app).count("old-web") == 1


async def test_no_line_without_a_twin(tmp_path: Path, registered_fake) -> None:  # noqa: F811
    app = _hand_added(_old_web(host="9.9.9.8"), tmp_path=tmp_path)
    async with _running(app, TALL):
        assert _line(app) == ""


async def test_the_link_on_the_line_opens_the_review(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    app = _hand_added(_old_web(), tmp_path=tmp_path)
    async with _running(app, TALL) as pilot:
        await _until(pilot, lambda: "Review" in _line(app))
        column = _line(app).index("Review")
        await pilot.click(FleetNotes, offset=(column + 3, 0))
        await _until(pilot, lambda: _on_review(app))


async def test_hiding_and_showing_again(tmp_path: Path, registered_fake) -> None:  # noqa: F811
    app = _hand_added(_old_web(), tmp_path=tmp_path)
    async with _reviewing(app) as pilot:
        await pilot.press("h")
        await _until(pilot, lambda: "Hidden: old-web (added by hand)." in app.toasts)
        assert app.config_manager.get().connectors.hidden_custom_servers
        assert app.screen.query_one("#listed_twice_show").display
        assert not app.screen.query_one("#listed_twice_hide").display
        await pilot.press("h")
        await _until(pilot, lambda: "old-web is in the list again." in app.toasts)
        assert not app.config_manager.get().connectors.hidden_custom_servers
        await pilot.press("h")
        await _until(pilot, lambda: app.screen.query_one("#listed_twice_show").display)
        await _back(app, pilot)
        await _until(pilot, lambda: "old-web" not in _names(app))
        assert _line(app) == ""
        # The entry's own name still finds the server, through its twin.
        app.screen.query_one("#search_input", Input).value = "old-web"
        await _until(pilot, lambda: _names(app) == ["web-1"])
        assert _listed(app)[0]["provider"] == FAMILY


async def test_the_hidden_entry_comes_back_when_the_twin_is_gone(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    app = _hand_added(_old_web(), tmp_path=tmp_path)
    async with _reviewing(app) as pilot:
        await pilot.press("h")
        await _until(pilot, lambda: app.screen.query_one("#listed_twice_show").display)
        await _back(app, pilot)
        await _until(pilot, lambda: "old-web" not in _names(app))
        prod = registered_fake.backends["prod"]
        prod.servers = [record("303", "other", public_ip="9.9.9.1")]
        app.screen.action_refresh()
        await _until(pilot, lambda: "old-web" in _names(app))
        assert _line(app) == ""


async def test_keeping_both_ends_the_offer(tmp_path: Path, registered_fake) -> None:  # noqa: F811
    app = _hand_added(_old_web(), tmp_path=tmp_path)
    async with _reviewing(app) as pilot:
        await pilot.press("k")
        await _until(pilot, lambda: "Both stay in your list." in app.toasts)
        assert app.screen.query_one(DataTable).row_count == 0
        detail = str(app.screen.query_one("#listed_twice_detail", Static).render())
        assert detail == "Nothing left to review."
        await _back(app, pilot)
        assert _line(app) == ""
        assert {"old-web", "web-1"} <= set(_names(app))
    assert app.config_manager.get().connectors.dismissed_matches


async def test_closing_without_a_choice_is_quiet_until_a_new_pair(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    app = _hand_added(_old_web(), _old_web("spare", "9.9.9.7"), tmp_path=tmp_path)
    async with _reviewing(app) as pilot:
        await _back(app, pilot)
        assert _line(app) == ""
        app.screen.action_refresh()
        await _until(pilot, lambda: not app.screen._load.active)
        assert _line(app) == ""
        prod = registered_fake.backends["prod"]
        prod.servers = [*prod.servers, record("303", "spare", public_ip="9.9.9.7")]
        app.screen.action_refresh()
        await _until(pilot, lambda: "2 servers you added by hand" in _line(app))


async def test_a_save_that_fails_changes_nothing(
    tmp_path: Path, registered_fake, monkeypatch,  # noqa: F811
) -> None:
    app = _hand_added(_old_web(), tmp_path=tmp_path)
    async with _reviewing(app) as pilot:
        def refuse(change) -> None:
            raise OSError("read-only")

        monkeypatch.setattr(app.config_manager, "update_connectors", refuse)
        await pilot.press("h")
        await _until(
            pilot, lambda: "Couldn't save your choice. Nothing was changed." in app.toasts)
        assert app.screen.query_one("#listed_twice_hide").display
        assert "(hidden)" not in str(app.screen.query_one(DataTable).get_row_at(0)[0])
        await _back(app, pilot)
        assert "old-web" in _names(app)


async def test_demo_mode_names_no_server_and_no_address(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    app = _hand_added(_old_web("secret-box"), demo=True, tmp_path=tmp_path)
    async with _reviewing(app):
        table = app.screen.query_one(DataTable)
        shown = " ".join(str(cell) for cell in table.get_row_at(0))
        assert "secret-box" not in shown and "9.9.9.9" not in shown
        assert "root" not in shown


async def test_a_narrow_review_keeps_both_names(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    name = "a-hand-added-server-with-a-very-long-name-indeed"
    app = _hand_added(_old_web(name), tmp_path=tmp_path)
    async with _reviewing(app, SHORT):
        table = app.screen.query_one(DataTable)
        headings = [str(column.label) for column in table.columns.values()]
        assert "Added by hand" in headings and "From connector" in headings
        assert "Address" not in headings
        detail = str(app.screen.query_one("#listed_twice_detail", Static).render())
        assert "Address: 9.9.9.9 :22" in detail


_SMALL = {"public_ip": "9.9.9.9", "type": "small", "region": "ams1"}
_WIDE = {
    "public_ip": "255.255.255.255", "type": "general-purpose-4x16", "region": "ap-southeast-3",
}


@pytest.mark.parametrize("size, name, shown", [
    (SHORT, "a-server-with-a-rather-long-name-of-its-own", "OtherHost"),
    (TALL, "a-server-with-a-rather-long-name-of-its-own", "OtherHost"),
    (TALL, "box", "OtherHost (unreviewed)"),
])
async def test_a_table_without_room_says_a_connectors_title_alone(
    tmp_path: Path, size, name, shown,
) -> None:
    register_provider(
        ProviderDescriptor("otherhost", "OtherHost (unreviewed)", frozenset({"list"})),
        accounts=lambda _config: [],
    )
    try:
        app = _app(tmp_path)
        async with _running(app, size) as pilot:
            row = {
                "id": "otherhost:1", "name": name, "provider": "otherhost",
                "state": "running", "private_ip": "", "key_name": "",
                **(_SMALL if name == "box" else _WIDE),
            }
            app.screen._instances = app.instances = [row]
            app.screen._update_table()
            app.screen._update_status_bar()
            await pilot.pause()
            table = app.screen.query_one(InstanceTable)
            cells = [str(cell) for cell in table.get_row_at(0)]
            assert shown in cells
            # The server panel, where there is one, keeps the mark.
            if app.screen.query_one("#fleet_inspector").display:
                header = app.screen.query_one("#fleet_inspector_header", Static)
                assert "OtherHost (unreviewed)" in str(header.render())
            # The provider chip keeps the mark.
            assert any(
                "OtherHost (unreviewed)" in chip.label.plain
                for chip in app.screen.query(FleetChip)
            )
    finally:
        unregister_provider("otherhost")


async def test_it_is_marked_as_information_not_as_a_warning(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    app = _hand_added(_old_web(), tmp_path=tmp_path)
    async with _running(app, TALL) as pilot:
        await _until(pilot, lambda: SENTENCE in _line(app))
        assert _line(app).startswith("• ")
        await pilot.press("i")
        await _until(pilot, lambda: isinstance(app.screen, FleetNotesModal))
        assert app.screen.query(".dialog-neutral")


@pytest.mark.parametrize("size", [SHORT, TALL])
async def test_the_mark_is_there_in_full_or_not_at_all(tmp_path: Path, size) -> None:
    register_provider(
        ProviderDescriptor(
            "otherhost", "A Long Hosting Title (unreviewed)", frozenset({"list"})),
        accounts=lambda _config: [],
    )
    try:
        app = _app(tmp_path)
        async with _running(app, size) as pilot:
            row = {
                "id": "otherhost:1", "name": "box", "provider": "otherhost",
                "state": "running", "public_ip": "9.9.9.9", "private_ip": "", "type": "small",
                "region": "ams1", "key_name": "",
            }
            app.screen._instances = app.instances = [row]
            app.screen._update_table()
            await pilot.pause()
            table = app.screen.query_one(InstanceTable)
            cells = [str(cell) for cell in table.get_row_at(0)]
            assert (
                "A Long Hosting Title (unreviewed)" in cells or "A Long Hosting Title" in cells
            )
            # Whichever it is, no column is pushed out of view for it.
            assert table.virtual_size.width <= table.scrollable_content_region.width
    finally:
        unregister_provider("otherhost")
