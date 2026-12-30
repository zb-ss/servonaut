"""The fleet screen with a registered contract provider.

A real app and account registry over in-memory backends. AWS is switched off
unless a test stands in for it, so nothing here reaches a cloud.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, List, Optional
from unittest.mock import AsyncMock, MagicMock

import pytest
from textual.widgets import Input, Static
from textual.worker import WorkerState

from servonaut.config.schema import ConnectionProfile, ConnectionRule
from servonaut.providers.contract import ErrorCode, ProviderError
from servonaut.providers.descriptors import (
    ProviderAccount,
    ProviderDescriptor,
    register_provider,
    unregister_provider,
)
from servonaut.providers.rows import record_to_row
from servonaut.screens.instance_list import FleetChip, InstanceListScreen
from servonaut.widgets.fleet_notes import FleetNotes
from servonaut.services.accounts import AccountRegistry
from servonaut.utils.platform_utils import CopyOutcome
from servonaut.widgets import fleet_values
from servonaut.widgets.fleet_fields import FLEET_FIELDS, instance_values
from servonaut.widgets.fleet_values import ValueRow
from servonaut.widgets.instance_table import InstanceTable
from tests.test_workflow_polish_regressions import _make_offline_app

from .contract_fakes import (
    CAPABILITIES,
    FAMILY,
    TITLE,
    fake_provider,
    record,
    registered_fake,  # noqa: F401
    use_private_caches,
)

SIZES = [(160, 50), (100, 30)]
OWN_ROW = {"id": "custom-edge-1", "name": "edge-1", "is_custom": True, "provider": "custom"}


@pytest.fixture(autouse=True)
def _private_caches(tmp_path, monkeypatch) -> None:
    use_private_caches(monkeypatch, tmp_path)


class FakeAws:
    """Stands in for the AWS inventory: one instance, never a network call."""

    last_fetch_error = None
    last_fetch_partial = False
    credentials_missing = False
    duplicate_accounts: dict = {}
    ROW = {"id": "i-0123456789abcdef0", "name": "app-1", "state": "running"}

    def __init__(self) -> None:
        self.calls = 0

    async def fetch_instances_cached(self, force_refresh: bool = False) -> List[dict]:
        self.calls += 1
        return [dict(self.ROW)]

    def get_cached_instances(self) -> List[dict]:
        return [dict(self.ROW)]

    def is_cache_fresh(self) -> bool:
        return True


def _app(tmp_path: Path, *, demo: bool = False, aws: Optional[FakeAws] = None):
    app = _make_offline_app(tmp_path)
    # The helper stubs the cached fleet; the real one is under test here.
    del app._cached_fleet
    config = app.config_manager.get()
    config.aws.enabled = False
    offline_services = app._init_services

    def _init_services() -> None:
        offline_services()
        app.accounts = AccountRegistry(config)

    app._init_services = _init_services
    app.demo_mode = demo
    app.terminal_service = MagicMock()
    if aws is not None:
        registry_inventory = app.provider_inventory
        app.provider_inventory = (
            lambda name: aws if name == "aws" else registry_inventory(name)
        )
    app.toasts = []
    notify = app.notify

    def _notify(message, **kwargs):
        app.toasts.append(str(message))
        notify(message, **kwargs)

    app.notify = _notify
    return app


async def _until(pilot, condition: Callable[[], bool]) -> None:
    for _ in range(400):
        if condition():
            return
        await pilot.pause(0.02)
    raise AssertionError("the screen never got there")


def _idle(app) -> bool:
    screen = app.screen
    return (
        isinstance(screen, InstanceListScreen)
        and not screen._load.active
        and not screen._load_workers
    )


@asynccontextmanager
async def _running(app, size=(160, 50)):
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        await _until(pilot, lambda: _idle(app))
        yield pilot


def _listed(app) -> List[dict]:
    return app.screen.query_one(InstanceTable)._filtered_instances


def _names(app) -> List[tuple]:
    return [(row["name"], row.get("account")) for row in _listed(app)]


def _chips(app) -> dict:
    return {
        chip.value: chip.label.plain
        for chip in app.screen.query(FleetChip)
        if chip.group == "provider" and chip.display
    }


def _status(app) -> str:
    status = app.screen.query_one("#fleet_load_status", Static)
    return str(status.render()) if status.display else ""


def _notes(app) -> str:
    notes = app.screen.query_one(FleetNotes)
    return str(notes.render()) if notes.display else ""


def _prime_caches(app_config_dir: Path) -> None:
    """List both accounts once, so their caches are on disk."""
    import asyncio

    from servonaut.config.schema import AppConfig

    fleet = AccountRegistry(AppConfig()).fleet(FAMILY)
    asyncio.run(fleet.fetch_instances_cached(force_refresh=True))


BOTH = [("web-1", "prod"), ("web-1", "lab")]


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_both_accounts_are_listed_filtered_and_searched(
    tmp_path, registered_fake, size,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app, size) as pilot:
        assert _names(app) == BOTH
        assert _chips(app) == {FAMILY: f"{TITLE} 2"}
        table = app.screen.query_one(InstanceTable)
        assert [table._row_cells(0, row)["provider"].plain for row in _listed(app)] == [TITLE] * 2
        assert f"{TITLE} refreshed: 2 instances" in app.toasts

        # The chip is on screen at this width, and filters to the provider.
        chip = app.screen.query_one(f"#chip_provider_{FAMILY}", FleetChip)
        assert chip.region.width and chip.region.right <= size[0]
        assert await pilot.click(f"#chip_provider_{FAMILY}")
        await pilot.pause()
        assert app.screen._filter.provider == FAMILY
        assert _names(app) == BOTH

        app.screen.query_one("#search_input", Input).value = "web-1"
        await _until(pilot, lambda: _names(app) == BOTH)
        app.screen.query_one("#search_input", Input).value = "nothing-like-it"
        await _until(pilot, lambda: _listed(app) == [])


@pytest.mark.asyncio
async def test_the_p_key_reaches_a_registered_provider(
    tmp_path, registered_fake,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app) as pilot:
        app.screen.query_one(InstanceTable).focus()
        await pilot.press("p")
        assert app.screen._filter.provider == FAMILY


@pytest.mark.asyncio
async def test_nothing_registered_shows_the_built_in_chips_only(tmp_path) -> None:
    app = _app(tmp_path)
    async with _running(app):
        chips = [c for c in app.screen.query(FleetChip) if c.group == "provider"]
        built_in = ["aws", "ovh", "hetzner", "hetzner-robot", "custom", "shared"]
        assert [c.value for c in chips][:len(built_in)] == built_in
        # A registered provider with no account and no server is not shown.
        assert not any(c.display for c in chips if c.value not in built_in)


@pytest.mark.asyncio
async def test_a_provider_set_up_after_the_list_opened_gets_its_button(tmp_path) -> None:
    accounts: list = []
    register_provider(
        ProviderDescriptor(FAMILY, TITLE, CAPABILITIES), accounts=lambda _config: accounts,
    )
    try:
        app = _app(tmp_path)
        async with _running(app) as pilot:
            chip = app.screen.query_one(f"#chip_provider_{FAMILY}", FleetChip)
            # Without an account: no width, no tab stop.
            assert not chip.display and not chip.region.width
            assert chip not in app.screen.focus_chain

            app.screen._replace_fleet(FAMILY, [record_to_row(FAMILY, record("1", "web-1"))])
            app.screen._update_table()
            app.screen._update_status_bar()
            await pilot.pause()

            assert chip.display and chip.region.width
            assert chip.label.plain == f"{TITLE} 1"
    finally:
        unregister_provider(FAMILY)


@pytest.mark.asyncio
async def test_a_title_with_markup_is_shown_as_written(tmp_path) -> None:
    title = "[b]Example[/] Cloud"
    register_provider(
        ProviderDescriptor(FAMILY, title, CAPABILITIES),
        accounts=lambda _config: [ProviderAccount("prod", _broken_backend)],
    )
    try:
        app = _app(tmp_path)
        async with _running(app):
            chip = app.screen.query_one(f"#chip_provider_{FAMILY}", FleetChip)
            assert chip.label.plain == f"{title} 0"
    finally:
        unregister_provider(FAMILY)


def _broken_backend():
    raise RuntimeError("no settings file")


@pytest.mark.asyncio
async def test_a_provider_with_no_usable_account_says_why(tmp_path) -> None:
    register_provider(
        ProviderDescriptor(FAMILY, TITLE, CAPABILITIES),
        accounts=lambda _config: [ProviderAccount("prod", _broken_backend)],
    )
    try:
        app = _app(tmp_path)
        async with _running(app) as pilot:
            assert f"{TITLE} · not available: " in _notes(app)
            assert "no settings file" in app.lasting_notes.all()[0].full
            assert app.toasts == []
            app.screen.action_refresh()
            await _until(pilot, lambda: any(
                toast.startswith(f"{TITLE} account prod is not available:")
                and "no settings file" in toast
                for toast in app.toasts
            ))
    finally:
        unregister_provider(FAMILY)


@pytest.mark.asyncio
async def test_cached_servers_are_listed_before_any_network_call(
    tmp_path, registered_fake,  # noqa: F811
) -> None:
    import asyncio

    await asyncio.to_thread(_prime_caches, tmp_path)
    backends = registered_fake.backends.values()
    for backend in backends:
        backend.list_calls = 0
    app = _app(tmp_path)
    async with _running(app):
        assert _names(app) == BOTH
        assert [b.list_calls for b in backends] == [0, 0]


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_a_failed_listing_keeps_the_cached_rows_and_says_why(
    tmp_path, registered_fake, size,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app, size) as pilot:
        for backend in registered_fake.backends.values():
            backend.fail_with = ProviderError(ErrorCode.AUTH_FAILED, "The key was refused.")
        app.toasts.clear()
        app.screen.action_refresh()
        await _until(pilot, lambda: _idle(app))

        assert _names(app) == BOTH
        assert (
            f"{TITLE} refresh failed: prod: The key was refused.; "
            "lab: The key was refused. Showing cached instances."
        ) in app.toasts
        assert f"{TITLE} · not refreshed: 2 of 2 accounts could not be fully read" in _notes(app)
        assert _status(app) == ""  # one line per problem


@pytest.mark.asyncio
async def test_a_failed_first_listing_is_reported(
    tmp_path, registered_fake,  # noqa: F811
) -> None:
    for backend in registered_fake.backends.values():
        backend.fail_with = ProviderError(ErrorCode.AUTH_FAILED, "The key was refused.")
    app = _app(tmp_path)
    async with _running(app) as pilot:
        assert _listed(app) == []
        assert f"{TITLE} · could not be listed: 2 of 2 accounts failed" in _notes(app)
        assert _status(app) == ""
        # Nobody asked for the first listing: the line says it, no notice does.
        assert not any("refresh" in toast for toast in app.toasts)
        app.screen.action_refresh()
        await _until(
            pilot, lambda: f"{TITLE} refresh error: The key was refused." in app.toasts,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_an_incomplete_listing_is_shown_and_never_cached(
    tmp_path, registered_fake, size,  # noqa: F811
) -> None:
    registered_fake.backends["lab"].complete = False
    app = _app(tmp_path)
    async with _running(app, size):
        assert _names(app) == BOTH
        assert f"{TITLE} · incomplete (lab): Not every" in _notes(app)
        # Said once, on the line that stays: no notice, no load report.
        assert not any("incomplete" in toast for toast in app.toasts)
        assert _status(app) == ""
        assert "failed" not in str(app.screen.query_one("#fleet_updated").render())
        assert (tmp_path / f"{FAMILY}_cache.prod.json").exists()
        assert not (tmp_path / f"{FAMILY}_cache.lab.json").exists()


@pytest.mark.asyncio
async def test_a_repeated_id_across_accounts_is_reported(tmp_path) -> None:
    servers = {
        "prod": [record("1", "web-1")],
        "lab": [record("1", "db-1"), record("2", "web-2")],
    }
    with fake_provider(servers=servers):
        app = _app(tmp_path)
        async with _running(app):
            assert _names(app) == [("web-1", "prod"), ("web-2", "lab")]
            reason = app.lasting_notes.all()[0].full
            assert reason.startswith(f"The {TITLE} server list is incomplete (lab).")
            assert "same id" in reason
            assert not any("incomplete" in toast for toast in app.toasts)


@pytest.mark.asyncio
@pytest.mark.parametrize("demo", [False, True])
@pytest.mark.parametrize("incomplete", [False, True])
async def test_an_aws_refresh_keeps_the_registered_providers_rows(
    tmp_path, registered_fake, demo, incomplete,  # noqa: F811
) -> None:
    # An incomplete listing is never cached: its rows must survive all the same.
    registered_fake.backends["lab"].complete = not incomplete
    aws = FakeAws()
    app = _app(tmp_path, demo=demo, aws=aws)
    async with _running(app) as pilot:
        # AWS alone: the registered provider is not listed again.
        app.screen._fetch_instances(force_refresh=True)
        await _until(pilot, lambda: aws.calls and _idle(app))

        real = sorted(row["id"] for row in app._instances_pristine)
        assert real == sorted([aws.ROW["id"], f"{FAMILY}-101", f"{FAMILY}-202"])
        assert len(app.instances) == 3


@pytest.mark.asyncio
async def test_refreshing_in_demo_mode_does_not_double_the_rows(
    tmp_path, registered_fake,  # noqa: F811
) -> None:
    app = _app(tmp_path, demo=True)
    async with _running(app) as pilot:
        app.screen.action_refresh()
        await _until(pilot, lambda: _idle(app))
        assert len(app.instances) == 2
        assert {row["provider"] for row in app.instances} == {FAMILY}


@pytest.mark.asyncio
async def test_removing_the_accounts_takes_their_rows_off(
    tmp_path, registered_fake,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app) as pilot:
        assert len(app.instances) == 2
        registered_fake.backends.clear()
        app.rebuild_accounts()
        await pilot.pause()
        assert app.instances == []


@pytest.mark.asyncio
@pytest.mark.parametrize("complete", [False, True], ids=["incomplete", "complete"])
async def test_rows_of_an_incomplete_listing_come_back_after_a_rebuild(
    tmp_path, registered_fake, complete: bool,  # noqa: F811
) -> None:
    # Saving any provider's settings rebuilds every account from its cache, and
    # an incomplete listing is never cached.
    registered_fake.backends["lab"].complete = complete
    app = _app(tmp_path)
    async with _running(app) as pilot:
        assert sorted(_names(app)) == sorted(BOTH)
        listed = AsyncMock(side_effect=registered_fake.backends["lab"].list_servers)
        registered_fake.backends["lab"].list_servers = listed
        app.rebuild_accounts()
        if complete:
            await pilot.pause(0.2)
            assert not listed.await_count
        await _until(pilot, lambda: len(app.instances) == 2 and _idle(app))
        assert sorted(_names(app)) == sorted(BOTH)


@pytest.mark.asyncio
async def test_escape_stops_waiting_for_a_registered_provider(
    tmp_path, registered_fake,  # noqa: F811
) -> None:
    import asyncio

    app = _app(tmp_path)
    async with _running(app) as pilot:
        asked, never = asyncio.Event(), asyncio.Event()

        async def hang():
            asked.set()
            await never.wait()

        registered_fake.backends["lab"].list_servers = hang
        app.screen.action_refresh()
        await _until(pilot, asked.is_set)
        app.screen.action_cancel_slow_providers()
        await _until(pilot, lambda: _idle(app))
        assert _names(app) == BOTH
        assert f"{TITLE} · stale: cancelled" in _status(app)


def _with_connection_rule(app) -> None:
    config = app.config_manager.get()
    config.connection_profiles = [ConnectionProfile(name="ops", username="ops")]
    config.connection_rules = [
        ConnectionRule(name="ops", match_conditions={"name_contains": "web"}, profile_name="ops"),
    ]
    app.config_manager.save(config)


@pytest.mark.asyncio
@pytest.mark.parametrize("rule, username", [(False, "deploy"), (True, "ops")])
async def test_quick_ssh_uses_the_hints_and_a_rule_wins(
    tmp_path, registered_fake, rule, username,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    if rule:
        _with_connection_rule(app)
    async with _running(app) as pilot:
        app.ssh_service.build_ssh_command = MagicMock(return_value=["ssh"])
        table = app.screen.query_one(InstanceTable)
        table.focus()
        # The second server has a host name and no address.
        table.move_cursor(row=1)
        await pilot.pause()
        app.screen.action_ssh_connect()
        await pilot.pause()
        sent = app.ssh_service.build_ssh_command.call_args.kwargs
        assert (sent["host"], sent["username"], sent["port"]) == (
            "web-1.lab.example", username, 2222,
        )


@pytest.mark.asyncio
async def test_quick_ssh_without_hints_uses_the_configured_default(
    tmp_path, registered_fake,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app) as pilot:
        app.ssh_service.build_ssh_command = MagicMock(return_value=["ssh"])
        app.screen.action_ssh_connect()
        await pilot.pause()
        sent = app.ssh_service.build_ssh_command.call_args.kwargs
        assert (sent["host"], sent["username"], sent["port"]) == (
            "9.9.9.9", app.config_manager.get().default_username, None,
        )


def test_the_value_list_names_the_provider_by_its_title(registered_fake) -> None:  # noqa: F811
    row = record_to_row("examplecloud", record("101", "web-1"))
    assert instance_values(row)["provider"] == "ExampleCloud"
    # A custom server may carry any label; it is shown as typed.
    custom = {"id": "custom-1", "is_custom": True, "provider": "examplecloud"}
    assert instance_values(custom)["provider"] == "examplecloud"


@pytest.mark.asyncio
async def test_a_new_refresh_replaces_the_one_still_listing(
    tmp_path, registered_fake,  # noqa: F811
) -> None:
    import asyncio

    aws = FakeAws()
    app = _app(tmp_path, aws=aws)
    async with _running(app) as pilot:
        gate, started, cancelled = asyncio.Event(), [], []
        lab = registered_fake.backends["lab"]
        listing = lab.list_servers

        async def held():
            started.append(None)
            try:
                await gate.wait()
            except asyncio.CancelledError:
                cancelled.append(None)
                raise
            return await listing()

        lab.list_servers = held
        app.toasts.clear()
        aws_calls = aws.calls
        for attempt in range(3):
            app.screen.action_refresh()
            await _until(pilot, lambda: len(started) == attempt + 1)
        await _until(pilot, lambda: len(cancelled) == 2)
        # The newest refresh still owns the load.
        assert FAMILY in app.screen._load_workers
        assert app.screen._load.active

        gate.set()
        await _until(pilot, lambda: _idle(app))
        assert app.toasts.count(f"{TITLE} refreshed: 2 instances") == 1
        assert _names(app)[-2:] == BOTH
        assert aws.calls > aws_calls


@pytest.mark.asyncio
async def test_a_replaced_refresh_that_had_finished_changes_nothing(
    tmp_path, registered_fake,  # noqa: F811
) -> None:
    app = _app(tmp_path)
    async with _running(app):
        screen = app.screen
        app.toasts.clear()
        screen._begin_load(FAMILY)
        screen._load_workers[FAMILY] = newer = SimpleNamespace()
        replaced = SimpleNamespace(
            name=f"provider_refresh:{FAMILY}", is_finished=True, error=None,
            result=[record_to_row(FAMILY, record("999", "stale-1"))],
        )

        screen.on_worker_state_changed(
            SimpleNamespace(worker=replaced, state=WorkerState.SUCCESS),
        )

        assert _names(app) == BOTH
        assert app.toasts == []
        assert screen._load.active
        assert screen._load_workers[FAMILY] is newer
        del screen._load_workers[FAMILY]


LAB_HOST = "web-1.lab.example"


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_a_server_with_only_a_host_name_shows_and_is_found_by_it(
    tmp_path, registered_fake, size, monkeypatch,  # noqa: F811
) -> None:
    copied = []
    monkeypatch.setattr(
        fleet_values, "copy_text",
        lambda _app, text: copied.append(text) or CopyOutcome.COPIED,
    )
    app = _app(tmp_path)
    async with _running(app, size) as pilot:
        app.screen.query_one("#search_input", Input).value = "web-1.lab"
        await _until(pilot, lambda: _names(app) == [("web-1", "lab")])

        table = app.screen.query_one(InstanceTable)
        table.focus()
        await pilot.pause()
        wide = app.screen.query_one("#fleet_inspector").display
        if wide:
            header = app.screen.query_one("#fleet_inspector_header", Static)
            assert f"{TITLE} · {LAB_HOST}" in str(header.render())
        form = "list" if wide else "line"
        row = app.screen.query_one(f"#fleet_value_{form}_hostname", ValueRow)
        assert row.display
        assert (row.label, row.value) == ("Hostname" if wide else "Host", LAB_HOST)

        # The keys walk onto the new value and copy it.
        app.screen.action_copy_value()
        await pilot.pause()
        step = "down" if wide else "right"
        for _ in range(len(FLEET_FIELDS)):
            if app.screen.focused is row:
                break
            await pilot.press(step)
        assert app.screen.focused is row
        await pilot.press("enter")
        assert copied == [LAB_HOST]


def test_only_a_registered_providers_row_lists_a_hostname(registered_fake) -> None:  # noqa: F811
    row = record_to_row(FAMILY, record("202", "web-1", hostname=LAB_HOST))
    assert instance_values(row)["hostname"] == LAB_HOST
    for other in (
        {"id": "custom-1", "is_custom": True, "hostname": LAB_HOST},
        {"id": "s-1", "is_shared": True, "hostname": LAB_HOST},
    ):
        assert "hostname" not in instance_values(other)


@pytest.mark.asyncio
async def test_an_unusable_account_is_a_notice_only_when_asked(tmp_path) -> None:
    register_provider(
        ProviderDescriptor(FAMILY, TITLE, CAPABILITIES),
        accounts=lambda _config: [ProviderAccount("prod", _broken_backend)],
    )
    try:
        app = _app(tmp_path)

        def warnings() -> int:
            return sum(
                toast.startswith(f"{TITLE} account prod is not available:")
                for toast in app.toasts
            )

        async with _running(app) as pilot:
            for _ in range(2):
                previous = app.screen
                app.switch_screen(InstanceListScreen())
                await _until(pilot, lambda: app.screen is not previous and _idle(app))
                await pilot.pause()
            assert warnings() == 0
            assert "not available" in _notes(app)

            app.screen.action_refresh()
            await _until(pilot, lambda: _idle(app))
            assert warnings() == 1
    finally:
        unregister_provider(FAMILY)
