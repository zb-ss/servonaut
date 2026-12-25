"""The power card of a registered provider's server."""

from __future__ import annotations

from contextlib import asynccontextmanager
from unittest.mock import MagicMock, patch

import pytest
from textual.widgets import Button, Static

from servonaut.providers.contract import ErrorCode, PowerAction, ProviderError
from servonaut.providers.descriptors import (
    ProviderAccount,
    ProviderDescriptor,
    register_provider,
    unregister_provider,
)
from servonaut.screens import _power_adapter
from servonaut.screens.power_confirm import PowerActionConfirmModal
from servonaut.screens.server_actions import ServerActionsScreen
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.services.aws_audit import AWSAuditLogger
from servonaut.widgets.action_button import ActionButton
from tests._async_bounds import wait_until
from tests._native_actions import click_action
from tests.contract_fakes import (
    CAPABILITIES,
    FakeBackend,
    fake_provider,
    record,
    use_private_caches,
    without_builtin,
)
from tests.test_workflow_navigation_bridges import _make_cloud_host


@pytest.fixture(autouse=True)
def _private_caches(tmp_path, monkeypatch) -> None:
    use_private_caches(monkeypatch, tmp_path)


@asynccontextmanager
async def _server_actions(state: str = "running", family: str = "examplecloud"):
    """The screen of the first server the registered *family* lists."""
    host = _make_cloud_host(lambda: ServerActionsScreen(row))
    host.accounts = AccountRegistry(host.config_manager.get())
    rows = await host.accounts.fleet(family).fetch_instances_cached()
    row = rows[0]
    assert row["state"] == state
    host.instances = [row]
    host._instances_pristine = [dict(row)]
    host.aws_audit = MagicMock(spec=AWSAuditLogger)
    async with host.run_test(size=(160, 50)) as pilot:
        await wait_until(
            lambda: isinstance(host.screen, ServerActionsScreen) and host.screen.is_mounted
        )
        await pilot.pause()
        yield host, host.screen, pilot


def _servers(state: str = "running") -> dict:
    return {"prod": [record("101", "web-1", state=state, public_ip="9.9.9.9")]}


def _card_buttons(screen) -> list:
    return [button.id for button in screen.query("#sa-provider ActionButton")]


async def _press(pilot, selector: str) -> None:
    button = pilot.app.screen.query_one(selector, Button)
    button.scroll_visible(animate=False, immediate=True)
    button.focus(scroll_visible=False)
    await pilot.pause()
    await click_action(pilot, selector)


async def _question(app) -> str:
    await wait_until(
        lambda: isinstance(app.screen, PowerActionConfirmModal) and app.screen.is_mounted
    )
    return app.screen.message.plain


def _notices(app) -> list:
    return [message for message, _ in app.captured_notes]


@pytest.mark.asyncio
async def test_reboot_asks_calls_the_native_id_and_waits_until_running() -> None:
    capabilities = frozenset(("list", "state", "power.reboot"))
    with fake_provider(capabilities, _servers()) as fake:
        backend = fake.backends["prod"]
        backend.states = ["pending", "running"]
        async with _server_actions() as (app, screen, pilot):
            await wait_until(lambda: bool(screen.query("#btn_power_reboot")))
            title = screen.query_one("#sa-provider .sa-card-title", Static)
            assert title.content.plain == "ExampleCloud"
            assert _card_buttons(screen) == ["btn_power_reboot"]

            with patch.object(screen, "_power_poll_bounds", return_value=(0.0, 10.0)):
                await _press(pilot, "#btn_power_reboot")
                assert await _question(app) == (
                    "Reboot web-1 (ExampleCloud)?\n\n"
                    "Active sessions will disconnect while the server restarts."
                )
                assert backend.power_calls == []
                await click_action(pilot, "#btn_power_confirm_yes")
                await wait_until(lambda: "Reboot sent to web-1." in _notices(app))

            assert backend.power_calls == [("101", PowerAction.REBOOT)]
            assert backend.state_calls == ["101", "101"]
            assert screen._instance["state"] == "running"
            assert app.aws_audit.method_calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(("state", "action", "key"), [
    ("stopped", "start", "g"), ("running", "stop", "x"), ("running", "reboot", "X"),
])
async def test_each_power_key_is_shown_and_presses_its_button(state, action, key) -> None:
    with fake_provider(servers=_servers(state)) as fake:
        async with _server_actions(state) as (app, screen, pilot):
            await wait_until(lambda: bool(screen.query(f"#btn_power_{action}")))
            button = screen.query_one(f"#btn_power_{action}", ActionButton)
            assert button.label.plain.split() == [action.capitalize(), f"▐{key}▌"]

            await pilot.press(key)
            assert (await _question(app)).startswith(f"{action.capitalize()} web-1 (ExampleCloud)?")
            assert fake.backends["prod"].power_calls == []


@pytest.mark.asyncio
async def test_start_asks_first_and_declining_calls_nothing() -> None:
    with fake_provider(servers=_servers("stopped")) as fake:
        backend = fake.backends["prod"]
        async with _server_actions("stopped") as (app, screen, pilot):
            await wait_until(lambda: bool(screen.query("#btn_power_start")))
            await _press(pilot, "#btn_power_start")
            assert "This server will be powered on." in await _question(app)
            await click_action(pilot, "#btn_power_confirm_no")
            await wait_until(lambda: app.screen is screen)

            assert backend.power_calls == []


@pytest.mark.asyncio
async def test_a_backend_error_is_shown_as_text_and_leaves_the_buttons_usable() -> None:
    with fake_provider(servers=_servers()) as fake:
        backend = fake.backends["prod"]
        async with _server_actions() as (app, screen, pilot):
            await wait_until(lambda: bool(screen.query("#btn_power_stop")))
            backend.fail_with = ProviderError(ErrorCode.PERMISSION_DENIED, "No [b]rights[/b]")
            await _press(pilot, "#btn_power_stop")
            await _question(app)
            await click_action(pilot, "#btn_power_confirm_yes")
            await wait_until(lambda: bool(app.captured_notes))

            message, options = app.captured_notes[-1]
            assert message == "Could not stop web-1: No [b]rights[/b]"
            assert options == {"severity": "error", "markup": False}
            await wait_until(
                lambda: not screen.query_one("#btn_power_stop", ActionButton).disabled
            )
            assert not screen.query_one("#btn_power_reboot", ActionButton).disabled


@pytest.mark.asyncio
async def test_without_the_state_capability_nothing_is_read() -> None:
    capabilities = frozenset(("list", "power.stop"))
    with fake_provider(capabilities, _servers()) as fake:
        backend = fake.backends["prod"]
        async with _server_actions() as (app, screen, pilot):
            await wait_until(lambda: bool(screen.query("#btn_power_stop")))
            await _press(pilot, "#btn_power_stop")
            await _question(app)
            await click_action(pilot, "#btn_power_confirm_yes")
            await wait_until(lambda: "Stop sent to web-1." in _notices(app))

            assert backend.power_calls == [("101", PowerAction.STOP)]
            assert backend.state_calls == []


@pytest.mark.asyncio
async def test_shutting_down_is_shown_as_still_moving() -> None:
    with fake_provider(servers=_servers("shutting-down")) as fake:
        backend = fake.backends["prod"]
        async with _server_actions("shutting-down") as (_app, screen, _pilot):
            await wait_until(lambda: bool(backend.state_calls))
            assert screen.query_one("#sa-provider").display is True
            for button in screen.query("#sa-provider ActionButton"):
                assert button.disabled
                assert button.tooltip == "Server is currently shutting-down."


class _ReleasesAddress(_power_adapter.ContractPowerAdapter):
    def provider_confirmation(self, action: str, server: str):
        if action == "stop":
            return "Stopping {server} can release its public IP.".format(server=server)
        return None


@pytest.mark.asyncio
async def test_a_built_in_providers_sentence_reaches_the_question(monkeypatch) -> None:
    monkeypatch.setitem(_power_adapter.BUILTIN_ADAPTERS, "gcp", _ReleasesAddress)
    backend = FakeBackend([record("101", "web-1", public_ip="9.9.9.9")])
    # The app's own registration would read real accounts; a fake stands in.
    with without_builtin("gcp"):
        register_provider(
            ProviderDescriptor("gcp", "Google Cloud", CAPABILITIES),
            accounts=lambda _config: [ProviderAccount("main", lambda: backend)],
            builtin=True,
        )
        try:
            async with _server_actions(family="gcp") as (app, screen, pilot):
                await wait_until(lambda: bool(screen.query("#btn_power_stop")))
                await _press(pilot, "#btn_power_stop")

                assert "Stopping web-1 can release its public IP." in await _question(app)
                await click_action(pilot, "#btn_power_confirm_no")
        finally:
            unregister_provider("gcp")


@pytest.mark.asyncio
async def test_the_project_is_on_the_page_and_in_the_question() -> None:
    backend = FakeBackend([
        record("101", "web-1", tags={"gcp-project": "example-shop", "env": "prod"}),
    ])
    with without_builtin("gcp"):
        register_provider(
            ProviderDescriptor("gcp", "Google Cloud", CAPABILITIES, project_tag="gcp-project"),
            accounts=lambda _config: [ProviderAccount("main", lambda: backend)],
            builtin=True,
        )
        try:
            async with _server_actions(family="gcp") as (app, screen, pilot):
                await wait_until(lambda: bool(screen.query("#btn_power_stop")))
                assert "Project: example-shop" in screen._server_info_text.plain
                assert "Resource group" not in screen._server_info_text.plain
                short_card = screen._server_info_sections(short=True)[1]
                assert short_card.plain.splitlines() == [
                    "Identity", "Instance ID: gcp-101", "Project: example-shop",
                ]
                await _press(pilot, "#btn_power_stop")

                assert "(Google Cloud, example-shop)?" in await _question(app)
                await click_action(pilot, "#btn_power_confirm_no")
        finally:
            unregister_provider("gcp")


@pytest.mark.asyncio
async def test_the_resource_group_is_on_the_page_and_in_the_question() -> None:
    backend = FakeBackend([record("101", "web-1", tags={
        "azure-subscription": "sub-a", "azure-resource-group": "rg-web",
    })])
    with without_builtin("azure"):
        register_provider(
            ProviderDescriptor(
                "azure", "Azure", CAPABILITIES,
                project_tag="azure-subscription", group_tag="azure-resource-group",
                project_is_subscription=True,
            ),
            accounts=lambda _config: [ProviderAccount("main", lambda: backend)],
            builtin=True,
        )
        try:
            async with _server_actions(family="azure") as (app, screen, pilot):
                await wait_until(lambda: bool(screen.query("#btn_power_stop")))
                assert "Resource group: rg-web" in screen._server_info_text.plain
                assert "Subscription: sub-a" in screen._server_info_text.plain
                assert "Project" not in screen._server_info_text.plain
                short_card = screen._server_info_sections(short=True)[1].plain
                assert "Resource group: rg-web" in short_card
                await _press(pilot, "#btn_power_stop")

                assert "(Azure, sub-a, rg-web)?" in await _question(app)
                await click_action(pilot, "#btn_power_confirm_no")
        finally:
            unregister_provider("azure")


UNREPORTED = "The provider did not report the state of this server."


def _assert_all_available(screen) -> None:
    buttons = list(screen.query("#sa-provider ActionButton"))
    assert [button.id for button in buttons] == [
        "btn_power_start", "btn_power_stop", "btn_power_reboot",
    ]
    for button in buttons:
        assert not button.disabled
        assert button.tooltip == UNREPORTED


@pytest.mark.asyncio
async def test_an_unknown_state_is_read_once_when_the_card_opens() -> None:
    with fake_provider(servers=_servers("unknown")) as fake:
        backend = fake.backends["prod"]
        backend.states = ["running"]
        async with _server_actions("unknown") as (_app, screen, pilot):
            await wait_until(lambda: screen._instance["state"] == "running")
            await pilot.pause()

            assert backend.state_calls == ["101"]
            assert screen.query_one("#btn_power_start", ActionButton).disabled
            assert not screen.query_one("#btn_power_stop", ActionButton).disabled


@pytest.mark.asyncio
async def test_a_state_that_stays_unknown_rules_no_action_out() -> None:
    with fake_provider(servers=_servers("unknown")) as fake:
        backend = fake.backends["prod"]
        async with _server_actions("unknown") as (app, screen, pilot):
            await wait_until(lambda: bool(backend.state_calls))
            await pilot.pause()
            assert backend.state_calls == ["101"]
            _assert_all_available(screen)

            backend.states = ["unknown", "stopped"]
            with patch.object(screen, "_power_poll_bounds", return_value=(0.0, 10.0)):
                await _press(pilot, "#btn_power_stop")
                assert "This server will shut down" in await _question(app)
                await click_action(pilot, "#btn_power_confirm_yes")
                await wait_until(lambda: "Stopped web-1." in _notices(app))

            assert backend.power_calls == [("101", PowerAction.STOP)]


@pytest.mark.asyncio
async def test_an_unknown_state_nothing_can_read_leaves_the_actions_available() -> None:
    capabilities = frozenset(("list", "power.start", "power.stop", "power.reboot"))
    with fake_provider(capabilities, _servers("unknown")) as fake:
        backend = fake.backends["prod"]
        async with _server_actions("unknown") as (app, screen, pilot):
            await wait_until(lambda: bool(screen.query("#btn_power_reboot")))
            await pilot.pause()
            _assert_all_available(screen)

            await _press(pilot, "#btn_power_reboot")
            await _question(app)
            await click_action(pilot, "#btn_power_confirm_yes")
            await wait_until(lambda: "Reboot sent to web-1." in _notices(app))

            assert backend.power_calls == [("101", PowerAction.REBOOT)]
            assert backend.state_calls == []
