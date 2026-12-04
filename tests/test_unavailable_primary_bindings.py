"""An unusable primary account with a usable extra one: audit and bindings."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from textual.widgets import Button

from servonaut.app import ServonautApp
from servonaut.config.schema import AppConfig, OVHAccount
from servonaut.screens._provider_accounts import with_account
from servonaut.screens.hetzner_manager import HetznerManagerScreen
from servonaut.screens.power_confirm import PowerActionConfirmModal
from servonaut.services.accounts import AccountRegistry
from servonaut.widgets.action_button import ActionButton
from tests.test_power_action_confirm import (
    ManagerHost, _hetzner_service, _open, _wait_for,
)


def _registry_without_ovh_primary() -> AccountRegistry:
    """OVH enabled, the provider block has no credentials, account 'ca' does."""
    config = AppConfig()
    config.ovh.enabled = True
    config.ovh.accounts = [
        OVHAccount(
            label="ca", endpoint="ovh-ca",
            application_key="k", application_secret="s", consumer_key="c",
        )
    ]
    return AccountRegistry(config)


def test_the_setup_is_an_unusable_primary_with_a_usable_extra():
    registry = _registry_without_ovh_primary()
    assert [r.label for r in registry.accounts("ovh")] == ["ca"]
    assert registry.is_multi("ovh")
    assert registry.default_service("ovh") is None


def test_audit_details_name_the_account_while_the_primary_is_unavailable():
    app = SimpleNamespace(accounts=_registry_without_ovh_primary())
    assert with_account(app, "ovh", "ca", {"ip": "10.0.0.1"}) == {
        "ip": "10.0.0.1", "account": "ca",
    }


def test_changes_in_the_extra_ovh_account_are_audited():
    app = SimpleNamespace(accounts=_registry_without_ovh_primary(), aws_service=None)
    ServonautApp._bind_provider_aliases(app)
    assert app.ovh_service is None
    assert app.ovh_audit is not None


def test_nothing_is_audited_without_a_usable_ovh_account():
    app = SimpleNamespace(accounts=AccountRegistry(AppConfig()), aws_service=None)
    ServonautApp._bind_provider_aliases(app)
    assert app.ovh_audit is None


@pytest.mark.asyncio
async def test_hetzner_power_off_key_asks_first():
    """p is the Power off button: it asks with No focused and sends nothing before Yes."""
    app = ManagerHost()
    app.hetzner_service = _hetzner_service()
    async with app.run_test(size=(160, 48)) as pilot:
        screen = HetznerManagerScreen()
        await _open(app, pilot, screen, "hetzner_mgr_table")
        button = screen.query_one("#btn_hetzner_mgr_power_off", ActionButton)
        await _wait_for(pilot, lambda: not button.disabled, "power off enabled")
        assert "\u2590p\u258c" in button.render().plain
        await pilot.press("p")
        await _wait_for(pilot, lambda: isinstance(app.screen, PowerActionConfirmModal), "the question")
        await _wait_for(pilot, lambda: app.focused is not None, "focus")
        assert app.focused.id == "btn_power_confirm_no"
        app.hetzner_service.power_off.assert_not_awaited()
        app.screen.query_one("#btn_power_confirm_yes", Button).press()
        await _wait_for(pilot, lambda: app.hetzner_service.power_off.await_count == 1, "power off")


@pytest.mark.asyncio
async def test_hetzner_power_off_key_is_refused_like_the_disabled_button():
    app = ManagerHost()
    app.hetzner_service = _hetzner_service(state="off")
    async with app.run_test(size=(160, 48)) as pilot:
        screen = HetznerManagerScreen()
        await _open(app, pilot, screen, "hetzner_mgr_table")
        assert screen.query_one("#btn_hetzner_mgr_power_off", Button).disabled
        await pilot.press("p")
        await pilot.pause(0.1)
        assert app.screen is screen
        app.hetzner_service.power_off.assert_not_awaited()
