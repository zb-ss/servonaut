"""Project changes and demo-safe Load Balancer review rendering."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock

import pytest
from textual.widgets import Button, Input, Select, Static, TextArea

from servonaut.screens._hetzner_receipt_acknowledgement import HetznerReceiptAcknowledgement
from servonaut.screens.hetzner_load_balancer_dialogs import HetznerLoadBalancerConfirmation, HetznerLoadBalancerForm
from servonaut.screens.hetzner_load_balancers import HetznerLoadBalancerChoices, HetznerLoadBalancersScreen
from servonaut.services.redaction_service import RedactionService
from tests._async_bounds import wait_until
from tests.test_cloud_screens_multi_account import _config, _registry
from tests.test_workspace_cloud_managers import _CloudApp


def _balancer(identifier: int, name: str) -> dict:
    return {"id": identifier, "name": name, "location": "fsn1", "load_balancer_type": "lb11",
            "services": [], "targets": [], "private_networks": [], "delete_protected": False}


def _app():
    config = _config(ovh_extra=False)
    accounts = _registry(config)
    app = _CloudApp(HetznerLoadBalancersScreen)
    app.config_manager.get.return_value = config
    app.accounts = accounts.registry
    primary, staging = accounts.hetzner["hetzner"], accounts.hetzner["staging"]
    app.hetzner_service = primary
    for service, balancer in ((primary, _balancer(4200051, "private-primary")), (staging, _balancer(4300051, "private-staging"))):
        service.list_load_balancers = AsyncMock(return_value=[balancer])
        service.get_load_balancer = AsyncMock(return_value=balancer)
        service.list_pending_load_balancer_actions = AsyncMock(return_value=[])
        service.list_load_balancer_certificates = AsyncMock(return_value=[{"id": 4300052, "name": "private-certificate"}])
    return app, primary, staging


@pytest.mark.asyncio
async def test_late_load_balancer_inventory_does_not_draw_under_the_new_project() -> None:
    app, primary, staging = _app()
    started, release, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def delayed():
        started.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            await release.wait()
        finally:
            finished.set()
        return [_balancer(4200051, "late-primary")]

    primary.list_load_balancers.side_effect = delayed
    async with app.run_test(size=(100, 30)):
        await asyncio.wait_for(started.wait(), timeout=5)
        screen = app.screen
        assert "Loading load balancers" in str(screen.query_one("#hetzner_load_balancers_status", Static).content)
        screen.query_one("#hetzner_load_balancers_project_select", Select).value = "staging"
        try:
            await wait_until(lambda: screen._selected() == 4300051)
        finally:
            release.set()
        await asyncio.wait_for(finished.wait(), timeout=5)
        assert screen._selected() == 4300051
        staging.get_load_balancer.assert_not_awaited()


@pytest.mark.asyncio
async def test_demo_masks_listener_draft_and_certificate_then_restores_inputs() -> None:
    app, service, _ = _app()
    async with app.run_test(size=(100, 30)):
        screen = app.screen
        manage = screen.query_one("#btn_hetzner_load_balancers_manage", Button)
        await wait_until(lambda: not manage.disabled)
        manage.press()
        await wait_until(lambda: isinstance(app.screen, HetznerLoadBalancerChoices) and app.screen.is_mounted)
        app.screen.query_one("#btn_hetzner_load_balancer_add_service", Button).press()
        await wait_until(lambda: isinstance(app.screen, HetznerLoadBalancerForm) and app.screen.is_mounted)
        form = app.screen
        editor = form.query_one(TextArea)
        choice = form.query_one("#hetzner_load_balancer_certificate", Select)
        choice.value = 4300052
        draft = json.dumps({"protocol": "https", "listen_port": 443, "destination_port": 8080,
                            "health_check": {"protocol": "http", "http": {"domain": "private.example.test"}}})
        editor.load_text(draft)
        app.redaction_service = RedactionService()
        app.demo_mode = True
        form.refresh_after_demo_toggle()
        assert editor.read_only and "private.example.test" not in editor.text and choice.value == 4300052
        assert "private-certificate" not in str(choice.query_one("#label", Static).content)
        app.demo_mode = False
        form.refresh_after_demo_toggle()
        assert not editor.read_only and editor.text == draft and choice.value == 4300052
        form.action_cancel()
        await wait_until(lambda: app.screen is screen)
    service.list_load_balancer_certificates.assert_awaited_once()


@pytest.mark.asyncio
async def test_pending_load_balancer_acknowledgement_requires_typed_review_after_switching_project() -> None:
    app, primary, staging = _app()
    marker = "a" * 32
    receipt = {"operation": "create", "target": "fixture-lb", "status": "unknown", "marker": marker}
    review = {
        "account": "staging", "operation": "create", "target": "fixture-lb/observed/12/renamed/lb11", "marker": marker,
        "confirmation_target": f"staging/load-balancer/create/fixture-lb/observed/12/renamed/lb11/{marker}/acknowledge",
        "overview": {"observed_load_balancer": {"id": 12, "name": "renamed", "load_balancer_type": "lb11"}},
    }
    staging.list_pending_load_balancer_actions.return_value = [receipt]
    staging.prepare_load_balancer_acknowledgement = AsyncMock(return_value=review)
    staging.acknowledge_load_balancer_receipt = AsyncMock(return_value={
        **receipt, "operator_disposition": {"fence_active": False},
    })
    primary.acknowledge_load_balancer_receipt = AsyncMock()
    staging.apply_load_balancer_action = AsyncMock()
    async with app.run_test(size=(100, 30)):
        screen = app.screen
        pending = screen.query_one("#btn_hetzner_load_balancers_pending", Button)
        screen.query_one("#hetzner_load_balancers_project_select", Select).value = "staging"
        await wait_until(lambda: not pending.disabled)
        pending.press()
        await wait_until(lambda: isinstance(app.screen, HetznerLoadBalancerChoices) and app.screen.is_mounted)
        chooser = app.screen
        chooser.query_one("#btn_hetzner_load_balancer_acknowledge", Button).press()
        await wait_until(lambda: isinstance(app.screen, HetznerReceiptAcknowledgement) and app.screen.is_mounted)
        modal = app.screen
        description = modal.query_one("#modal_description", Static).render().plain
        assert "add charges" in description and '"name": "renamed"' in description
        assert "/12/renamed/lb11/" in modal.query_one("#confirm_prompt", Static).render().plain
        confirm = modal.query_one("#btn_confirm", Button)
        assert confirm.disabled
        modal.query_one("#confirm_input", Input).value = review["confirmation_target"]
        await wait_until(lambda: not confirm.disabled)
        confirm.press()
        detail = screen.query_one("#hetzner_load_balancers_detail", Static)
        await wait_until(lambda: "Receipt acknowledged locally." in detail.render().plain)
        assert "unknown" in detail.render().plain

    staging.prepare_load_balancer_acknowledgement.assert_awaited_once_with(marker, account="staging")
    staging.acknowledge_load_balancer_receipt.assert_awaited_once_with(
        marker, account="staging", review=review, confirmation=review["confirmation_target"], surface="tui",
    )
    primary.acknowledge_load_balancer_receipt.assert_not_awaited()
    staging.apply_load_balancer_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_repeat_load_balancer_create_review_shows_duplicate_billing_warning() -> None:
    app, _, _ = _app()
    warning = "The earlier load balancer may already be billed. A repeat may add charges."
    async with app.run_test(size=(100, 30)):
        modal = HetznerLoadBalancerConfirmation("staging", {
            "operation": "create", "load_balancer": _balancer(51, "fixture-lb"),
            "impact": "Creates a billed load balancer.", "repeat_warning": warning,
        })
        app.push_screen(modal)
        await wait_until(lambda: modal.is_mounted)
        description = modal.query_one("#modal_description", Static).render().plain
        assert warning in description
