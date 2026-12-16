"""Native Load Balancer reviews and status at 100×30."""

from __future__ import annotations

import json

import pytest

from e2e.harness import fleet
from e2e.harness.controls import choose
from e2e.harness.load_balancer_fleet import EMPTY, SECOND, SECOND_BALANCER, SECOND_CERTIFICATE, UNAVAILABLE, seed_load_balancers

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

WORKSPACE = "HetznerLoadBalancersScreen"
PICKER = "#hetzner_load_balancers_project_select"
DETAIL = "#hetzner_load_balancers_detail"
MANAGE = "#btn_hetzner_load_balancers_manage"
PENDING = "#btn_hetzner_load_balancers_pending"


async def _open(t) -> None:
    await t.nav("nav_hetzner_manage")
    await t.wait_for_screen("HetznerManagerScreen")
    await t.click("#btn_hetzner_mgr_load_balancers")
    await t.wait_for_screen(WORKSPACE)


async def _manage(t, operation: str) -> None:
    await t.wait_until(lambda: not t.on_screen(MANAGE).disabled, desc="load balancer selected and ready")
    await t.click(MANAGE)
    await t.wait_for_screen("HetznerLoadBalancerChoices")
    await t.click(f"#btn_hetzner_load_balancer_{operation}")


async def _review_form(t) -> None:
    await t.click("#btn_hetzner_load_balancer_review")
    await t.wait_for_screen("HetznerLoadBalancerConfirmation")


async def _confirm(t, word: str) -> None:
    await t.fill("#confirm_input", word)
    await t.wait_until(lambda: not t.on_screen("#btn_confirm").disabled, desc=f"typed {word} accepted")
    await t.click("#btn_confirm")
    await t.wait_for_screen(WORKSPACE)


async def _private_target_form(t) -> None:
    await _manage(t, "add_target")
    await t.wait_for_screen("HetznerLoadBalancerForm")
    await t.fill("#hetzner_load_balancer_server", fleet.HZ_SECOND_WEB_1.name)
    await t.click("#hetzner_load_balancer_private")


async def test_narrow_project_inventory_and_private_target_separate_health(tui, seed, providers) -> None:
    networks = seed_load_balancers(seed, providers)
    async with tui(size=(100, 30)) as t:
        await _open(t)
        await choose(t, PICKER, EMPTY)
        await t.wait_for_text("No load balancers in this project.", screen_only=True)
        await choose(t, PICKER, UNAVAILABLE)
        await t.wait_for_text("Could not load load balancers.", screen_only=True)
        await choose(t, PICKER, SECOND)
        await _private_target_form(t)
        await t.click("#btn_hetzner_load_balancer_review")
        await t.wait_for_text("Could not complete the load balancer operation.", screen_only=True)
        assert "need ready memberships in a shared network" in t.on_screen("#hetzner_load_balancers_status").render().plain
        assert providers.mutations("hetzner") == []

        await _manage(t, "attach_network")
        await t.wait_for_screen("HetznerLoadBalancerForm")
        await choose(t, "#hetzner_load_balancer_network", lambda label: str(networks.second_network) in label)
        await t.fill("#hetzner_load_balancer_ip", "10.48.1.21")
        await _review_form(t)
        assert "10.48.1.21" in t.on_screen("#modal_description").render().plain
        await _confirm(t, "attach")

        await _manage(t, "add_service")
        await t.wait_for_screen("HetznerLoadBalancerForm")
        await choose(t, "#hetzner_load_balancer_certificate", "app-cert")
        t.on_screen("#hetzner_load_balancer_service").load_text(json.dumps({
            "protocol": "https", "listen_port": 443, "destination_port": 8080,
        }))
        await _review_form(t)
        description = t.on_screen("#modal_description").render().plain
        assert "Proposed listener" in description and str(SECOND_CERTIFICATE) in description
        await _confirm(t, "add")

        await _private_target_form(t)
        await _review_form(t)
        review = t.on_screen("#modal_description").render().plain
        assert "Shared private network memberships" in review and "10.48.1.20" in review
        await _confirm(t, "add")
        detail = t.on_screen(DETAIL)
        await t.wait_until(lambda: "Observed target health" in detail.render().plain, desc="independent target health")
        assert "Add target · success" in detail.render().plain and "unhealthy" in detail.render().plain

    assert [(request["account"], request["api_path"]) for request in providers.mutations("hetzner")] == [
        (SECOND, f"/load_balancers/{SECOND_BALANCER}/actions/attach_to_network"),
        (SECOND, f"/load_balancers/{SECOND_BALANCER}/actions/add_service"),
        (SECOND, f"/load_balancers/{SECOND_BALANCER}/actions/add_target"),
    ]


async def test_narrow_accepted_deletion_remains_pending_until_readback(tui, seed, providers) -> None:
    seed_load_balancers(seed, providers)
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(pending=True, legacy_delete=True)
    async with tui(size=(100, 30)) as t:
        await _open(t)
        await choose(t, PICKER, SECOND)
        await _manage(t, "delete")
        await t.wait_for_screen("HetznerLoadBalancerConfirmation")
        await t.wait_for_text("Deleting this Load Balancer", screen_only=True)
        assert "stops routing traffic" in t.on_screen("#modal_description").render().plain
        await _confirm(t, "delete")
        detail = t.on_screen(DETAIL)
        await t.wait_until(lambda: "Deletion pending" in detail.render().plain, desc="accepted deletion tracked")
        assert "Request · Accepted" in detail.render().plain
        await t.wait_until(lambda: not t.on_screen(PENDING).disabled, desc="pending deletion can be checked")
        assert t.on_screen(MANAGE).disabled
        [action_id] = project.actions
        project.settle_load_balancer_action(action_id)
        await t.click(PENDING)
        await t.wait_for_screen("HetznerLoadBalancerChoices")
        await t.click("#btn_hetzner_load_balancer_check_status")
        await t.wait_for_screen(WORKSPACE)
        await t.wait_until(lambda: "Delete load balancer · success" in detail.render().plain, desc="resource absence verified")
    assert [(request["account"], request["method"], request["api_path"]) for request in providers.mutations("hetzner")] == [
        (SECOND, "DELETE", f"/load_balancers/{SECOND_BALANCER}"),
    ]
