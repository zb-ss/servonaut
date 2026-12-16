"""Exercise Load Balancer operations through actual hcloud transport and the loopback API."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from uuid import uuid4

import pytest
from hcloud import APIException

from e2e.harness import fleet
from e2e.harness.fake_providers.hetzner import token_for
from e2e.harness.fake_providers.hetzner_networks import NetworkProblem, SeedNetworkMember
from e2e.harness.load_balancer_fleet import (
    BALANCER_NAME, EMPTY, PRIMARY, PRIMARY_BALANCER, PRIMARY_CERTIFICATE, SECOND, SECOND_BALANCER,
    SECOND_CERTIFICATE, UNAVAILABLE, seed_load_balancers,
)
from servonaut.config.schema import HetznerConfig
from servonaut.services import hetzner_load_balancers
from servonaut.services.hetzner_load_balancer_api import LOAD_BALANCER_MARKER
from servonaut.services.hetzner_service import HetznerService
from servonaut.utils import hetzner_recovery_acknowledgement

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]
CREATE = {"name": "new-edge", "load_balancer_type": "lb11", "location": "hel1"}
SERVER = fleet.HZ_SECOND_WEB_1
LISTENER = {
    "protocol": "https", "listen_port": 443, "destination_port": 8000,
    "http": {"certificates": [SECOND_CERTIFICATE]},
    "health_check": {"protocol": "http", "port": 8000, "interval": 15,
                     "http": {"path": "/ready", "status_codes": ["2??"]}},
}


class InterruptedSubmission(BaseException):
    """An exit before the submitting process can write its result."""


@pytest.fixture
def lb_cloud(seed, providers, monkeypatch):
    from servonaut.config import manager

    networks = seed_load_balancers(seed, providers)
    directory = seed.config_path.parent
    monkeypatch.setattr(manager, "CONFIG_DIR", directory)
    base = HetznerConfig(enabled=True, audit_path=str(directory / "load-balancer-audit.jsonl"))
    project_ids = {project: uuid4().hex for project in (PRIMARY, SECOND, EMPTY, UNAVAILABLE)}

    def service(account: str = SECOND, *, token: str | None = None) -> HetznerService:
        config = replace(
            base, label=account, api_token=token_for(account) if token is None else token,
            recovery_project_id=project_ids[account],
        )
        return HetznerService(config, allow_ambient_token=False)

    return networks, service


async def _apply(project: HetznerService, operation: str, **arguments):
    review = await project.prepare_load_balancer_action(operation, **arguments)
    return await project.apply_load_balancer_action(operation, expected=review, **arguments)


@pytest.mark.parametrize("matching_network", [True, False])
async def test_documented_detach_action_requires_exact_network_and_both_membership_views(
    lb_cloud, providers, monkeypatch, matching_network,
):
    networks, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    args = {"load_balancer_id": SECOND_BALANCER, "network_id": networks.second_network}
    assert (await _apply(factory(), "attach_network", **args))["status"] == "success"

    start = project._action

    def documented_response(command, resource_id, resource_type="server"):
        action = start(command, resource_id, resource_type)
        if command == "detach_from_network":
            network_id = networks.second_network if matching_network else networks.primary_network
            action["resources"] = [{"type": "server", "id": SERVER.server_id}, {"type": "network", "id": network_id}]
        return action

    monkeypatch.setattr(project, "_action", documented_response)
    project.plan_load_balancer_action(pending=True)
    result = await _apply(factory(), "detach_network", **args)
    assert result["accepted"] is True and result["status"] == "pending"
    assert result["load_balancer_id"] == SECOND_BALANCER
    assert (result["action_id"] is not None) is matching_network
    action_id = next(key for key, row in project.actions.items() if row["command"] == "detach_from_network")
    member = project.networks.members[networks.second_network]["load_balancer", SECOND_BALANCER]
    project.settle_load_balancer_action(action_id)

    async def checked():
        return await factory().get_load_balancer_action_status("detach_network", SECOND_BALANCER, marker=result["marker"])

    with project._lock:
        project.networks.members[networks.second_network]["load_balancer", SECOND_BALANCER] = member
    assert (await checked())["status"] == "pending"
    with project._lock:
        del project.networks.members[networks.second_network]["load_balancer", SECOND_BALANCER]
    completed = await checked()
    assert completed["status"] == ("success" if matching_network else "pending")
    assert completed["load_balancer_id"] == SECOND_BALANCER
    assert len(providers.mutations("hetzner")) == 2


@pytest.mark.parametrize("http_status, code", [(403, "not_found"), (404, "unknown_route")])
async def test_lb_detach_recovers_terminal_action_when_original_network_is_deleted(
    lb_cloud, providers, monkeypatch, http_status, code,
):
    networks, factory = lb_cloud
    service = factory()
    project = providers.hetzner_projects.get(SECOND)
    network_id = networks.second_network
    args = {"load_balancer_id": SECOND_BALANCER, "network_id": network_id}
    assert (await _apply(service, "attach_network", **args))["status"] == "success"
    project.plan_load_balancer_action(pending=True)
    pending = await _apply(service, "detach_network", **args)
    action_id, marker = pending["action_id"], pending["marker"]

    async def status(selected=service):
        return await selected.get_load_balancer_action_status(
            "detach_network", SECOND_BALANCER, marker=marker,
        )

    # Simulate the operator deleting the network through the original project
    # before Servonaut gets another response from the detach action endpoint.
    client = service._get_image_action_client()
    await asyncio.to_thread(client.request, method="DELETE", url=f"/networks/{network_id}")
    running = await status()
    assert (running["status"], running["action_status"]) == ("pending", "running")
    with pytest.raises(ValueError, match="project connection"):
        await status(factory(PRIMARY))

    project.settle_load_balancer_action(action_id)
    require = project.networks.require

    def unverified_read(identifier):
        if identifier == network_id:
            raise NetworkProblem("Fixture network read unavailable", status=http_status, code=code)
        return require(identifier)

    with monkeypatch.context() as patch:
        patch.setattr(project.networks, "require", unverified_read)
        unresolved = await status()
        assert (unresolved["status"], unresolved["action_status"], unresolved["action_id"]) == (
            "pending", "success", action_id,
        )
        assert (await service.list_pending_load_balancer_actions())[0] == unresolved

    resolved = await status()
    assert (resolved["status"], resolved["action_status"], resolved["action_id"]) == ("success", "success", action_id)
    assert resolved["accepted"] is True and await service.list_pending_load_balancer_actions() == []
    assert len(providers.mutations("hetzner")) == 3


async def test_manual_lb_ack_preserves_unknown_and_allows_fresh_paid_review(lb_cloud, providers):
    _, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(lose_response=True)
    original = await _apply(factory(), "create", **CREATE)
    marker = original["marker"]
    assert original["status"] == "unknown" and original["accepted"] is None
    (first_post,) = providers.mutations("hetzner")
    before = providers.requests("hetzner", account=PRIMARY)
    with pytest.raises(ValueError, match="project connection") as denied:
        await factory(PRIMARY).prepare_load_balancer_acknowledgement(marker, account=PRIMARY)
    assert marker not in str(denied.value) and providers.requests("hetzner", account=PRIMARY) == before

    service = factory()
    review = await service.prepare_load_balancer_acknowledgement(marker, account=SECOND)
    original_resource = next(row for row in project.load_balancers.by_id.values() if row["name"] == CREATE["name"])
    with project._lock:
        original_resource["name"] = "renamed-edge"

    async def acknowledge(expected):
        return await service.acknowledge_load_balancer_receipt(
            marker, account=SECOND, review=expected, confirmation=expected["confirmation_target"], surface="cli",
        )

    with pytest.raises(ValueError, match="changed"):
        await acknowledge(review)
    with pytest.raises(ValueError, match="earlier Load Balancer change"):
        await service.prepare_load_balancer_action("create", **CREATE)
    refreshed = await service.prepare_load_balancer_acknowledgement(marker, account=SECOND)
    assert refreshed["overview"]["observed_load_balancer"] == {
        "id": original_resource["id"], "name": "renamed-edge", "load_balancer_type": "lb11", "location": "hel1",
    }
    assert f"/observed/{original_resource['id']}/renamed-edge/lb11/" in refreshed["confirmation_target"]
    disposition = await acknowledge(refreshed)
    assert (disposition["status"], disposition["accepted"], disposition["action_id"], disposition["load_balancer_id"]) == (
        "unknown", None, None, None,
    )
    assert disposition["operator_disposition"]["observed_ids"] == [original_resource["id"]]
    assert not disposition["operator_disposition"]["fence_active"]
    assert await factory().get_load_balancer_action_status("create", CREATE["name"], marker=marker) == disposition
    assert await factory().list_pending_load_balancer_actions() == []
    fresh = await factory().prepare_load_balancer_action("create", **CREATE)
    assert fresh["marker"] != marker and fresh["price"]["monthly_price_gross"] == "7.18"
    assert "already have happened and be billed" in fresh["repeat_warning"]
    assert providers.mutations("hetzner") == [first_post]


async def test_lb_repeat_after_token_rotation_requires_fresh_quote_and_preserves_scope(lb_cloud, providers):
    _, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(lose_response=True)
    original_service = factory()
    receipt = await _apply(original_service, "create", **CREATE)
    marker = receipt["marker"]
    with project._lock:
        candidate = next(row for row in project.load_balancers.by_id.values() if row["name"] == CREATE["name"])
        candidate["name"] = "renamed-edge"
    review = await original_service.prepare_load_balancer_acknowledgement(marker, account=SECOND)
    await original_service.acknowledge_load_balancer_receipt(
        marker, account=SECOND, review=review, confirmation=review["confirmation_target"], surface="cli",
    )

    token = "rotated-test-token"
    providers.hetzner_projects.rotate_token(SECOND, token)
    rotated = factory(token=token)
    with pytest.raises(ValueError, match="project connection"):
        await rotated.get_load_balancer_action_status("create", CREATE["name"], marker=marker)
    unrelated = await factory(PRIMARY).prepare_load_balancer_action("create", **CREATE)
    assert "repeat_warning" not in unrelated

    project.load_balancers.fail_price = True
    with pytest.raises(ValueError, match="current hourly and monthly quote"):
        await rotated.prepare_load_balancer_action("create", **CREATE)
    project.load_balancers.fail_price = False
    preview = await rotated.prepare_load_balancer_action("create", **CREATE)
    assert preview["price"]["monthly_price_gross"] == "7.18"
    assert "already have happened and be billed" in preview["repeat_warning"]
    assert str(candidate["id"]) not in preview["repeat_warning"] and marker not in preview["repeat_warning"]
    project.load_balancers.fail_price = True
    with pytest.raises(ValueError, match="current hourly and monthly quote"):
        await rotated.apply_load_balancer_action("create", expected=preview, **CREATE)
    assert len(providers.mutations("hetzner")) == 1


async def test_interrupted_lb_delete_remains_unconfirmed_and_can_be_acknowledged(lb_cloud, providers, monkeypatch):
    _, factory = lb_cloud
    service = factory()
    args = {"load_balancer_id": SECOND_BALANCER}
    review = await service.prepare_load_balancer_action("delete", **args)
    marker = review["marker"]
    with pytest.raises(ValueError, match="project connection"):
        await service.prepare_load_balancer_acknowledgement(marker, account=SECOND)

    def interrupt(*args, **kwargs):
        raise InterruptedSubmission

    monkeypatch.setattr(hetzner_load_balancers, "write_request", interrupt)
    with pytest.raises(InterruptedSubmission):
        await service.apply_load_balancer_action("delete", expected=review, **args)
    [pending] = await service.list_pending_load_balancer_actions()
    assert pending["status"] == "unknown" and pending["accepted"] is None

    acknowledgement = await service.prepare_load_balancer_acknowledgement(marker, account=SECOND)
    result = await service.acknowledge_load_balancer_receipt(
        marker, account=SECOND, review=acknowledgement,
        confirmation=acknowledgement["confirmation_target"], surface="cli",
    )
    assert result["status"] == "unknown" and result["accepted"] is None
    assert result["operator_disposition"]["fence_active"] is False
    assert await service.list_pending_load_balancer_actions() == []
    assert providers.mutations("hetzner") == []


@pytest.mark.parametrize("operation, arguments", [
    ("create", CREATE),
    ("delete", {"load_balancer_id": SECOND_BALANCER}),
])
async def test_lb_lost_action_id_keeps_fence_during_running_work_and_incomplete_reads(
    lb_cloud, providers, operation, arguments,
):
    _, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(pending=True, lose_response=True)
    service = factory()
    receipt = await _apply(service, operation, **arguments)
    marker = receipt["marker"]
    [action_id] = project.load_balancers.pending
    assert receipt["status"] == "unknown" and receipt["action_id"] is None
    with pytest.raises(ValueError, match="still running"):
        await service.prepare_load_balancer_acknowledgement(marker, account=SECOND)

    # A failed delete leaves its original resource available for acknowledgement.
    project.settle_load_balancer_action(action_id, failed=operation == "delete")
    project.load_balancers.incomplete_action_list = True
    with pytest.raises(ValueError, match="incomplete"):
        await service.prepare_load_balancer_acknowledgement(marker, account=SECOND)
    project.load_balancers.incomplete_action_list = False
    review = await service.prepare_load_balancer_acknowledgement(marker, account=SECOND)

    async def acknowledge():
        return await service.acknowledge_load_balancer_receipt(
            marker, account=SECOND, review=review, confirmation=review["confirmation_target"], surface="cli",
        )

    project.load_balancers.action_list_error = True
    with pytest.raises(ValueError, match="Could not verify the running Load Balancer actions"):
        await acknowledge()
    [pending] = await service.list_pending_load_balancer_actions()
    assert pending["marker"] == marker
    project.load_balancers.action_list_error = False
    assert (await acknowledge())["status"] == "unknown"
    assert len(providers.mutations("hetzner")) == 1


async def test_lb_delete_absence_cannot_release_a_lost_running_action(lb_cloud, providers):
    _, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(pending=True, lose_response=True)
    service = factory()
    receipt = await _apply(service, "delete", load_balancer_id=SECOND_BALANCER)
    [action_id] = project.load_balancers.pending
    with project._lock:
        balancer = project.load_balancers.by_id.pop(SECOND_BALANCER)

    async def status():
        return await service.get_load_balancer_action_status("delete", SECOND_BALANCER, marker=receipt["marker"])

    assert (await status())["status"] == "unknown"
    assert len(await service.list_pending_load_balancer_actions()) == 1
    with project._lock:
        project.load_balancers.by_id[SECOND_BALANCER] = balancer
    project.settle_load_balancer_action(action_id)
    assert (await status())["status"] == "absent"
    assert await service.list_pending_load_balancer_actions() == []


async def test_renamed_lb_preserves_terminal_action_and_requires_observed_identity(lb_cloud, providers):
    _, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(pending=True)
    service = factory()
    pending = await _apply(service, "create", **CREATE)
    marker, identifier, action_id = (pending[key] for key in ("marker", "load_balancer_id", "action_id"))
    with pytest.raises(ValueError, match="recorded Load Balancer action status"):
        await service.prepare_load_balancer_acknowledgement(marker, account=SECOND)
    project.settle_load_balancer_action(action_id)
    with project._lock:
        project.load_balancers.by_id[identifier]["name"] = "new-console-name"
    observed = await service.get_load_balancer_action_status("create", CREATE["name"], marker=marker)
    assert (observed["status"], observed["action_status"], observed["action_id"]) == ("pending", "success", action_id)
    assert observed["accepted"] is True and observed["load_balancer_id"] == identifier

    review = await service.prepare_load_balancer_acknowledgement(marker, account=SECOND)
    exact = review["confirmation_target"]
    assert f"/observed/{identifier}/new-console-name/lb11/" in exact
    assert review["overview"]["reviewed_price"]["monthly_price_gross"] == "7.18"
    with pytest.raises(ValueError, match="did not match"):
        await service.acknowledge_load_balancer_receipt(
            marker, account=SECOND, review=review, confirmation=exact.replace("new-console-name", CREATE["name"]),
            surface="cli",
        )
    disposed = await service.acknowledge_load_balancer_receipt(
        marker, account=SECOND, review=review, confirmation=exact, surface="cli",
    )
    assert {key: value for key, value in disposed.items() if key != "operator_disposition"} == observed
    assert disposed["operator_disposition"]["observed_ids"] == [identifier]
    assert (await service.prepare_load_balancer_action("delete", load_balancer_id=identifier))["load_balancer"]["id"] == identifier
    assert len(providers.mutations("hetzner")) == 1


async def test_lb_acknowledgement_collects_evidence_before_transaction(lb_cloud, providers, monkeypatch):
    _, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(lose_response=True)
    service = factory()
    receipt = await _apply(service, "create", **CREATE)
    marker = receipt["marker"]
    journal = service._load_balancer_journal()
    review = await service.prepare_load_balancer_acknowledgement(marker, account=SECOND)
    evidence = hetzner_load_balancers._lb_ack_evidence

    def concurrent_update(client, original, snapshot, read_statuses):
        journal.store(snapshot, {**snapshot, "error": "Receipt changed during evidence collection."})
        return evidence(client, original, snapshot, read_statuses)

    monkeypatch.setattr(hetzner_load_balancers, "_lb_ack_evidence", concurrent_update)
    with pytest.raises(ValueError, match="receipt changed"):
        await service.acknowledge_load_balancer_receipt(
            marker, account=SECOND, review=review, confirmation=review["confirmation_target"], surface="cli",
        )
    [pending] = await service.list_pending_load_balancer_actions()
    assert pending["error"] == "Receipt changed during evidence collection."
    assert "operator_disposition" not in pending
    assert len(providers.mutations("hetzner")) == 1


async def test_lb_acknowledgement_expiry_is_rechecked_after_the_write_lock(lb_cloud, providers, monkeypatch):
    _, factory = lb_cloud
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(hetzner_recovery_acknowledgement, "time", SimpleNamespace(time=lambda: clock.now))
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(lose_response=True)
    service = factory()
    receipt = await _apply(service, "create", **CREATE)
    marker = receipt["marker"]
    review = await service.prepare_load_balancer_acknowledgement(marker, account=SECOND)
    acknowledge = hetzner_load_balancers.LoadBalancerJournal.acknowledge

    def delayed_lock(journal, marker, build, *, audit_path):
        def build_after_lock(original, current):
            clock.now = review["expires_at"]
            return build(original, current)

        return acknowledge(journal, marker, build_after_lock, audit_path=audit_path)

    monkeypatch.setattr(hetzner_load_balancers.LoadBalancerJournal, "acknowledge", delayed_lock)
    with pytest.raises(ValueError, match="review expired"):
        await service.acknowledge_load_balancer_receipt(
            marker, account=SECOND, review=review, confirmation=review["confirmation_target"], surface="cli",
        )
    [pending] = await service.list_pending_load_balancer_actions()
    assert pending["marker"] == marker and "operator_disposition" not in pending
    refusal = json.loads(Path(service._config.audit_path).read_text().splitlines()[-1])
    assert {key: value for key, value in refusal.items() if key != "timestamp"} == {
        "action": "hetzner_acknowledgement_refused", "family": "load-balancer",
        "operation": None, "surface": "cli", "success": False,
    }


async def test_proven_load_balancer_connect_timeout_releases_only_its_review(lb_cloud, providers, monkeypatch):
    from requests import Session
    from requests.exceptions import ConnectTimeout

    _, factory = lb_cloud
    original_request = Session.request

    def request(session, method, url, **kwargs):
        if method.upper() == "POST":
            raise ConnectTimeout("synthetic connection was never established")
        return original_request(session, method, url, **kwargs)

    monkeypatch.setattr(Session, "request", request)
    receipt = await _apply(factory(), "create", **CREATE)
    assert receipt["status"] == "failed" and receipt["request_not_sent"] is True
    assert receipt["accepted"] is False and not await factory().list_pending_load_balancer_actions()
    assert (await factory().prepare_load_balancer_action("create", **CREATE))["marker"] != receipt["marker"]
    assert providers.mutations("hetzner") == []


async def test_inventory_prices_and_certificate_options_are_project_scoped(lb_cloud, providers) -> None:
    networks, service = lb_cloud
    primary, second = await service(PRIMARY).list_load_balancers(), await service().list_load_balancers()
    assert primary[0]["name"] == second[0]["name"] == BALANCER_NAME
    assert (primary[0]["id"], second[0]["id"]) == (PRIMARY_BALANCER, SECOND_BALANCER)
    assert primary[0]["private_networks"][0]["network_id"] == networks.primary_network
    assert not second[0]["private_networks"]
    assert await service(EMPTY).list_load_balancers() == []
    with pytest.raises(APIException):
        await service(UNAVAILABLE).list_load_balancers()
    with pytest.raises(APIException):
        await service().get_load_balancer(PRIMARY_BALANCER)
    primary_pages = providers.requests("hetzner", method="GET", path="/load_balancers", account=PRIMARY)
    assert [row["query"]["page"] for row in primary_pages] == ["1", "2"]
    [certificate] = await service().list_load_balancer_certificates()
    assert certificate["id"] == SECOND_CERTIFICATE
    assert certificate["domain_names"] == ["app.example.test"]
    types = await service().list_load_balancer_types()
    assert types[0]["prices"] == [
        {"location": "fsn1", "currency": "USD", "monthly_price_gross": "5.61", "hourly_price_gross": "0.0080"},
        {"location": "hel1", "currency": "USD", "monthly_price_gross": "7.18", "hourly_price_gross": "0.0100"},
    ]
    assert providers.mutations("hetzner") == []


async def test_private_server_target_health_and_https_listener_changes_cross_the_wire(lb_cloud, providers) -> None:
    networks, factory = lb_cloud
    service = factory()
    project = providers.hetzner_projects.get(SECOND)
    common = {"load_balancer_id": SECOND_BALANCER}
    attached = await _apply(service, "attach_network", **common, network_id=networks.second_network, ip="10.48.1.21")
    assert attached["status"] == "success"
    assert attached["load_balancer"]["private_networks"] == [{"network_id": networks.second_network, "ip": "10.48.1.21"}]

    foreign = {**LISTENER, "http": {"certificates": [PRIMARY_CERTIFICATE]}}
    with pytest.raises(APIException):
        await service.prepare_load_balancer_action("add_service", **common, service=foreign)
    assert len(providers.mutations("hetzner")) == 1
    listener = await _apply(service, "add_service", **common, service=LISTENER)
    assert listener["status"] == "success"

    target_args = {**common, "server_id": SERVER.server_id, "use_private_ip": True}
    review = await service.prepare_load_balancer_action("add_target", **target_args)
    [membership] = review["shared_networks"]
    assert membership["network_id"] == networks.second_network
    assert (membership["load_balancer"]["ip"], membership["server"]["ip"]) == ("10.48.1.21", "10.48.1.20")
    applied = await service.apply_load_balancer_action("add_target", expected=review, **target_args)
    assert (applied["status"], applied["action_status"]) == ("success", "success")
    assert applied["target_health"][0]["status"] == "unhealthy"
    project.set_load_balancer_target_health(SECOND_BALANCER, SERVER.server_id, 443, "healthy")
    refreshed = await service.get_load_balancer_action_status("add_target", SECOND_BALANCER, marker=applied["marker"])
    assert refreshed["target_health"][0]["status"] == "healthy"
    assert refreshed["action_id"] == applied["action_id"]

    change = {**common, "listen_port": 443, "service": {"health_check": {"interval": 20}}}
    old = await service.prepare_load_balancer_action("update_service", **change)
    assert old["listener_before"]["destination_port"] == 8000
    assert old["listener_after"]["health_check"]["interval"] == 20
    with project._lock:
        project.load_balancers.by_id[SECOND_BALANCER]["services"][0]["destination_port"] = 8800
    with pytest.raises(ValueError, match="changed"):
        await service.apply_load_balancer_action("update_service", expected=old, **change)
    assert len(providers.mutations("hetzner")) == 3
    result = await _apply(service, "update_service", **change)
    [observed] = result["load_balancer"]["services"]
    assert observed["destination_port"] == 8800
    assert observed["http"]["certificates"] == [SECOND_CERTIFICATE]
    assert observed["health_check"]["http"]["path"] == "/ready"
    with pytest.raises(ValueError, match="Remove private targets"):
        await service.prepare_load_balancer_action("detach_network", **common, network_id=networks.second_network)
    assert (await _apply(service, "remove_target", **common, server_id=SERVER.server_id))["status"] == "success"
    assert (await _apply(service, "detach_network", **common, network_id=networks.second_network))["status"] == "success"
    assert (await _apply(service, "delete_service", **common, listen_port=443))["status"] == "success"

    path = f"/load_balancers/{SECOND_BALANCER}/actions"
    assert [(row["account"], row["api_path"], row["body"]) for row in providers.mutations("hetzner")] == [
        (SECOND, f"{path}/attach_to_network", {"network": networks.second_network, "ip": "10.48.1.21"}),
        (SECOND, f"{path}/add_service", LISTENER),
        (SECOND, f"{path}/add_target", {"type": "server", "server": {"id": SERVER.server_id}, "use_private_ip": True}),
        (SECOND, f"{path}/update_service", {
            "listen_port": 443, "health_check": {**LISTENER["health_check"], "interval": 20},
        }),
        (SECOND, f"{path}/remove_target", {"type": "server", "server": {"id": SERVER.server_id}}),
        (SECOND, f"{path}/detach_from_network", {"network": networks.second_network}),
        (SECOND, f"{path}/delete_service", {"listen_port": 443}),
    ]


@pytest.mark.parametrize("connection", ["wrong-zone", "wrong-member-type", "attaching", "partial-page"])
async def test_private_target_requires_exact_ready_memberships(lb_cloud, providers, connection: str) -> None:
    networks, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    identifier = networks.second_network
    with project._lock:
        network = project.networks.by_id[identifier]
        resource = project.load_balancers.by_id[SECOND_BALANCER]
        seed = SeedNetworkMember(SECOND_BALANCER, "10.48.1.21", "10.48.1.0/24", "load_balancer")
        project.networks.add_member(network, seed, None, "attaching" if connection == "attaching" else "ok")
        resource["private_net"] = [{"network": identifier, "ip": seed.ip}]
        members = project.networks.members[identifier]
        if connection == "wrong-zone":
            location = project.servers[SERVER.server_id]["location"]
            project.servers[SERVER.server_id]["location"] = {**location, "network_zone": "us-east"}
        elif connection == "wrong-member-type":
            member = members.pop(("server", SERVER.server_id))
            members["load_balancer", SERVER.server_id] = {**member, "type": "load_balancer"}
        elif connection == "partial-page":
            project.networks.member_page_size = 1
            project.networks.skip_member_page = True
    with pytest.raises(ValueError):
        await factory().prepare_load_balancer_action(
            "add_target", load_balancer_id=SECOND_BALANCER, server_id=SERVER.server_id, use_private_ip=True,
        )
    assert providers.mutations("hetzner") == []


async def test_target_rejection_is_separate_from_health_and_does_not_resubmit(lb_cloud, providers) -> None:
    _, factory = lb_cloud
    service = factory()
    project = providers.hetzner_projects.get(SECOND)
    arguments = {"load_balancer_id": SECOND_BALANCER, "server_id": SERVER.server_id}
    review = await service.prepare_load_balancer_action("add_target", **arguments)
    project.plan_load_balancer_action(reject=True)
    rejected = await service.apply_load_balancer_action("add_target", expected=review, **arguments)
    assert (rejected["status"], rejected["accepted"], rejected["action_id"]) == ("failed", False, None)
    assert rejected.get("target_health") is None
    assert await factory().apply_load_balancer_action("add_target", expected=review, **arguments) == rejected
    (submission,) = providers.mutations("hetzner")
    assert (submission["status"], submission["body"]["use_private_ip"]) == (422, False)
    assert project.load_balancer(SECOND_BALANCER)["targets"] == []


async def test_unavailable_price_is_explicit_and_a_new_quote_requires_a_new_review(lb_cloud, providers) -> None:
    _, factory = lb_cloud
    service = factory()
    staging = providers.hetzner_projects.get(SECOND)
    staging.load_balancers.fail_price = True
    review = await service.prepare_load_balancer_action("create", **CREATE)
    assert review["price"] == {
        "location": "hel1", "currency": None, "monthly_price_gross": None, "hourly_price_gross": None,
    }
    staging.load_balancers.fail_price = False
    with pytest.raises(ValueError, match="changed"):
        await service.apply_load_balancer_action("create", expected=review, **CREATE)
    assert providers.mutations("hetzner") == []
    fresh = await service.prepare_load_balancer_action("create", **CREATE)
    assert fresh["price"]["currency"] == "USD"


@pytest.mark.parametrize("legacy", [False, True], ids=["action-receipt", "empty-204"])
async def test_pending_deletion_reconciles_by_id_after_restart(lb_cloud, providers, legacy: bool) -> None:
    _, factory = lb_cloud
    service = factory()
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(pending=True, legacy_delete=legacy)
    args = {"load_balancer_id": SECOND_BALANCER}
    review = await service.prepare_load_balancer_action("delete", **args)
    pending = await service.apply_load_balancer_action("delete", expected=review, **args)
    assert (pending["status"], pending["accepted"]) == ("pending", True)
    assert (pending["action_id"] is None) is legacy
    (reported_action,) = project.actions
    (submission,) = providers.mutations("hetzner")
    assert submission["status"] == (204 if legacy else 201)
    assert await factory().apply_load_balancer_action("delete", expected=review, **args) == pending
    project.load_balancers.unverified_detail_absence = True
    ambiguous = await factory().get_load_balancer_action_status("delete", SECOND_BALANCER, marker=review["marker"])
    assert ambiguous["status"] == "pending" and ambiguous.get("observed") is None
    project.load_balancers.unverified_detail_absence = False
    project.settle_load_balancer_action(reported_action)
    status = await factory().get_load_balancer_action_status("delete", SECOND_BALANCER, marker=review["marker"])
    assert (status["status"], status["observed"], status["load_balancer"]) == ("success", "absent", None)
    assert providers.mutations("hetzner") == [submission]


@pytest.mark.parametrize("http_status", [403, 500])
async def test_structured_not_found_at_another_http_status_cannot_release_delete_fence(
    lb_cloud, providers, http_status,
):
    _, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(pending=True, legacy_delete=True)
    args = {"load_balancer_id": SECOND_BALANCER}
    result = await _apply(factory(), "delete", **args)
    assert (result["status"], result["accepted"], result["action_id"]) == ("pending", True, None)
    (first_post,) = providers.mutations("hetzner")
    project.load_balancers.detail_not_found_status = http_status
    restarted = factory()
    pending = await restarted.get_load_balancer_action_status("delete", SECOND_BALANCER, marker=result["marker"])
    assert pending["status"] == "pending" and pending.get("observed") is None

    project.load_balancers.detail_not_found_status = None
    with pytest.raises(ValueError, match="earlier Load Balancer change"):
        await restarted.prepare_load_balancer_action("delete", **args)
    (action_id,) = project.actions
    project.settle_load_balancer_action(action_id)
    confirmed = await restarted.get_load_balancer_action_status("delete", SECOND_BALANCER, marker=result["marker"])
    assert (confirmed["status"], confirmed["observed"]) == ("success", "absent")
    assert providers.mutations("hetzner") == [first_post]


@pytest.mark.parametrize("outcome", ["lose_response", "malformed_response", "intermediary_error"])
async def test_uncertain_paid_create_keeps_fence_and_scoped_observation(lb_cloud, providers, outcome: str) -> None:
    _, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    service = factory()
    review = await service.prepare_load_balancer_action("create", **CREATE)
    assert review["price"]["currency"] == "USD" and review["price"]["monthly_price_gross"] == "7.18"
    assert providers.mutations("hetzner") == []
    project.plan_load_balancer_action(**{outcome: True})
    result = await service.apply_load_balancer_action("create", expected=review, **CREATE)
    expected = ("pending", True) if outcome == "malformed_response" else ("unknown", None)
    assert (result["status"], result["accepted"]) == expected
    assert result["load_balancer_id"] is result["action_id"] is None
    (submission,) = providers.mutations("hetzner")
    (original,) = [row for row in project.load_balancers.by_id.values() if row["name"] == CREATE["name"]]
    marker = review["marker"]
    assert submission["body"]["labels"] == {LOAD_BALANCER_MARKER: marker}
    with project._lock:
        del project.load_balancers.by_id[original["id"]]
    copied = project.seed_load_balancer("changed-edge", location="hel1", labels=original["labels"])
    checked = await factory().get_load_balancer_action_status("create", CREATE["name"], marker=marker)
    assert (checked["status"], checked["accepted"]) == expected
    assert checked["load_balancer_id"] is None
    assert checked["observed_load_balancer"]["id"] == copied
    with pytest.raises(ValueError, match="earlier Load Balancer change"):
        await factory().prepare_load_balancer_action("create", **CREATE)
    before = len(providers.requests("hetzner", account=PRIMARY))
    with pytest.raises(ValueError, match="project connection") as denied:
        await factory(PRIMARY).get_load_balancer_action_status("create", CREATE["name"], marker=marker)
    assert marker not in str(denied.value) and str(copied) not in str(denied.value)
    assert len(providers.requests("hetzner", account=PRIMARY)) == before
    with pytest.raises(ValueError, match="earlier Load Balancer change"):
        await factory(PRIMARY).prepare_load_balancer_action("create", **CREATE)
    assert providers.mutations("hetzner") == [submission]


async def test_two_fresh_paid_reviews_can_submit_only_once(lb_cloud, providers, monkeypatch) -> None:
    _, factory = lb_cloud
    first, second = factory(), factory()
    one = await first.prepare_load_balancer_action("create", **CREATE)
    two = await second.prepare_load_balancer_action("create", **CREATE)
    checked, release = Event(), Event()
    submit_second = second._submit_load_balancer_review

    def wait_after_review(journal, review):
        checked.set()
        assert release.wait(15), "The first Load Balancer operation never finished."
        return submit_second(journal, review)

    monkeypatch.setattr(second, "_submit_load_balancer_review", wait_after_review)
    competing = asyncio.create_task(second.apply_load_balancer_action("create", expected=two, **CREATE))
    try:
        assert await asyncio.to_thread(checked.wait, 10)
        accepted = await first.apply_load_balancer_action("create", expected=one, **CREATE)
    finally:
        release.set()
        [refusal] = await asyncio.gather(competing, return_exceptions=True)

    assert accepted["status"] == "success"
    assert isinstance(refusal, ValueError) and "Request a fresh review" in str(refusal)
    (submission,) = providers.mutations("hetzner")
    assert (submission["account"], submission["api_path"], submission["status"]) == (SECOND, "/load_balancers", 201)


@pytest.mark.parametrize("phase", ["submission", "poll"])
@pytest.mark.parametrize(
    "companion, valid",
    [
        ({"type": "server", "id": SERVER.server_id}, True),
        ({"type": "server", "id": SERVER.server_id + 1}, False),
        ({"type": "network", "id": 777}, False),
        ({"type": "load_balancer", "id": SECOND_BALANCER}, False),
        ({"type": "server", "id": True}, False),
        ({"type": "unknown"}, False),
    ],
    ids=["reviewed-server", "foreign-server", "unrelated-network", "duplicate-balancer", "boolean-id", "missing-id"],
)
async def test_private_target_action_checks_its_reviewed_resource_set(lb_cloud, providers, phase, companion, valid):
    _, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    if phase == "poll":
        project.plan_load_balancer_action(pending=True)
    else:
        project.plan_load_balancer_action(extra_action_resource=companion)
    args = {"load_balancer_id": SECOND_BALANCER, "server_id": SERVER.server_id, "use_private_ip": False}
    result = await _apply(factory(), "add_target", **args)
    action_id = result["action_id"]
    if phase == "poll":
        assert result["status"] == "pending" and type(action_id) is int
        with project._lock:
            project.actions[action_id]["resources"].append(companion)
            project.load_balancers.settle(project, action_id)
        result = await factory().get_load_balancer_action_status("add_target", SECOND_BALANCER, marker=result["marker"])
        assert result["action_id"] == action_id
    assert result["status"] == ("success" if valid else "pending")
    if phase == "submission" and not valid:
        assert result["action_id"] is None
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.parametrize("reply_fields", [(), ("id",), ("id", "name", "load_balancer_type", "location", "labels")])
async def test_create_action_recovers_when_resource_body_omits_presentation_fields(
    lb_cloud, providers, reply_fields,
):
    _, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(create_reply_fields=reply_fields)
    receipt = await _apply(factory(), "create", **CREATE)
    assert receipt["status"] == "success"
    assert receipt["accepted"] is True and type(receipt["action_id"]) is int
    assert receipt["load_balancer_id"] == receipt["load_balancer"]["id"]
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.parametrize(
    "readback",
    [
        {"name": "different-edge"},
        {"load_balancer_type": {"name": "lb21"}},
        {"location": {"name": "fsn1"}},
        {"labels": {}},
        {"labels": {LOAD_BALANCER_MARKER: "a" * 32}},
    ],
    ids=["name", "type", "location", "missing-marker", "different-marker"],
)
async def test_create_action_only_reply_requires_reviewed_identity_at_readback(lb_cloud, providers, readback):
    _, factory = lb_cloud
    project = providers.hetzner_projects.get(SECOND)
    project.plan_load_balancer_action(create_reply_fields=(), create_readback_overrides=readback)
    receipt = await _apply(factory(), "create", **CREATE)
    assert (receipt["status"], receipt["accepted"], receipt["load_balancer"]) == ("pending", True, None)
    assert type(receipt["action_id"]) is int and type(receipt["load_balancer_id"]) is int
    with project._lock:
        project.load_balancers.by_id[receipt["load_balancer_id"]]["name"] = "externally-renamed"
    with pytest.raises(ValueError, match="earlier Load Balancer change"):
        await factory().prepare_load_balancer_action("create", **CREATE)
    assert len(providers.mutations("hetzner")) == 1
