"""Floating IP contracts through the actual hcloud API clients."""

from __future__ import annotations

import pytest
from hcloud import APIException, Client
from hcloud.floating_ips import FloatingIP
from hcloud.locations import Location
from hcloud.servers import Server

from e2e.harness import hetzner_floating_ips as fleet
from e2e.harness.fake_providers.hetzner import token_for
from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_service import HetznerService

pytestmark = pytest.mark.e2e_pr


@pytest.fixture
def inventory(providers, seed):
    fleet.seed_floating_ip_projects(seed, providers)
    return providers


def _client(providers, account=fleet.PRIMARY):
    return Client(token=token_for(account), api_endpoint=providers.hetzner_url)


def test_project_lists_families_and_matches_only_scoped_ids(inventory):
    primary = _client(inventory)
    staging = _client(inventory, fleet.STAGING)
    transfer, ipv6, protected = primary.floating_ips.get_all()
    (other,) = staging.floating_ips.get_all()
    assert (transfer.id, transfer.name, transfer.ip, transfer.type, transfer.server.id) == (
        fleet.TRANSFER_IP, fleet.SHARED_NAME, "192.0.2.40", "ipv4", fleet.SOURCE.server_id,
    )
    assert (ipv6.id, ipv6.ip, ipv6.type, ipv6.server) == (fleet.FREE_IPV6, "2001:db8:40::/64", "ipv6", None)
    assert protected.id == fleet.PROTECTED_IP and protected.protection == {"delete": True}
    assert (other.id, other.name, other.ip) == (fleet.STAGING_IP, fleet.SHARED_NAME, "192.0.2.50")
    reads = inventory.requests("hetzner", account=fleet.PRIMARY, path="/floating_ips")
    assert [entry["query"]["page"] for entry in reads] == ["1", "2", "3"]
    with pytest.raises(APIException, match="Floating IP not found"):
        primary.floating_ips.get_by_id(other.id)
    assert inventory.mutations("hetzner") == []


def test_wire_serializes_unassigned_allocate_protect_and_release(inventory):
    client = _client(inventory, fleet.STAGING)
    labels = {"test-purpose": "wire-contract"}
    created = client.floating_ips.create(type="ipv6", home_location=Location(name="hel1"),
                                        name="new-address", labels=labels)
    assert created.action is None and created.floating_ip.server is None
    address = created.floating_ip
    assert address.ip.endswith("/64")
    client.floating_ips.change_protection(address, delete=True)
    with pytest.raises(APIException, match="protected"):
        client.floating_ips.delete(address)
    client.floating_ips.change_protection(address, delete=False)
    assert client.floating_ips.delete(address)
    mutations = inventory.mutations("hetzner")
    path = f"/floating_ips/{address.id}"
    assert [(item["account"], item["method"], item["api_path"], item["body"], item["status"])
            for item in mutations] == [
        (fleet.STAGING, "POST", "/floating_ips", {"name": "new-address", "type": "ipv6",
                                                "home_location": "hel1", "labels": labels}, 201),
        (fleet.STAGING, "POST", f"{path}/actions/change_protection", {"delete": True}, 201),
        (fleet.STAGING, "DELETE", path, None, 423),
        (fleet.STAGING, "POST", f"{path}/actions/change_protection", {"delete": False}, 201),
        (fleet.STAGING, "DELETE", path, None, 204),
    ]


def test_wire_action_scope_and_pending_unassign_keep_provider_and_guest_separate(inventory):
    primary = _client(inventory)
    staging = _client(inventory, fleet.STAGING)
    project = inventory.hetzner
    initial_guest = dict(project.floating_ips.guest_addresses)
    transfer = FloatingIP(id=fleet.TRANSFER_IP)
    target = Server(id=fleet.TARGET.server_id)
    project.script_floating_ip_action("unassign", "pending")
    unassign = primary.floating_ips.unassign(transfer)
    assert (unassign.command, unassign.status) == ("unassign_floating_ip", "running")
    assert primary.floating_ips.get_by_id(transfer.id).server.id == fleet.SOURCE.server_id
    action_path = f"/floating_ips/actions/{unassign.id}"
    with pytest.raises(APIException, match="Floating IP action not found"):
        staging.request(method="GET", url=action_path)

    (running,) = primary.floating_ips.actions.get_all(status=["running"])
    assert running.id == unassign.id
    assert staging.floating_ips.actions.get_all(status=["running"]) == []
    project.settle_floating_ip_action(unassign.id)
    assert primary.floating_ips.actions.get_all(status=["running"]) == []
    assert primary.request(method="GET", url=action_path)["action"]["status"] == "success"
    assert primary.floating_ips.get_by_id(transfer.id).server is None
    assign = primary.floating_ips.assign(transfer, target)
    assert (assign.command, assign.status) == ("assign_floating_ip", "success")
    assert primary.floating_ips.get_by_id(transfer.id).server.id == target.id
    assert project.floating_ips.guest_addresses == initial_guest
    path = f"/floating_ips/{transfer.id}/actions"
    assert [(row["account"], row["api_path"], row["body"]) for row in inventory.mutations("hetzner")] == [
        (fleet.PRIMARY, f"{path}/unassign", None),
        (fleet.PRIMARY, f"{path}/assign", {"server": target.id}),
    ]


@pytest.mark.parametrize(("address_id", "target", "code"), [
    (fleet.FREE_IPV6, fleet.MISSING_IPV6, "server_missing_primary_ip"),
    (fleet.FREE_IPV6, fleet.INCOMPATIBLE_ZONE, "invalid_input"),
    (fleet.FREE_IPV6, fleet.STAGING_TARGET, "not_found"),
    (fleet.PROTECTED_IP, fleet.MISSING_IPV4, "server_missing_primary_ip"),
])
def test_wire_refuses_incompatible_targets(inventory, address_id, target, code):
    client = _client(inventory)
    with pytest.raises(APIException) as refusal:
        client.floating_ips.assign(FloatingIP(id=address_id), Server(id=target.server_id))
    assert refusal.value.code == code
    assert client.floating_ips.get_by_id(address_id).server is None


@pytest.mark.asyncio
async def test_service_uses_the_scoped_wire_after_restart_without_submitting_the_destination(
    inventory, monkeypatch, journey,
):
    home = journey.new_sandbox()
    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", home.home / ".servonaut")
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", inventory.hetzner_url)
    config = HetznerConfig(
        api_token=token_for(fleet.PRIMARY), label=fleet.PRIMARY,
        audit_path=str(home.home / "floating-ip-audit.jsonl"),
        cache_path=str(home.home / "instances.json"),
    )
    service = HetznerService(config, allow_ambient_token=False)
    args = {"floating_ip_id": fleet.TRANSFER_IP, "server_id": fleet.TARGET.server_id}
    inventory.hetzner.script_floating_ip_action("unassign", "pending")
    review = await service.prepare_floating_ip_action("move", **args)
    pending = await service.apply_floating_ip_action("move", expected=review, **args)
    assert pending["status"] == "pending"
    (action,) = pending["actions"]
    inventory.hetzner.settle_floating_ip_action(action["id"])

    restarted = HetznerService(config, allow_ambient_token=False)
    result = await restarted.get_floating_ip_action_status("move", fleet.TRANSFER_IP, marker=review["marker"])
    assert (result["status"], result["phase"], result["current_server_id"]) == ("partial", "unassigned", None)
    assert [row["api_path"] for row in inventory.mutations("hetzner")] == [
        f"/floating_ips/{fleet.TRANSFER_IP}/actions/unassign",
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", ["submission", "poll"])
async def test_service_rejects_an_unreviewed_action_resource_on_the_wire(inventory, monkeypatch, journey, reply):
    home = journey.new_sandbox()
    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", home.home / ".servonaut")
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", inventory.hetzner_url)
    config = HetznerConfig(
        api_token=token_for(fleet.PRIMARY), label=fleet.PRIMARY,
        audit_path=str(home.home / "floating-ip-audit.jsonl"),
    )
    service = HetznerService(config, allow_ambient_token=False)
    project = inventory.hetzner
    extra = {"type": "volume", "id": 8800011}
    if reply == "submission":
        project.floating_ips.next_action_resources["assign"] = [extra]
    else:
        project.script_floating_ip_action("assign", "pending")
    args = {"floating_ip_id": fleet.FREE_IPV6, "server_id": fleet.TARGET.server_id}
    review = await service.prepare_floating_ip_action("assign", **args)
    submitted = await service.apply_floating_ip_action("assign", expected=review, **args)
    if reply == "submission":
        assert submitted["status"] == "unknown"
        assert submitted["actions"] == []
    else:
        assert submitted["status"] == "pending"
        action_id = submitted["actions"][0]["id"]
        project.settle_floating_ip_action(action_id)
        with project._lock:
            project.actions[action_id]["resources"].append(extra)
    assert _client(inventory).floating_ips.get_by_id(fleet.FREE_IPV6).server.id == fleet.TARGET.server_id
    restarted = HetznerService(config, allow_ambient_token=False)
    checked = await restarted.get_floating_ip_action_status("assign", fleet.FREE_IPV6, marker=review["marker"])
    assert checked["status"] in {"unknown", "pending"}
    if reply == "poll":
        with project._lock:
            project.actions[action_id]["resources"].remove(extra)
        verified = await restarted.get_floating_ip_action_status("assign", fleet.FREE_IPV6, marker=review["marker"])
        assert verified["status"] == "success"
    (request,) = inventory.mutations("hetzner")
    assert request["body"] == {"server": fleet.TARGET.server_id}


@pytest.mark.asyncio
@pytest.mark.parametrize("assignment", ["assigned", "unknown", "unassigned"])
async def test_allocation_requires_an_explicitly_unassigned_readback(inventory, monkeypatch, journey, assignment):
    home = journey.new_sandbox()
    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", home.home / ".servonaut")
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", inventory.hetzner_url)
    config = HetznerConfig(
        api_token=token_for(fleet.PRIMARY), label=fleet.PRIMARY,
        audit_path=str(home.home / "floating-ip-audit.jsonl"),
    )
    service = HetznerService(config, allow_ambient_token=False)
    args = {"name": "new-address", "family": "ipv6", "home_location": "fsn1"}
    reviewed = await service.prepare_floating_ip_action("allocate", **args)
    project = inventory.hetzner
    project.script_floating_ip_action("allocate", "pending")
    receipt = await service.apply_floating_ip_action("allocate", expected=reviewed, **args)
    assert receipt["status"] == "pending"
    address_id = receipt["floating_ip_id"]
    project.settle_floating_ip_action(receipt["actions"][0]["id"])
    with project._lock:
        actual = project.floating_ips.rows[address_id]
        if assignment == "assigned":
            project.floating_ips.assign(project, actual, fleet.TARGET.server_id)
        elif assignment == "unknown":
            del actual["server"]

    restarted = HetznerService(config, allow_ambient_token=False)
    checked = await restarted.get_floating_ip_action_status("allocate", args["name"], marker=reviewed["marker"])
    assert (checked["status"], checked["accepted"], checked["floating_ip_id"]) == (
        "success" if assignment == "unassigned" else "pending", True, address_id,
    )
    observed = checked["floating_ip"]
    assert observed["assignment_known"] is (assignment != "unknown")
    assert observed["server_id"] == (fleet.TARGET.server_id if assignment == "assigned" else None)
    if assignment != "unassigned":
        with project._lock:
            actual["name"] = "renamed-address"
        with pytest.raises(ValueError, match="unresolved"):
            await restarted.prepare_floating_ip_action("allocate", **args)
        with project._lock:
            actual["name"] = args["name"]
            if assignment == "assigned":
                project.floating_ips.assign(project, actual, None)
            else:
                actual["server"] = None
        reconciled = await restarted.get_floating_ip_action_status(
            "allocate", args["name"], marker=reviewed["marker"],
        )
        assert reconciled["status"] == "success"
    (request,) = inventory.mutations("hetzner")
    assert request["api_path"] == "/floating_ips" and "server" not in request["body"]


@pytest.mark.asyncio
@pytest.mark.parametrize("changed", ["renamed", "deleted"])
async def test_allocation_recovers_from_console_changes_by_its_recorded_id(inventory, monkeypatch, journey, changed):
    home = journey.new_sandbox()
    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", home.home / ".servonaut")
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", inventory.hetzner_url)
    config = HetznerConfig(
        api_token=token_for(fleet.PRIMARY), label=fleet.PRIMARY,
        audit_path=str(home.home / "floating-ip-audit.jsonl"),
    )
    service = HetznerService(config, allow_ambient_token=False)
    args = {"name": "server-route", "family": "ipv6", "home_location": "fsn1"}
    project = inventory.hetzner
    project.script_floating_ip_action("allocate", "pending")
    reviewed = await service.prepare_floating_ip_action("allocate", **args)
    receipt = await service.apply_floating_ip_action("allocate", expected=reviewed, **args)
    assert receipt["status"] == "pending" and receipt["accepted"] is True
    address_id = receipt["floating_ip_id"]
    project.settle_floating_ip_action(receipt["actions"][0]["id"])
    with project._lock:
        if changed == "renamed":
            project.floating_ips.rows[address_id].update(name="renamed-route", labels={})
        else:
            del project.floating_ips.rows[address_id]

    marker = reviewed["marker"]
    review = await service.prepare_floating_ip_acknowledgement("allocate", args["name"], marker)
    suffix = f"observed-{address_id}/renamed-route" if changed == "renamed" else f"recorded-{address_id}"
    assert review["confirmation_target"].endswith(suffix)
    disposition = await service.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="tui")
    assert disposition["status"] == "pending"
    assert address_id in disposition["operator_disposition"]["provider_ids"]
    history = await service.get_floating_ip_action_status("allocate", args["name"], marker=marker)
    assert history.pop("operator_disposition") == disposition["operator_disposition"]
    assert history == receipt
    assert (await service.prepare_floating_ip_action("allocate", **{**args, "name": "other-route"}))["pricing"]["monthly_gross"]
    assert [row["api_path"] for row in inventory.mutations("hetzner")] == ["/floating_ips"]
