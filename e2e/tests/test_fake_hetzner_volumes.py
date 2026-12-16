"""Verify volume action provenance across the authenticated HTTP fake."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from pathlib import Path

import pytest
from hcloud import Client

from e2e.harness import fleet as servers
from e2e.harness import hetzner_volumes as fleet
from e2e.harness.fake_providers.hetzner import token_for
from e2e.harness.fake_providers.hetzner_volumes import SeedVolume
from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_service import HetznerError, HetznerService
from servonaut.services.hetzner_volume_api import VOLUME_MARKER_LABEL

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]
FOREIGN_RESOURCE = ("primary_ip", 8900011)


@pytest.fixture
def wire(providers, monkeypatch, journey):
    sandbox = journey.new_sandbox()
    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", sandbox.home / ".servonaut")
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", providers.hetzner_url)
    servers.seed_provider_fleet(providers, ovh=False)
    fleet.seed_primary_volumes(providers.hetzner)
    config = HetznerConfig(
        api_token=token_for(fleet.PRIMARY), label=fleet.PRIMARY, recovery_project_id="3" * 32,
        audit_path=str(sandbox.home / "volume-audit.jsonl"),
    )

    def service(*, token=None):
        return HetznerService(replace(config, api_token=token) if token is not None else config, allow_ambient_token=False)

    sdk = Client(token=token_for(fleet.PRIMARY), api_endpoint=providers.hetzner_url)
    return service, sdk, providers


async def test_unanswered_volume_growth_reports_verified_readback_without_resubmitting(wire):
    factory, sdk, providers = wire
    args = {"volume_id": fleet.PRIMARY_VOLUME, "size": 25}
    review = await factory().prepare_volume_action("grow", **args)
    providers.hetzner.script_next_volume(lose_response=True)

    result = await factory().apply_volume_action("grow", expected=review, **args)
    assert result["accepted"] is None and result["action_id"] is None
    assert sdk.volumes.get_by_id(fleet.PRIMARY_VOLUME).size == args["size"]

    restarted = factory()
    readback = await restarted.get_volume_action_status("grow", fleet.PRIMARY_VOLUME, marker=review["marker"])
    assert readback["observed_result"] == "expected_state"
    assert readback["accepted"] is None and readback["action_id"] is None
    replay = await restarted.apply_volume_action("grow", expected=review, **args)
    assert replay["observed_result"] == "expected_state"
    (request,) = providers.mutations("hetzner")
    assert request["body"] == {"size": args["size"]}


async def test_volume_acknowledgement_refuses_a_live_local_submitter(wire):
    factory, _, providers = wire
    service = factory()
    identity = fleet.PRIMARY_VOLUME
    args = {"volume_id": identity, "size": 25}
    review = await service.prepare_volume_action("grow", **args)
    gate = providers.hold_next_accepted_post("hetzner", account=fleet.PRIMARY, path=f"/volumes/{identity}/actions/resize")
    original = asyncio.create_task(service.apply_volume_action("grow", expected=review, **args))
    try:
        assert await asyncio.to_thread(gate.accepted.wait, 4)
        with pytest.raises(ValueError, match="still in progress"):
            await factory().prepare_volume_acknowledgement("grow", str(identity), review["marker"])
        checked = await factory().get_volume_action_status("grow", identity, marker=review["marker"])
        assert checked["status"] == "unknown" and "observed_result" not in checked
    finally:
        gate.release.set()
        await original
    assert original.result()["status"] == "success"
    assert len(providers.mutations("hetzner")) == 1


async def test_volume_rotation_requires_exact_quiet_resource_and_durable_audit(wire):
    factory, _, providers = wire
    service = factory()
    identity = fleet.PRIMARY_VOLUME
    target = str(identity)
    args = {"volume_id": identity, "size": 25}
    review = await service.prepare_volume_action("grow", **args)
    providers.hetzner.script_next_volume(lose_response=True, running_reads=None)
    receipt = await service.apply_volume_action("grow", expected=review, **args)
    marker = receipt["marker"]
    with pytest.raises(ValueError, match="No eligible"):
        await factory().prepare_volume_acknowledgement("grow", target, marker)
    (action_id,) = providers.hetzner.actions
    providers.hetzner.settle_volume_action(action_id)

    foreign = providers.add_hetzner_project("foreign-volume-proof")
    foreign.seed_volumes([SeedVolume(identity, fleet.VOLUME_NAME, 20, fleet.COMPATIBLE_SERVER.location)])
    with foreign._lock:
        foreign.volumes[identity]["created"] = "2025-12-31T00:00:00Z"
    foreign_service = factory(token=token_for("foreign-volume-proof"))
    with pytest.raises(ValueError, match="No eligible"):
        await foreign_service.prepare_volume_acknowledgement("grow", target, marker)
    replacement = token_for("replacement-volume-proof")
    providers.hetzner_projects.add_token(fleet.PRIMARY, replacement)
    rotated = factory(token=replacement)
    prepared = await rotated.prepare_volume_acknowledgement("grow", target, marker)
    assert prepared["proof_mode"] == "rotated_exact_resource"
    phrase = prepared["confirmation_target"]
    with pytest.raises(ValueError, match="did not match"):
        await rotated.acknowledge_volume_action(prepared, phrase + "-incorrect", surface="cli")
    with pytest.raises(ValueError, match="No eligible"):
        await foreign_service.acknowledge_volume_action(prepared, phrase, surface="tui")
    audit = Path(rotated._config.audit_path)
    previous_audit = audit.rename(audit.with_suffix(".previous"))
    audit.mkdir()
    with pytest.raises(ValueError, match="durably audit"):
        await rotated.acknowledge_volume_action(prepared, prepared["confirmation_target"], surface="cli")
    with pytest.raises(HetznerError, match="original project"):
        await rotated.prepare_volume_action("grow", volume_id=identity, size=30)
    audit.rmdir()
    previous_audit.rename(audit)
    confirmed = await rotated.acknowledge_volume_action(prepared, prepared["confirmation_target"], surface="cli")
    assert confirmed["status"] == "unknown" and confirmed["operator_disposition"]["fence_active"] is False
    assert (await rotated.get_volume_action_status("grow", identity, marker=marker))["accepted"] is None
    original = await factory().get_volume_action_status("grow", identity, marker=marker)
    assert original["operator_disposition"] == confirmed["operator_disposition"]
    subsequent_token = token_for("subsequent-volume-proof")
    providers.hetzner_projects.add_token(fleet.PRIMARY, subsequent_token)
    subsequent = factory(token=subsequent_token)
    fresh = await subsequent.prepare_volume_action("grow", volume_id=identity, size=30)
    assert fresh["recovery_warning"]
    assert (await subsequent.get_volume_action_status("grow", identity, marker=marker))["operator_disposition"]
    with pytest.raises(ValueError, match="No submitted volume receipt"):
        await factory(token=token_for("foreign-volume-proof")).get_volume_action_status("grow", identity, marker=marker)
    with pytest.raises((ValueError, HetznerError), match="No eligible|eligible for acknowledgement"):
        await rotated.acknowledge_volume_action(prepared, prepared["confirmation_target"], surface="cli")
    audit_text = audit.read_text()
    assert "operator_acknowledged_unknown" in audit_text and replacement not in audit_text
    events = [json.loads(line) for line in audit_text.splitlines()]
    acknowledgements = [event for event in events if event["action"].startswith("hetzner_acknowledgement_")]
    assert [event["action"] for event in acknowledgements] == [
        "hetzner_acknowledgement_refused", "hetzner_acknowledgement_refused",
        "hetzner_acknowledgement_requested", "hetzner_acknowledgement_refused",
    ]
    for event, surface in zip((acknowledgements[i] for i in (0, 1, 3)), ("cli", "tui", "cli"), strict=True):
        assert set(event) == {"action", "timestamp", "family", "operation", "surface", "success"}
        assert (event["family"], event["operation"], event["surface"], event["success"]) == (
            "volumes", "grow", surface, False,
        )
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.parametrize("expired", [False, True])
async def test_volume_acknowledges_action_with_changed_readback(wire, expired):
    factory, _, providers = wire
    service = factory()
    identity = fleet.PRIMARY_VOLUME
    args = {"volume_id": identity, "size": 25}
    preview = await service.prepare_volume_action("grow", **args)
    providers.hetzner.script_next_volume(running_reads=None)
    receipt = await service.apply_volume_action("grow", expected=preview, **args)
    action_id, marker = receipt["action_id"], receipt["marker"]
    with pytest.raises(ValueError, match="No eligible"):
        await service.prepare_volume_acknowledgement("grow", str(identity), marker)

    providers.hetzner.settle_volume_action(action_id)
    with providers.hetzner._lock:
        providers.hetzner.volumes[identity]["size"] = 30
        if expired:
            del providers.hetzner.actions[action_id]
    checked = await service.get_volume_action_status("grow", identity, marker=marker)
    assert (checked["status"], checked["action_id"]) == ("pending", action_id)
    prepared = await service.prepare_volume_acknowledgement("grow", str(identity), marker)
    status = "not_found" if expired else "success"
    assert prepared["overview"]["recorded_action"]["action_status"] == status
    assert prepared["overview"]["current_volume"]["size"] == 30
    disposition = await service.acknowledge_volume_action(prepared, prepared["confirmation_target"], surface="cli")
    assert (disposition["status"], disposition["accepted"], disposition["action_id"]) == ("pending", True, action_id)
    assert disposition["operator_disposition"]["observed_action_status"] == status
    assert (await service.prepare_volume_action("grow", volume_id=identity, size=35))["recovery_warning"]
    assert len(providers.mutations("hetzner")) == 1


async def test_rotated_volume_create_preserves_marked_candidate_without_claiming_creation(wire):
    factory, _, providers = wire
    service = factory()
    args = {"name": "lost-volume", "size": 25, "location": fleet.COMPATIBLE_SERVER.location}
    review = await service.prepare_volume_action("create", **args)
    providers.hetzner.script_next_volume(lose_response=True)
    receipt = await service.apply_volume_action("create", expected=review, **args)
    target, marker = receipt["target"], receipt["marker"]
    positive = (await service.get_volume_action_status("create", target, marker=marker))["observed_volume"]
    token = token_for("rotated-volume-create")
    providers.hetzner_projects.add_token(fleet.PRIMARY, token)
    rotated = factory(token=token)
    ack = await rotated.prepare_volume_acknowledgement("create", target, marker)
    assert ack["proof_mode"] == "rotated_marker_bound_create"
    assert ack["overview"]["current_volume"]["id"] == positive["id"]
    assert ack["confirmation_target"].endswith(f"/observed-{positive['id']}")
    acknowledged = await rotated.acknowledge_volume_action(ack, ack["confirmation_target"], surface="cli")
    assert acknowledged["status"] == "unknown" and acknowledged["volume_id"] is None
    assert acknowledged["operator_disposition"]["observed_volume_id"] == positive["id"]
    fresh = await service.prepare_volume_action("delete", volume_id=positive["id"])
    assert fresh["recovery_warning"]
    assert len(providers.mutations("hetzner")) == 1


async def test_volume_review_prepared_before_acknowledgement_cannot_submit_afterward(wire):
    factory, _, providers = wire
    service = factory()
    args = {"volume_id": fleet.PRIMARY_VOLUME, "size": 25}
    first = await service.prepare_volume_action("grow", **args)
    old = await service.prepare_volume_action("grow", **args)
    providers.hetzner.script_next_volume(lose_response=True, fails=True)
    assert (await service.apply_volume_action("grow", expected=first, **args))["status"] == "unknown"
    recovery = await service.prepare_volume_acknowledgement("grow", str(fleet.PRIMARY_VOLUME), first["marker"])
    await service.acknowledge_volume_action(recovery, recovery["confirmation_target"], surface="cli")
    with pytest.raises(HetznerError, match="fresh review"):
        await service.apply_volume_action("grow", expected=old, **args)
    fresh = await service.prepare_volume_action("grow", **args)
    assert fresh.get("recovery_warning")
    assert len(providers.mutations("hetzner")) == 1


async def test_unanswered_volume_delete_needs_authentic_original_scope_absence(wire):
    factory, _, providers = wire
    service = factory()
    identity = fleet.PRIMARY_VOLUME
    args = {"volume_id": identity}
    review = await service.prepare_volume_action("delete", **args)
    providers.hetzner.script_next_volume(lose_response=True)
    providers.hetzner.script_volume_absence(identity, status=403)
    initial = await service.apply_volume_action("delete", expected=review, **args)
    assert initial["status"] == "unknown" and initial["accepted"] is None
    checked = await factory().get_volume_action_status("delete", identity, marker=review["marker"])
    assert checked["status"] == "unknown" and "observed_result" not in checked
    rotated = token_for("volume-removed-under-old-credential")
    providers.hetzner_projects.add_token(fleet.PRIMARY, rotated)
    providers.hetzner.script_volume_absence(identity, status=None)
    with pytest.raises(ValueError, match="No eligible"):
        await factory(token=rotated).prepare_volume_acknowledgement("delete", str(identity), review["marker"])
    verified = await factory().get_volume_action_status("delete", identity, marker=review["marker"])
    assert (verified["status"], verified["observed"], verified["accepted"]) == ("observed_absent", "absent", None)
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.parametrize("operation,size", [("create", 10), ("create", 10240), ("grow", 10240)])
async def test_provider_volume_size_bounds_are_inclusive(wire, operation, size):
    factory, _, providers = wire
    args = {"size": size}
    if operation == "create":
        args.update(name="size-bound", location=fleet.COMPATIBLE_SERVER.location)
    else:
        args["volume_id"] = fleet.PRIMARY_VOLUME
    service = factory()
    review = await service.prepare_volume_action(operation, **args)
    assert (await service.apply_volume_action(operation, expected=review, **args))["status"] == "success"
    (request,) = providers.mutations("hetzner")
    assert request["body"]["size"] == size


@pytest.mark.parametrize("size", [9, 10241])
async def test_provider_volume_size_bounds_refuse_without_a_mutation(wire, size):
    factory, _, providers = wire
    service = factory()
    with pytest.raises(ValueError, match="10 to 10240 GB"):
        await service.prepare_volume_action("create", name="size-bound", location=fleet.COMPATIBLE_SERVER.location, size=size)
    with pytest.raises(ValueError, match="10 to 10240 GB"):
        await service.prepare_volume_action("grow", volume_id=fleet.PRIMARY_VOLUME, size=size)
    assert providers.mutations("hetzner") == []


@pytest.mark.parametrize("reply", ["submission", "poll"])
async def test_grow_rejects_foreign_action_links_without_repeating_the_post(wire, reply):
    factory, sdk, providers = wire
    project = providers.hetzner
    args = {"volume_id": fleet.PRIMARY_VOLUME, "size": 25}
    reviewed = await factory().prepare_volume_action("grow", **args)
    if reply == "submission":
        project.script_next_volume(extra_action_resources=(FOREIGN_RESOURCE,))
    else:
        project.script_next_volume(running_reads=None)

    receipt = await factory().apply_volume_action("grow", expected=reviewed, **args)
    action_id = receipt["action_id"]
    expected_status = "observed_state" if reply == "submission" else "pending"
    assert (receipt["status"], receipt["accepted"]) == (expected_status, True)
    foreign_link = {"type": FOREIGN_RESOURCE[0], "id": FOREIGN_RESOURCE[1]}
    if reply == "submission":
        assert action_id is None
    else:
        assert receipt["action_status"] == "running"
        project.settle_volume_action(action_id)
        with project._lock:
            project.actions[action_id]["resources"].append(foreign_link)

    assert sdk.volumes.get_by_id(fleet.PRIMARY_VOLUME).size == args["size"]
    restarted = factory()
    checked = await restarted.get_volume_action_status("grow", fleet.PRIMARY_VOLUME, marker=reviewed["marker"])
    assert (checked["status"], checked["action_id"]) == (expected_status, action_id)
    if reply == "poll":
        with project._lock:
            project.actions[action_id]["resources"].remove(foreign_link)
        verified = await restarted.get_volume_action_status("grow", fleet.PRIMARY_VOLUME, marker=reviewed["marker"])
        assert verified["status"] == "success"
    (request,) = providers.mutations("hetzner")
    assert request["body"] == {"size": args["size"]}


@pytest.mark.parametrize("direct_resource", [False, True])
async def test_paid_create_keeps_direct_resource_distinct_from_invalid_action_evidence(wire, direct_resource):
    factory, sdk, providers = wire
    args = {"name": "example-storage", "size": 25, "location": fleet.COMPATIBLE_SERVER.location}
    reviewed = await factory().prepare_volume_action("create", **args)
    providers.hetzner.script_next_volume(
        extra_action_resources=(FOREIGN_RESOURCE,), omit_created_volume=not direct_resource,
    )

    receipt = await factory().apply_volume_action("create", expected=reviewed, **args)
    (created,) = sdk.volumes.get_all(label_selector=f"{VOLUME_MARKER_LABEL}={reviewed['marker']}")
    checked = await factory().get_volume_action_status("create", args["name"], marker=reviewed["marker"])
    for result in (receipt, checked):
        assert (result["status"], result["accepted"], result["volume_id"], result["action_id"]) == (
            "pending", True, created.id if direct_resource else None, None,
        )
    if not direct_resource:
        assert checked["observed_volume"]["id"] == created.id
    with providers.hetzner._lock:
        providers.hetzner.volumes[created.id]["name"] = "renamed-storage"
    with pytest.raises(HetznerError, match="unresolved"):
        await factory().prepare_volume_action("create", **args)
    (request,) = providers.mutations("hetzner")
    assert (request["api_path"], request["status"]) == ("/volumes", 201)


async def test_paid_create_preserves_a_complete_action_when_the_direct_volume_omits_its_name(wire):
    factory, sdk, providers = wire
    args = {"name": "example-storage", "size": 25, "location": fleet.COMPATIBLE_SERVER.location}
    reviewed = await factory().prepare_volume_action("create", **args)
    project = providers.hetzner
    project.script_next_volume(running_reads=None, omit_created_volume_field="name")

    receipt = await factory().apply_volume_action("create", expected=reviewed, **args)
    (created,) = sdk.volumes.get_all(label_selector=f"{VOLUME_MARKER_LABEL}={reviewed['marker']}")
    assert (receipt["status"], receipt["accepted"], receipt["volume_id"], receipt["action_status"]) == (
        "pending", True, created.id, "running",
    )
    assert type(receipt["action_id"]) is int and receipt["action_id"] > 0
    project.settle_volume_action(receipt["action_id"])

    checked = await factory().get_volume_action_status("create", args["name"], marker=reviewed["marker"])
    assert (checked["status"], checked["volume"]["name"], checked["action_id"]) == (
        "success", args["name"], receipt["action_id"],
    )
    assert len(providers.mutations("hetzner")) == 1


async def test_volume_delete_waits_for_consistent_absence_over_the_authenticated_wire(wire):
    factory, _, providers = wire
    volume_id = fleet.PRIMARY_VOLUME
    args = {"volume_id": volume_id}
    reviewed = await factory().prepare_volume_action("delete", **args)
    providers.hetzner.script_volume_absence(volume_id, status=403)
    receipt = await factory().apply_volume_action("delete", expected=reviewed, **args)
    assert (receipt["status"], receipt["accepted"]) == ("pending", True)
    assert "observed" not in receipt

    restarted = factory()
    replay = await restarted.apply_volume_action("delete", expected=reviewed, **args)
    assert (replay["status"], replay["accepted"]) == ("pending", True)
    assert "observed" not in replay
    path = f"/volumes/{volume_id}"
    assert providers.requests("hetzner", method="GET", path=path)[-1]["status"] == 403
    providers.hetzner.script_volume_absence(volume_id, status=None)

    checked = await restarted.get_volume_action_status("delete", volume_id, marker=reviewed["marker"])
    assert (checked["status"], checked["observed"]) == ("success", "absent")
    (request,) = providers.mutations("hetzner")
    assert (request["method"], request["status"]) == ("DELETE", 204)
