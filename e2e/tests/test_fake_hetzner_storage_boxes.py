"""Storage Box contract through the actual hcloud SDK and a local HTTP server."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

import pytest
from requests import Session
from requests.exceptions import ConnectTimeout

from e2e.harness import hetzner_storage_boxes as boxes
from e2e.harness.fake_providers.hetzner import token_for
from e2e.harness.fake_providers.hetzner_storage_boxes import BoxOutcome
from e2e.harness.seed import HomeSeeder
from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_service import HetznerService
from servonaut.services.hetzner_storage_box_api import REQUEST_LABEL, StorageBoxAPIError

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


@pytest.fixture
def project_services(providers, journey, monkeypatch):
    sandbox = journey.new_sandbox()
    boxes.seed_box_projects(HomeSeeder(sandbox.home), providers)
    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", sandbox.home / ".servonaut")

    def service(label=boxes.PRIMARY, *, token=None):
        return HetznerService(HetznerConfig(
            label=label, api_token=token or token_for(label), audit_path=str(journey.staging / "boxes-audit.jsonl"),
        ), allow_ambient_token=False)

    return service


def _password() -> str:
    return f"{secrets.token_urlsafe(24)}Aa1!"


async def _apply(service, operation, *, password=None, **args):
    reviewed = await service.prepare_storage_box_action(operation, **args)
    return await service.apply_storage_box_action(operation, expected=reviewed, password=password, **args)


async def test_wire_inventory_authentication_pagination_and_project_scope(project_services, providers):
    primary, staging = project_services(), project_services(boxes.STAGING)
    rows = await primary.list_storage_boxes()
    assert {item["id"] for item in rows} == {boxes.PRIMARY_BOX, boxes.PROTECTED_BOX}
    (other,) = await staging.list_storage_boxes()
    assert other["id"] == boxes.STAGING_BOX and other["name"] == rows[0]["name"] == boxes.NAME
    assert rows[0]["used_bytes"] == 2 * 10**12 and other["location"] == "hel1"
    with pytest.raises(StorageBoxAPIError, match="not found"):
        await staging.get_storage_box(boxes.PRIMARY_BOX)
    with pytest.raises(StorageBoxAPIError, match="authenticate"):
        await project_services(token=token_for("unknown-box-fixture")).list_storage_boxes()
    with pytest.raises(StorageBoxAPIError, match="denied"):
        await project_services(boxes.UNAVAILABLE).list_storage_boxes()
    assert await project_services(boxes.EMPTY).list_storage_boxes() == []
    assert [row["query"]["page"] for row in providers.requests(
        "hetzner-storage", path="/storage_boxes", account=boxes.PRIMARY,
    )] == ["1", "2"]
    assert providers.requests("hetzner") == []
    assert providers.mutations() == []


async def test_wire_resize_review_pending_price_and_provider_refusal(project_services, providers):
    with pytest.raises(ValueError, match="cannot hold"):
        await project_services().prepare_storage_box_action("resize", box_id=boxes.PRIMARY_BOX, type_id=boxes.SMALL_TYPE)
    assert providers.mutations() == []
    staging = project_services(boxes.STAGING)
    state = providers.storage_box_projects.get(boxes.STAGING)
    with state.lock:
        state.types.pop(boxes.SMALL_TYPE)
    args = {"box_id": boxes.STAGING_BOX, "type_id": boxes.LARGE_TYPE}
    review = await staging.prepare_storage_box_action("resize", **args)
    assert review["pricing"]["rates"]["price_monthly"]["gross"] == "14.0000"
    assert review["pricing"]["monthly_gross_change"] == "9.0000"
    state.next_outcome = BoxOutcome(running_reads=None)
    pending = await staging.apply_storage_box_action("resize", expected=review, **args)
    assert pending["status"] == "pending" and pending["accepted"] is True
    with pytest.raises(ValueError, match="No Storage Box receipt"):
        await project_services().get_storage_box_action_status("resize", boxes.STAGING_BOX, marker=pending["marker"])
    assert providers.requests("hetzner-storage", path="/storage_boxes/actions/.*", account=boxes.PRIMARY) == []
    replay = await staging.apply_storage_box_action("resize", expected=review, **args)
    assert replay["action_id"] == pending["action_id"]
    state.finish_action(pending["action_id"])
    completed = await staging.get_storage_box_action_status("resize", boxes.STAGING_BOX, marker=pending["marker"])
    assert completed["status"] == "success" and completed["box"]["type_id"] == boxes.LARGE_TYPE
    readonly = project_services(boxes.READONLY)
    assert (await readonly.get_storage_box(boxes.READONLY_BOX))["delete_protected"] is False
    refused = await _apply(readonly, "protect", box_id=boxes.READONLY_BOX, delete=True)
    assert refused["status"] == "failed" and refused["accepted"] is False
    assert (await readonly.get_storage_box(boxes.READONLY_BOX))["delete_protected"] is False
    posts = providers.mutations("hetzner-storage")
    assert [(value["account"], value["body"], value["status"]) for value in posts] == [
        (boxes.STAGING, {"storage_box_type": "bx21"}, 201), (boxes.READONLY, {"delete": True}, 403),
    ]
    assert providers.requests("hetzner") == []


async def test_unanswered_box_resize_reports_verified_readback_without_resubmitting(project_services, providers):
    args = {"box_id": boxes.STAGING_BOX, "type_id": boxes.LARGE_TYPE}
    service = project_services(boxes.STAGING)
    review = await service.prepare_storage_box_action("resize", **args)
    providers.storage_box_projects.get(boxes.STAGING).next_outcome = BoxOutcome(lose_response=True)

    result = await service.apply_storage_box_action("resize", expected=review, **args)
    assert result["accepted"] is None and result["action_id"] is None
    assert (await service.get_storage_box(boxes.STAGING_BOX))["type_id"] == args["type_id"]

    restarted = project_services(boxes.STAGING)
    readback = await restarted.get_storage_box_action_status("resize", boxes.STAGING_BOX, marker=review["marker"])
    assert readback["observed_result"] == "expected_state"
    assert readback["accepted"] is None and readback["action_id"] is None
    replay = await restarted.apply_storage_box_action("resize", expected=review, **args)
    assert replay["observed_result"] == "expected_state"
    (request,) = providers.mutations("hetzner-storage")
    assert request["body"] == {"storage_box_type": "bx21"}


async def test_box_acknowledgement_rechecks_rotated_resource_at_confirmation(project_services, providers):
    identity = boxes.STAGING_BOX
    args = {"box_id": identity, "type_id": boxes.LARGE_TYPE}
    original = project_services(boxes.STAGING)
    state = providers.storage_box_projects.get(boxes.STAGING)
    state.next_outcome = BoxOutcome(lose_response=True, running_reads=None)
    receipt = await _apply(original, "resize", **args)
    marker = receipt["marker"]
    target = str(identity)
    with pytest.raises(ValueError, match="No eligible"):
        await original.prepare_storage_box_acknowledgement("resize", target, marker)
    state.finish_action(next(iter(state.actions)))
    with pytest.raises(ValueError, match="No eligible"):
        await project_services().prepare_storage_box_acknowledgement("resize", target, marker)

    rotated_token = token_for("rotated-box-recovery")
    providers.hetzner_projects.add_token(boxes.STAGING, rotated_token)
    rotated = project_services(boxes.STAGING, token=rotated_token)
    review = await rotated.prepare_storage_box_acknowledgement("resize", target, marker)
    assert review["proof_mode"] == "rotated_exact_resource"
    phrase = review["confirmation_target"]
    with pytest.raises(ValueError, match="did not match"):
        await rotated.acknowledge_storage_box_action(review, phrase + "-other", surface="cli")
    with pytest.raises(ValueError, match="No eligible"):
        await project_services().acknowledge_storage_box_action(review, phrase, surface="tui")
    with pytest.raises(ValueError, match="fresh Hetzner acknowledgement review"):
        await rotated.acknowledge_storage_box_action(
            {"operation": ["invalid operation"]}, "invalid confirmation", surface="invalid surface",
        )
    with state.lock:
        created = state.boxes[identity]["created"]
        state.boxes[identity]["created"] = "2025-12-31T00:00:00Z"
    with pytest.raises(ValueError, match="No eligible"):
        await rotated.acknowledge_storage_box_action(review, phrase, surface="cli")
    with state.lock:
        state.boxes[identity]["created"] = created
    with pytest.raises(ValueError, match="needs reconciliation"):
        await rotated.prepare_storage_box_action("protect", box_id=identity, delete=True)

    result = await rotated.acknowledge_storage_box_action(review, phrase, surface="cli")
    assert result["status"] == "unknown" and result["operator_disposition"]["proof_mode"] == "rotated_exact_resource"
    later = await rotated.get_storage_box_action_status("resize", target, marker=marker)
    assert later["accepted"] is None and later["operator_disposition"]["fence_active"] is False
    earlier = await original.get_storage_box_action_status("resize", target, marker=marker)
    assert earlier["operator_disposition"] == result["operator_disposition"]
    subsequent_token = token_for("subsequent-box-recovery")
    providers.hetzner_projects.add_token(boxes.STAGING, subsequent_token)
    fresh = await project_services(boxes.STAGING, token=subsequent_token).prepare_storage_box_action(
        "protect", box_id=identity, delete=True,
    )
    assert "may already have taken effect" in fresh["recovery_warning"]
    subsequent = await project_services(boxes.STAGING, token=subsequent_token).get_storage_box_action_status(
        "resize", target, marker=marker,
    )
    assert subsequent["operator_disposition"] == result["operator_disposition"]
    with pytest.raises(ValueError, match="No Storage Box receipt"):
        await project_services().get_storage_box_action_status("resize", target, marker=marker)
    events = [json.loads(line) for line in Path(rotated._config.audit_path).read_text().splitlines()]
    acknowledgements = [event for event in events if event["action"].startswith("hetzner_acknowledgement_")]
    assert [event["action"] for event in acknowledgements] == [
        *["hetzner_acknowledgement_refused"] * 4, "hetzner_acknowledgement_requested",
    ]
    expected = [("resize", "cli"), ("resize", "tui"), (None, None), ("resize", "cli")]
    for event, (operation, surface) in zip(acknowledgements[:-1], expected, strict=True):
        assert set(event) == {"action", "timestamp", "family", "operation", "surface", "success"}
        assert (event["family"], event["operation"], event["surface"], event["success"]) == (
            "storage-boxes", operation, surface, False,
        )
    assert len(providers.mutations("hetzner-storage")) == 1


@pytest.mark.parametrize("expired", [False, True])
async def test_box_acknowledges_action_with_changed_readback(project_services, providers, expired):
    identity = boxes.STAGING_BOX
    service = project_services(boxes.STAGING)
    state = providers.storage_box_projects.get(boxes.STAGING)
    state.next_outcome = BoxOutcome(running_reads=None)
    result = await _apply(service, "resize", box_id=identity, type_id=boxes.LARGE_TYPE)
    action_id, marker = result["action_id"], result["marker"]
    with pytest.raises(ValueError, match="No eligible"):
        await service.prepare_storage_box_acknowledgement("resize", str(identity), marker)

    state.finish_action(action_id)
    with state.lock:
        state.boxes[identity]["storage_box_type"] = state.types[boxes.SMALL_TYPE]
        if expired:
            del state.actions[action_id]
    checked = await service.get_storage_box_action_status("resize", identity, marker=marker)
    assert (checked["status"], checked["action_id"]) == ("pending", action_id)
    prepared = await service.prepare_storage_box_acknowledgement("resize", str(identity), marker)
    status = "not_found" if expired else "success"
    assert prepared["overview"]["recorded_action"]["action_status"] == status
    assert prepared["overview"]["current_resource"]["type_id"] == boxes.SMALL_TYPE
    disposition = await service.acknowledge_storage_box_action(prepared, prepared["confirmation_target"], surface="cli")
    assert (disposition["status"], disposition["accepted"], disposition["action_id"]) == ("pending", True, action_id)
    assert disposition["operator_disposition"]["observed_action_status"] == status
    assert (await service.prepare_storage_box_action("protect", box_id=identity, delete=True))["recovery_warning"]
    assert len(providers.mutations("hetzner-storage")) == 1


async def test_box_connection_failure_releases_create_for_fresh_review(project_services, providers, monkeypatch):
    service = project_services()
    args = {"name": "unsent-storage-box", "type_id": boxes.LARGE_TYPE, "location": "fsn1"}
    request = Session.request

    def fail_before_send(session, *args, **kwargs):
        method = args[0] if args else kwargs["method"]
        if method == "POST":
            raise ConnectTimeout("fixture connection timeout")
        return request(session, *args, **kwargs)

    monkeypatch.setattr(Session, "request", fail_before_send)
    receipt = await _apply(service, "create", password=_password(), **args)
    assert (receipt["status"], receipt["accepted"]) == ("not_sent", False)
    assert await service.list_pending_storage_box_actions() == []
    assert (await service.prepare_storage_box_action("create", **args))["marker"] != receipt["marker"]
    assert providers.mutations("hetzner-storage") == []


async def test_accepted_unreadable_resize_reconciles_when_quiet_and_matching(project_services, providers):
    identity = boxes.STAGING_BOX
    service = project_services(boxes.STAGING)
    state = providers.storage_box_projects.get(boxes.STAGING)
    state.next_outcome = BoxOutcome(incomplete_reply=True, running_reads=None)
    receipt = await _apply(service, "resize", box_id=identity, type_id=boxes.LARGE_TYPE)
    assert (receipt["status"], receipt["accepted"], receipt["action_id"]) == ("pending", True, None)
    with pytest.raises(ValueError, match="No eligible"):
        await service.prepare_storage_box_acknowledgement("resize", str(identity), receipt["marker"])
    state.finish_action(next(iter(state.actions)))
    restarted = project_services(boxes.STAGING)
    result = await restarted.get_storage_box_action_status("resize", identity, marker=receipt["marker"])
    assert (result["status"], result["accepted"], result["action_id"]) == ("observed_state", True, None)
    assert result["box"]["type_id"] == boxes.LARGE_TYPE
    assert await restarted.list_pending_storage_box_actions() == []
    assert len(providers.mutations("hetzner-storage")) == 1


@pytest.mark.parametrize("create_completed", [False, True])
async def test_nested_create_acknowledgement_requires_rotated_positive_proof(
    project_services, providers, create_completed,
):
    identity = boxes.PRIMARY_BOX
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    state.next_outcome = BoxOutcome(lose_response=True, fails=not create_completed)
    service = project_services()
    receipt = await _apply(service, "snapshot_create", box_id=identity, description="Before update")
    marker = receipt["marker"]
    token = token_for("rotated-box-snapshot")
    providers.hetzner_projects.add_token(boxes.PRIMARY, token)
    rotated = project_services(token=token)
    if not create_completed:
        with pytest.raises(ValueError, match="No eligible"):
            await rotated.prepare_storage_box_acknowledgement("snapshot_create", str(identity), marker)
    owner = rotated if create_completed else service
    acknowledgement = await owner.prepare_storage_box_acknowledgement("snapshot_create", str(identity), marker)
    evidence = acknowledgement["overview"]["current_resource"]
    assert bool(evidence["snapshot"]) == create_completed
    if create_completed:
        assert acknowledgement["confirmation_target"].endswith(f"/observed-{evidence['snapshot']['id']}")
    result = await owner.acknowledge_storage_box_action(
        acknowledgement, acknowledgement["confirmation_target"], surface="cli",
    )
    assert result["status"] == "unknown" and result["resource_id"] is None
    if create_completed:
        assert result["operator_disposition"]["observed_ids"] == [evidence["snapshot"]["id"]]
    fresh = await service.prepare_storage_box_action("protect", box_id=identity, delete=True)
    assert fresh["recovery_warning"]
    assert len(providers.mutations("hetzner-storage")) == 1


async def test_unanswered_box_delete_verifies_absence_without_assigning_success(project_services, providers):
    state = providers.storage_box_projects.get(boxes.STAGING)
    state.next_outcome = BoxOutcome(lose_response=True)
    review = await _apply(project_services(boxes.STAGING), "delete", box_id=boxes.STAGING_BOX)
    assert (review["status"], review["accepted"], review["action_id"]) == ("observed_absent", None, None)
    rotated = token_for("box-removed-under-old-credential")
    providers.hetzner_projects.add_token(boxes.STAGING, rotated)
    with pytest.raises(ValueError, match="No eligible"):
        await project_services(boxes.STAGING, token=rotated).prepare_storage_box_acknowledgement(
            "delete", str(boxes.STAGING_BOX), review["marker"],
        )
    assert len(providers.mutations("hetzner-storage")) == 1


async def test_wire_poll_rejects_action_with_unreviewed_resource_links(project_services, providers):
    staging = project_services(boxes.STAGING)
    state = providers.storage_box_projects.get(boxes.STAGING)
    state.next_outcome = BoxOutcome(running_reads=None)
    receipt = await _apply(staging, "resize", box_id=boxes.STAGING_BOX, type_id=boxes.LARGE_TYPE)
    action_id = receipt["action_id"]
    state.finish_action(action_id)
    unexpected = {"type": "primary_ip", "id": 8590900}
    with state.lock:
        state.actions[action_id].action["resources"].append(unexpected)

    restarted = project_services(boxes.STAGING)
    checked = await restarted.get_storage_box_action_status("resize", boxes.STAGING_BOX, marker=receipt["marker"])
    assert (checked["status"], checked["action_id"]) == ("pending", action_id)
    with state.lock:
        state.actions[action_id].action["resources"].remove(unexpected)
    verified = await restarted.get_storage_box_action_status("resize", boxes.STAGING_BOX, marker=receipt["marker"])
    assert verified["status"] == "success" and verified["box"]["type_id"] == boxes.LARGE_TYPE
    assert len(providers.mutations("hetzner-storage")) == 1


@pytest.mark.parametrize("rate", [True, -1, "NaN", "Infinity", "1_00", "unavailable"])
async def test_wire_price_review_marks_unusable_monthly_rates_unknown(project_services, providers, rate):
    primary = project_services()
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    with state.lock:
        regional = next(row for row in state.types[boxes.SMALL_TYPE]["prices"] if row["location"] == "fsn1")
        regional["price_monthly"]["gross"] = rate
    args = {"name": "weekly-box", "type_id": boxes.SMALL_TYPE, "location": "fsn1"}
    review = await primary.prepare_storage_box_action("create", **args)
    assert review["pricing"]["price_status"] == "unknown"
    assert review["pricing"]["rates"]["price_monthly"]["gross"] is None
    with pytest.raises(ValueError, match="verifiable regional monthly price"):
        await primary.apply_storage_box_action("create", expected=review, password=_password(), **args)
    assert providers.mutations("hetzner-storage") == []


async def test_wire_conflicting_regional_rates_stay_unknown(project_services, providers):
    primary = project_services()
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    with state.lock:
        rates = state.types[boxes.SMALL_TYPE]["prices"]
        regional = next(row for row in rates if row["location"] == "fsn1")
        rates.append({**regional, "price_monthly": {"gross": "6.00", "net": "6.00"}})
    args = {"name": "weekly-box", "type_id": boxes.SMALL_TYPE, "location": "fsn1"}
    review = await primary.prepare_storage_box_action("create", **args)
    assert review["pricing"]["price_status"] == "unknown" and review["pricing"]["rates"] is None
    with pytest.raises(ValueError, match="verifiable regional monthly price"):
        await primary.apply_storage_box_action("create", expected=review, password=_password(), **args)
    assert providers.mutations("hetzner-storage") == []


@pytest.mark.parametrize("rate", [0, 6.25])
async def test_wire_known_new_monthly_price_supports_resize_even_if_delta_is_unknown(project_services, providers, rate):
    staging = project_services(boxes.STAGING)
    state = providers.storage_box_projects.get(boxes.STAGING)
    with state.lock:
        state.types[boxes.SMALL_TYPE]["prices"] = []
        regional = next(row for row in state.types[boxes.LARGE_TYPE]["prices"] if row["location"] == "hel1")
        regional["price_monthly"]["gross"] = rate
        del regional["price_hourly"], regional["setup_fee"]
    args = {"box_id": boxes.STAGING_BOX, "type_id": boxes.LARGE_TYPE}
    review = await staging.prepare_storage_box_action("resize", **args)
    pricing = review["pricing"]
    assert pricing["price_status"] == "known" and pricing["rates"]["price_monthly"]["gross"] == str(rate)
    assert pricing["current_rates"] is None and pricing["monthly_gross_change"] is None
    assert (await staging.apply_storage_box_action("resize", expected=review, **args))["status"] == "success"
    assert len(providers.mutations("hetzner-storage")) == 1


async def test_wire_snapshot_rollback_detects_drift_and_requires_its_exact_target(project_services, providers):
    primary = project_services()
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    args = {"box_id": boxes.PRIMARY_BOX, "snapshot_id": boxes.OLDER_SNAPSHOT}
    reviewed = await primary.prepare_storage_box_action("snapshot_rollback", **args)
    assert [item["id"] for item in reviewed["impact"]["newer_snapshots"]] == [boxes.LATEST_SNAPSHOT]
    assert "permanently discarded" in reviewed["impact"]["data"]
    state.seed_snapshot(boxes.PRIMARY_BOX, 8500091, created="2026-01-10T12:00:00Z")
    with pytest.raises(ValueError, match="changed"):
        await primary.apply_storage_box_action("snapshot_rollback", expected=reviewed, **args)
    assert providers.mutations() == []
    completed = await _apply(primary, "snapshot_rollback", **args)
    assert completed["status"] == "success"
    assert list(state.snapshots[boxes.PRIMARY_BOX]) == [boxes.OLDER_SNAPSHOT]
    (post,) = providers.mutations("hetzner-storage")
    assert post["body"] == {"snapshot": f"snapshot-{boxes.OLDER_SNAPSHOT}"}


async def test_wire_failed_action_does_not_appear_as_a_new_snapshot(project_services, providers):
    primary = project_services()
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    state.next_outcome = BoxOutcome(fails=True)
    result = await _apply(primary, "snapshot_create", box_id=boxes.PRIMARY_BOX, description="Not completed")
    assert result["status"] == "failed" and result["accepted"] is True
    assert [item["id"] for item in await primary.list_storage_box_snapshots(boxes.PRIMARY_BOX)] == [
        boxes.OLDER_SNAPSHOT, boxes.LATEST_SNAPSHOT,
    ]
    (post,) = providers.mutations("hetzner-storage")
    assert post["status"] == 201


@pytest.mark.parametrize("original_child_id", [False, True])
async def test_wire_snapshot_observations_stay_with_the_reviewed_parent(project_services, providers, original_child_id):
    primary = project_services()
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    state.next_outcome = BoxOutcome(omit_action=original_child_id, lose_response=not original_child_id)
    args = {"box_id": boxes.PRIMARY_BOX, "description": "Before maintenance"}
    receipt = await _apply(primary, "snapshot_create", **args)
    field = "resource" if original_child_id else "observed_resource"

    checked = await project_services().get_storage_box_action_status(
        "snapshot_create", boxes.PRIMARY_BOX, marker=receipt["marker"],
    )
    assert (checked["status"], checked["accepted"], checked["action_id"]) == (
        "pending" if original_child_id else "unknown", True if original_child_id else None, None,
    )
    assert checked["box"]["id"] == boxes.PRIMARY_BOX and checked[field]["box_id"] == boxes.PRIMARY_BOX
    assert checked[field]["description"] == args["description"]
    assert checked["resource_id"] == (checked[field]["id"] if original_child_id else None)
    assert providers.requests("hetzner-storage", path="/storage_boxes/actions/.*") == []
    assert len(providers.mutations("hetzner-storage")) == 1


async def test_wire_manual_snapshot_requires_exact_reviewed_readback(project_services, providers):
    primary = project_services()
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    state.next_outcome = BoxOutcome(running_reads=None)
    args = {"box_id": boxes.PRIMARY_BOX, "description": "Before maintenance"}
    receipt = await _apply(primary, "snapshot_create", **args)
    state.finish_action(receipt["action_id"])
    target = ("snapshot_create", boxes.PRIMARY_BOX)
    with state.lock:
        actual = state.snapshots[boxes.PRIMARY_BOX][receipt["resource_id"]]
        actual["is_automatic"] = True
    checked = await project_services().get_storage_box_action_status(*target, marker=receipt["marker"])
    assert checked["status"] == "pending" and checked["resource"]["is_automatic"] is True
    with state.lock:
        actual.update(is_automatic=False, description="Other snapshot")
    checked = await project_services().get_storage_box_action_status(*target, marker=receipt["marker"])
    assert checked["status"] == "pending" and checked["resource"]["description"] == "Other snapshot"
    with state.lock:
        actual["description"] = args["description"]
    checked = await project_services().get_storage_box_action_status(*target, marker=receipt["marker"])
    assert checked["status"] == "success" and checked["resource"]["description"] == args["description"]
    assert len(providers.mutations("hetzner-storage")) == 1


async def test_wire_management_actions_and_secret_redaction(project_services, providers, journey):
    from servonaut.config.manager import CONFIG_DIR

    service = project_services()
    password = _password()
    created = await _apply(service, "create", name="weekly-box", type_id=boxes.SMALL_TYPE, location="fsn1", password=password)
    assert created["status"] == "success"
    box_id = created["box_id"]
    steps = (
        ("access", {"access_settings": {"ssh_enabled": True}}, None),
        ("password_reset", {}, password),
        ("snapshot_schedule", {"schedule": {"max_snapshots": 4, "minute": 20, "hour": 7, "day_of_week": 1}}, None),
        ("snapshot_schedule", {"schedule": None}, None),
        ("snapshot_create", {"description": "First archive"}, None),
        ("subaccount_create", {"name": "archive", "home_directory": "/archive"}, password),
    )
    outcomes = []
    for operation, arguments, secret in steps:
        result = await _apply(service, operation, box_id=box_id, password=secret, **arguments)
        assert result["status"] == "success", operation
        outcomes.append(result)
    snapshot_id, subaccount_id = (item["resource_id"] for item in outcomes[-2:])
    for operation, args, secret in (
        ("snapshot_delete", {"snapshot_id": snapshot_id}, None),
        ("subaccount_edit", {"subaccount_id": subaccount_id, "description": "Nightly archive"}, None),
        ("subaccount_access", {"subaccount_id": subaccount_id, "access_settings": {"readonly": True}}, None),
        ("subaccount_home", {"subaccount_id": subaccount_id, "home_directory": "/archive/daily"}, None),
        ("subaccount_password_reset", {"subaccount_id": subaccount_id}, password),
        ("subaccount_delete", {"subaccount_id": subaccount_id}, None),
        ("protect", {"delete": True}, None),
    ):
        assert (await _apply(service, operation, box_id=box_id, password=secret, **args))["status"] == "success", operation
    with pytest.raises(ValueError, match="protection"):
        await service.prepare_storage_box_action("delete", box_id=box_id)
    assert (await _apply(service, "protect", box_id=box_id, delete=False))["status"] == "success"
    assert (await _apply(service, "delete", box_id=box_id))["status"] == "success"
    assert providers.storage_box_projects.get(boxes.PRIMARY).box(box_id) is None
    logged = [item["body"]["password"] for item in providers.mutations("hetzner-storage")
              if item["body"] and "password" in item["body"]]
    redacted = logged == ["<redacted>"] * 4
    assert redacted, "The fake must redact all four password submissions."
    exposed = (
        password in json.dumps([created, *outcomes])
        or password in (journey.staging / "boxes-audit.jsonl").read_text()
        or password.encode() in (CONFIG_DIR / "hetzner-storage-box-recovery" / "receipts.sqlite3").read_bytes()
    )
    assert not exposed, "The generated fixture password must only reach the provider."


async def test_wire_interruption_and_unreadable_ack_keep_provisioning_one_shot(project_services, providers):
    service = project_services()
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    for outcome, known in (
        (BoxOutcome(lose_response=True), False), (BoxOutcome(incomplete_reply=True), True),
    ):
        args = {"name": f"interrupted-box-{known}", "type_id": boxes.SMALL_TYPE, "location": "fsn1"}
        reviewed = await service.prepare_storage_box_action("create", **args)
        state.next_outcome = outcome
        result = await service.apply_storage_box_action("create", expected=reviewed, password=_password(), **args)
        assert result["status"] == ("pending" if known else "unknown")
        assert result["accepted"] is (True if known else None)
        assert result["box_id"] is result["action_id"] is None
        with state.lock:
            accepted = next(item for item in state.boxes.values() if item["labels"].get(REQUEST_LABEL) == reviewed["marker"])
            accepted["name"] = f"kept-box-{known}"
        with pytest.raises(ValueError, match="reconciliation"):
            await service.prepare_storage_box_action("create", **args)
        replay = await service.apply_storage_box_action("create", expected=reviewed, **args)
        assert replay["box_id"] is None
    rotated = token_for("rotated-box-fixture")
    providers.hetzner.token = rotated
    new_connection = project_services(token=rotated)
    assert await new_connection.list_storage_boxes()
    with pytest.raises(ValueError, match="No Storage Box receipt"):
        await new_connection.get_storage_box_action_status("create", args["name"], marker=reviewed["marker"])
    with pytest.raises(ValueError, match="reconciliation"):
        await new_connection.prepare_storage_box_action("create", **args)
    posts = providers.requests("hetzner-storage", method="POST", path="/storage_boxes")
    assert len(posts) == 2 and all(item["status"] == 201 for item in posts)
