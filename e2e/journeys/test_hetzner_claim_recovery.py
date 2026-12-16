"""Only evidence from the submitted write can release or settle its recovery fence."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from pathlib import Path
from threading import Event

import pytest
from requests import Session
from requests.exceptions import ConnectTimeout, ReadTimeout

from e2e.harness import placement_fleet as placement
from e2e.harness.fake_providers.hetzner import SeedImage
from e2e.journeys.test_hetzner_rebuild_sdk import (
    REBUILD_IMAGE_ID, REBUILD_SERVER_ID, rebuild_providers,
)
from servonaut.services.hetzner_service import HetznerError, HetznerPlacementCreateIncomplete, HetznerService

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]
_NAME = "approved-launch"


async def _review_and_submit(service, operation):
    if operation == "snapshot":
        marker = await service.prepare_image_recovery("create", server_id=REBUILD_SERVER_ID)
        return await service.create_snapshot(REBUILD_SERVER_ID, "Approved snapshot", marker=marker)
    if operation == "rebuild":
        review = await service.prepare_server_rebuild(REBUILD_SERVER_ID, REBUILD_IMAGE_ID)
        return await service.rebuild_from_image(REBUILD_SERVER_ID, REBUILD_IMAGE_ID, marker=review["marker"])
    if operation == "clone":
        return await service.clone_from_snapshot(
            REBUILD_IMAGE_ID, _NAME, server_type="cax11", location="fsn1", allow_no_ssh_keys=True,
        )
    return await service.create_server(
        _NAME, placement_group_id=placement.STAGING_TARGET.group_id,
        server_type="cx23", location="fsn1", image="debian-12", allow_no_ssh_keys=True,
        wait_until_running=False, confirm=lambda _: True,
    )


async def _status(service, operation):
    if operation == "snapshot":
        return await service.get_snapshot_status(REBUILD_SERVER_ID)
    if operation == "rebuild":
        return await service.get_rebuild_status(REBUILD_SERVER_ID)
    if operation == "clone":
        return await service.get_clone_status(_NAME)
    return await service.get_grouped_server_create_status(_NAME)


@pytest.mark.parametrize("operation", ["snapshot", "clone", "rebuild", "grouped"])
@pytest.mark.parametrize("fault", ["before-send", "lost-reply", "intermediary-refusal"])
async def test_restart_distinguishes_unsent_writes_from_lost_replies(
    rebuild_providers, providers, monkeypatch, operation, fault,
):
    state, config = rebuild_providers
    state.seed_placement_groups((placement.STAGING_TARGET,))
    service = HetznerService(config, allow_ambient_token=False)
    request = Session.request
    intercepted = False
    sent = fault != "before-send"

    def fail_once(session, method, url, **kwargs):
        nonlocal intercepted
        if method == "POST" and not intercepted:
            intercepted = True
            if not sent:
                raise ConnectTimeout("fixture connection was never established")
            response = request(session, method, url, **kwargs).raise_for_status()
            if fault == "intermediary-refusal":
                response.status_code = 403
                response._content = b'{"error":{"code":"gateway_refused","message":"fixture","details":{}}}'
                return response
            raise ReadTimeout("fixture provider response was lost")
        return request(session, method, url, **kwargs)

    monkeypatch.setattr(Session, "request", fail_once)
    if operation == "grouped":
        if sent:
            with pytest.raises(HetznerPlacementCreateIncomplete):
                await _review_and_submit(service, operation)
        else:
            with pytest.raises(HetznerError, match="not sent.*fresh review"):
                await _review_and_submit(service, operation)
    else:
        result = await _review_and_submit(service, operation)
        assert result["status"] == ("unknown" if sent else "failed")
        assert result["accepted"] is (None if sent else False)
    assert intercepted

    restarted = HetznerService(config, allow_ambient_token=False)
    status = await _status(restarted, operation)
    assert status["status"] == ("unknown" if sent else "failed")
    assert status["action_id"] is None
    assert len(providers.mutations("hetzner")) == int(sent)
    if sent:
        if operation in {"clone", "grouped"}:
            # A matching resource is visible. It has no causal ID in the original receipt.
            assert status["observed_server_id"] > 0 and status["server_id"] is None
        with pytest.raises(HetznerError):
            await _review_and_submit(restarted, operation)
        assert len(providers.mutations("hetzner")) == 1
    else:
        fresh = await _review_and_submit(restarted, operation)
        assert fresh["id"] if operation == "grouped" else fresh["accepted"] is True
        assert len(providers.mutations("hetzner")) == 1


@pytest.mark.parametrize("operation", ["snapshot", "clone", "rebuild", "grouped"])
async def test_local_disposition_keeps_original_outcome_and_requires_separate_review(
    rebuild_providers, providers, monkeypatch, operation,
):
    state, config = rebuild_providers
    state.seed_placement_groups((placement.STAGING_TARGET,))
    service = HetznerService(config, allow_ambient_token=False)
    request = Session.request
    old_review = None
    if operation == "snapshot":
        old_review = await service.prepare_image_recovery("create", server_id=REBUILD_SERVER_ID)
    elif operation == "clone":
        old_review = await service.prepare_image_recovery("clone", image_id=REBUILD_IMAGE_ID, name=_NAME)
    marker: str
    with monkeypatch.context() as patch:
        def lose_reply(session, method, url, **kwargs):
            response = request(session, method, url, **kwargs)
            if method == "POST":
                response.raise_for_status()
                raise ReadTimeout("fixture accepted the write and lost its reply")
            return response

        patch.setattr(Session, "request", lose_reply)
        if operation == "grouped":
            with pytest.raises(HetznerPlacementCreateIncomplete) as interruption:
                await _review_and_submit(service, operation)
            marker = interruption.value.marker
        else:
            marker = (await _review_and_submit(service, operation))["marker"]

    target = REBUILD_SERVER_ID if operation in {"snapshot", "rebuild"} else _NAME
    action = "grouped-launch" if operation == "grouped" else operation
    audit = Path(config.audit_path)
    before = await _status(service, operation)
    assert before["status"] == "unknown"
    reviewed_after = len(providers.requests("hetzner"))
    review = await service.prepare_cloud_recovery_acknowledgement(action, target, marker=marker)
    assert review["provider_status"] == "unknown" and review["impact"]
    reviewed_requests = providers.requests("hetzner")[reviewed_after:]
    reviewed_queries = {entry["api_path"]: entry["query"] for entry in reviewed_requests}
    assert reviewed_queries["/servers/actions"] == {"page": "1", "status": "running"}
    if operation == "snapshot":
        assert reviewed_queries["/images"] == {
            "page": "1", "type": "snapshot", "label_selector": f"servonaut-snapshot-request={marker}",
        }
    elif operation == "rebuild":
        assert set(reviewed_queries) == {
            f"/servers/{REBUILD_SERVER_ID}", f"/images/{REBUILD_IMAGE_ID}", "/servers/actions",
        }
        assert review["evidence"]["server"]["id"] == REBUILD_SERVER_ID
        assert review["evidence"]["reviewed_image"]["id"] == REBUILD_IMAGE_ID
    else:
        label = "servonaut-clone-request" if operation == "clone" else "servonaut-placement-launch"
        assert reviewed_queries["/servers"] == {"page": "1", "label_selector": f"{label}={marker}"}
    fresh_token = "fixture-rotated-cloud"
    providers.hetzner_projects.add_token(state.label, fresh_token)
    rotated = HetznerService(replace(config, api_token=fresh_token), allow_ambient_token=False)
    traces = providers.requests("hetzner")
    for candidate in (marker, "1" * 32):
        with pytest.raises(ValueError, match="No unresolved Cloud receipt could be verified") as rejected:
            await rotated.prepare_cloud_recovery_acknowledgement(action, target, marker=candidate)
        assert candidate not in str(rejected.value)
    assert providers.requests("hetzner") == traces
    with pytest.raises(ValueError, match="did not match"):
        await service.acknowledge_cloud_recovery(
            action, target, marker=marker, review=review, confirmation="wrong", surface="cli",
        )
    refusals = [event for line in audit.read_text().splitlines()
                if (event := json.loads(line))["action"] == "hetzner_acknowledgement_refused"]
    assert len(refusals) == 1 and "marker" not in refusals[0] and "target" not in refusals[0]
    if operation == "snapshot":
        with state._lock:
            state.servers[REBUILD_SERVER_ID]["status"] = "off"
        with pytest.raises(ValueError, match="changed"):
            await service.acknowledge_cloud_recovery(
                action, target, marker=marker, review=review, confirmation=review["confirmation_target"], surface="cli",
            )
        assert "operator_acknowledged_unknown" not in audit.read_text()
        review = await service.prepare_cloud_recovery_acknowledgement(action, target, marker=marker)
    saved_audit = audit.with_suffix(".before-ack")
    audit.rename(saved_audit)
    audit.mkdir()
    with pytest.raises((ValueError, HetznerError), match="durably audit"):
        await service.acknowledge_cloud_recovery(
            action, target, marker=marker, review=review, confirmation=review["confirmation_target"], surface="cli",
        )
    assert "operator_disposition" not in await _status(service, operation)
    assert len(providers.mutations("hetzner")) == 1
    audit.rmdir()
    saved_audit.rename(audit)
    disposed = await service.acknowledge_cloud_recovery(
        action, target, marker=marker, review=review, confirmation=review["confirmation_target"], surface="cli",
    )
    assert len(providers.mutations("hetzner")) == 1
    assert ["unknown", None, marker] == [disposed[key] for key in ("status", "accepted", "marker")]
    disposition = disposed["operator_disposition"]
    assert disposition["fence_active"] is False
    assert disposition["observed_ids"] == review["evidence"].get("observed_ids", [])
    assert "operator_acknowledged_unknown" in audit.read_text()
    with pytest.raises(ValueError, match="No unresolved Cloud receipt could be verified"):
        await service.acknowledge_cloud_recovery(
            action, target, marker=marker, review=review, confirmation=review["confirmation_target"], surface="cli",
        )

    restarted = HetznerService(config, allow_ambient_token=False)
    status = await _status(restarted, operation)
    assert status["status"] == before["status"] and status["operator_disposition"] == disposition
    repeat_warning = await restarted.cloud_recovery_repeat_warning(action, target)
    assert repeat_warning
    assert await rotated.cloud_recovery_repeat_warning(action, target) == repeat_warning
    if operation == "snapshot":
        with pytest.raises(HetznerError, match="Request a fresh review"):
            await restarted.create_snapshot(REBUILD_SERVER_ID, "Earlier review", marker=old_review)
        fresh = await restarted.prepare_image_recovery("create", server_id=REBUILD_SERVER_ID)
        assert fresh != marker
        assert (await restarted.create_snapshot(REBUILD_SERVER_ID, "New paid review", marker=fresh))["accepted"] is True
    elif operation == "rebuild":
        fresh = await restarted.prepare_server_rebuild(REBUILD_SERVER_ID, REBUILD_IMAGE_ID)
        assert fresh["marker"] != marker and fresh["previous_outcome_warning"] == repeat_warning
    else:
        if operation == "clone":
            with pytest.raises(HetznerError, match="Request a fresh review"):
                await restarted.clone_from_snapshot(
                    REBUILD_IMAGE_ID, _NAME, server_type="cax11", location="fsn1", marker=old_review,
                    allow_no_ssh_keys=True,
                )
        fresh = await restarted.prepare_image_recovery("clone", image_id=REBUILD_IMAGE_ID, name=_NAME)
        assert fresh != marker
        options = {"server_type": "cx23", "location": "fsn1", "image": "debian-12",
                   "allow_no_ssh_keys": True, "wait_until_running": False}
        with pytest.raises(HetznerError, match="Review and confirm the current price"):
            await restarted.create_server(_NAME, **options)

        def confirm_stock(summary: dict) -> bool:
            assert summary["previous_outcome_warning"] == repeat_warning
            assert (summary["monthly_price_gross"], summary["currency"]) == ("3.79", "EUR")
            return True

        with pytest.raises(HetznerError, match="already exists"):
            await restarted.create_server(_NAME, **options, confirm=confirm_stock, review_stock_repeat=True)
        assert len(providers.mutations("hetzner")) == 1
        with state._lock:
            previous = next(item for item in state.servers.values() if item["name"] == _NAME)
            previous["name"] = "renamed-launch"
        created = await restarted.create_server(_NAME, **options, confirm=confirm_stock, review_stock_repeat=True)
        assert created["name"] == _NAME and created["id"] != str(previous["id"])
        last = providers.mutations("hetzner")[-1]["body"]
        assert last["name"] == _NAME and "placement_group" not in last
        assert (last["server_type"], last["image"], last["location"]) == (101, 202, 1)
    assert len(providers.mutations("hetzner")) == (1 if operation == "rebuild" else 2)


@pytest.mark.parametrize("operation", ["clone", "snapshot"])
async def test_acknowledgement_handles_changed_inventory_after_a_lost_response(
    rebuild_providers, providers, monkeypatch, operation,
):
    state, config = rebuild_providers
    service = HetznerService(config, allow_ambient_token=False)
    request = Session.request

    def lose_reply(session, method, url, **kwargs):
        response = request(session, method, url, **kwargs)
        if method == "POST":
            response.raise_for_status()
            raise ReadTimeout("fixture accepted the write and lost its reply")
        return response

    with monkeypatch.context() as patch:
        patch.setattr(Session, "request", lose_reply)
        marker = (await _review_and_submit(service, operation))["marker"]
    with state._lock:
        if operation == "clone":
            server = next(server for server in state.servers.values() if server["name"] == _NAME)
            server["name"] = "renamed-after-launch"
        else:
            del state.servers[REBUILD_SERVER_ID]
    if operation == "snapshot":
        state.seed_images((
            SeedImage(901, "snapshot", "Other request", created_from=(REBUILD_SERVER_ID, "source")),
            SeedImage(902, "backup", "Same label, different type", created_from=(REBUILD_SERVER_ID, "source"),
                      labels=(("servonaut-snapshot-request", marker),)),
        ))
    target = _NAME if operation == "clone" else REBUILD_SERVER_ID
    review = await service.prepare_cloud_recovery_acknowledgement(operation, target, marker=marker)
    if operation == "clone":
        assert review["overview"]["observed_resources"][0]["name"] == "renamed-after-launch"
        assert (await _status(service, operation))["observed_name"] == "renamed-after-launch"
    else:
        assert review["overview"]["source_server"]["observation"] == "not_found"
        (observed_image,) = review["evidence"]["observed_ids"]
        assert observed_image not in {901, 902}
    result = await service.acknowledge_cloud_recovery(
        operation, target, marker=marker, review=review, confirmation=review["confirmation_target"], surface="cli",
    )
    assert result["status"] == "unknown" and result["accepted"] is None
    assert len(providers.mutations("hetzner")) == 1


async def test_acknowledge_grouped_launch_after_wire_acceptance_and_membership_change(rebuild_providers, providers):
    state, config = rebuild_providers
    group = placement.STAGING_TARGET.group_id
    state.seed_placement_groups((placement.STAGING_TARGET,))
    state.placement_groups.omit_next_server_membership = True
    service = HetznerService(config, allow_ambient_token=False)
    with pytest.raises(HetznerPlacementCreateIncomplete) as interrupted:
        await _review_and_submit(service, "grouped")
    receipt = interrupted.value
    assert receipt.server_id and receipt.action_id and receipt.marker
    with state._lock:
        server = state.servers[receipt.server_id]
        state.placement_groups.set_server_group(server, group)
    with pytest.raises(ValueError, match="Check status"):
        await service.prepare_cloud_recovery_acknowledgement("grouped-launch", _NAME, marker=receipt.marker)

    with state._lock:
        state.placement_groups.set_server_group(server, None)
        server["name"] = "renamed-grouped-launch"
    status = await _status(service, "grouped")
    assert status["status"] == "partial" and status["observed_name"] == server["name"]
    review = await service.prepare_cloud_recovery_acknowledgement("grouped-launch", _NAME, marker=receipt.marker)
    assert review["overview"]["recorded_action"] == {"id": receipt.action_id, "status": "success"}
    assert review["overview"]["recorded_server"]["placement_group_id"] is None
    assert review["confirmation_target"].endswith(f"/observed-{receipt.server_id}")
    applied = await service.acknowledge_cloud_recovery(
        "grouped-launch", _NAME, marker=receipt.marker, review=review,
        confirmation=review["confirmation_target"], surface="cli",
    )
    assert (applied["status"], applied["accepted"], applied["server_id"], applied["action_id"]) == (
        "pending", True, receipt.server_id, receipt.action_id,
    )
    assert providers.requests("hetzner", method="GET", path=f"/servers/actions/{receipt.action_id}")
    assert providers.requests("hetzner", method="GET", path=f"/placement_groups/{group}")
    assert len(providers.mutations("hetzner")) == 1


async def test_rebuild_acknowledgement_defers_to_original_provider_action(rebuild_providers, providers):
    state, config = rebuild_providers
    state.script_next_rebuild(pending=True)
    service = HetznerService(config, allow_ambient_token=False)
    submitted = await _review_and_submit(service, "rebuild")
    assert submitted["status"] == "pending"
    with pytest.raises(ValueError, match="Check status"):
        await service.prepare_cloud_recovery_acknowledgement("rebuild", REBUILD_SERVER_ID, marker=submitted["marker"])
    assert providers.requests("hetzner", method="GET", path=f"/servers/actions/{submitted['action_id']}")
    state.finish_rebuild(submitted["action_id"])
    status = await _status(service, "rebuild")
    assert status["status"] == "success" and status["action_id"] == submitted["action_id"]
    with pytest.raises(ValueError, match="No unresolved Cloud receipt"):
        await service.prepare_cloud_recovery_acknowledgement("rebuild", REBUILD_SERVER_ID, marker=submitted["marker"])
    assert len(providers.mutations("hetzner")) == 1


async def test_acknowledgement_refuses_a_live_submission_and_its_running_action(
    rebuild_providers, providers, monkeypatch,
):
    state, config = rebuild_providers
    state.script_next_snapshot(running_reads=None)
    service = HetznerService(config, allow_ambient_token=False)
    marker = await service.prepare_image_recovery("create", server_id=REBUILD_SERVER_ID)
    entered, release = Event(), Event()
    request = Session.request

    def hold(session, method, url, **kwargs):
        if method == "POST":
            entered.set()
            assert release.wait(5)
        return request(session, method, url, **kwargs)

    monkeypatch.setattr(Session, "request", hold)
    submission = asyncio.create_task(service.create_snapshot(REBUILD_SERVER_ID, "Approved snapshot", marker=marker))
    try:
        assert await asyncio.to_thread(entered.wait, 5)
        with pytest.raises(ValueError, match="still in progress"):
            await service.prepare_cloud_recovery_acknowledgement("snapshot", REBUILD_SERVER_ID, marker=marker)
    finally:
        release.set()
    assert (await submission)["status"] == "pending"
    with pytest.raises(ValueError, match="Check status for the recorded provider action"):
        await service.prepare_cloud_recovery_acknowledgement("snapshot", REBUILD_SERVER_ID, marker=marker)
    assert len(providers.mutations("hetzner")) == 1


async def test_connection_failure_during_readback_cannot_retire_an_acknowledged_snapshot(
    rebuild_providers, providers, monkeypatch,
):
    _, config = rebuild_providers
    service = HetznerService(config, allow_ambient_token=False)
    request = Session.request
    replied = False

    def lose_evidence(session, method, url, **kwargs):
        nonlocal replied
        if replied and method == "GET":
            raise ConnectTimeout("fixture read connection was never established")
        response = request(session, method, url, **kwargs)
        if method == "POST":
            response.raise_for_status()
            replied = True
            response._content = b"{"
        return response

    marker = await service.prepare_image_recovery("create", server_id=REBUILD_SERVER_ID)
    monkeypatch.setattr(Session, "request", lose_evidence)
    result = await service.create_snapshot(REBUILD_SERVER_ID, "Approved snapshot", marker=marker)
    assert (result["status"], result["accepted"], result["action_id"]) == ("pending", True, None)
    with pytest.raises(HetznerError, match="unresolved"):
        await service.prepare_image_recovery("create", server_id=REBUILD_SERVER_ID)
    assert len(providers.mutations("hetzner")) == 1
