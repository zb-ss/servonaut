"""Cloud acknowledgement evidence verified through the service and local journal."""

import hashlib
import json
import sqlite3
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from sqlite3 import Row
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from servonaut.services.hetzner_image_recovery import ImageRecoveryError, ImageRecoveryJournal
from servonaut.services.hetzner_image_actions import prepare_image_action
from servonaut.services.hetzner_service import HetznerError, HetznerService
from tests.test_hetzner_image_recovery import recovery_config


class CloudReads:
    def __init__(self, report_status: Callable[[int], None], responses: dict) -> None:
        self.report_status = report_status
        self.responses = responses

    def request(self, method: str, path: str, **kwargs: Any) -> dict:
        from hcloud import APIException

        assert method == "GET"
        response = self.responses[path]
        if callable(response):
            response = response(**kwargs)
        if isinstance(response, tuple):
            status, code = response
            self.report_status(status)
            raise APIException(code, "fixture", {})
        self.report_status(200)
        return response


def _page(field: str, rows: list[dict]) -> dict:
    return {field: rows, "meta": {"pagination": {
        "page": 1, "per_page": 25, "previous_page": None, "next_page": None, "last_page": 1,
        "total_entries": len(rows),
    }}}


@pytest.fixture
def receipts(recovery_config, monkeypatch):
    service = HetznerService(recovery_config, allow_ambient_token=False)
    responses: dict = {
        "/servers/7": {"server": {"id": 7, "name": "web-1", "status": "off", "locked": False, "volumes": []}},
        "/images": _page("images", []),
        "/servers": _page("servers", []),
        "/servers/actions": _page("actions", []),
    }
    monkeypatch.setattr(service, "_get_image_action_client", lambda *, observe_read_status: CloudReads(
        observe_read_status, responses,
    ))
    return service, responses


def _claim(service: HetznerService, operation: str, target: str, **fields: Any) -> tuple[ImageRecoveryJournal, Row]:
    journal = service._image_recovery_journal()
    receipt = journal.prepare(
        operation, target, marker=None, **{"server_id": None, "image_id": None, "name": None, **fields},
    )
    assert journal.claim(receipt, "submitted")
    return journal, receipt


def _snapshot(marker: str, *, status: str = "available") -> dict:
    return {
        "id": 61, "status": status, "type": "snapshot", "created_from": {"id": 7},
        "image_size": 1.2, "labels": {"servonaut-snapshot-request": marker},
    }


async def _acknowledge(service: HetznerService, operation: str, target: int | str, review: dict, **changes: Any) -> dict:
    args = {"marker": review["marker"], "review": review, "confirmation": review["confirmation_target"], "surface": "cli"}
    return await service.acknowledge_cloud_recovery(operation, target, **{**args, **changes})


@pytest.mark.asyncio
async def test_snapshot_ack_binds_observed_paid_resource_without_inventing_provider_success(receipts):
    service, responses = receipts
    journal, receipt = _claim(service, "create", "7", server_id=7)
    marker = receipt["marker"]
    responses["/images"] = _page("images", [_snapshot(marker)])
    review = await service.prepare_cloud_recovery_acknowledgement("snapshot", 7, marker=marker)
    assert "exists (ID 61)" in review["impact"]
    assert review["confirmation_target"].endswith("/observed-61")
    with pytest.raises(ValueError, match="did not match"):
        await _acknowledge(service, "snapshot", 7, review, confirmation=review["confirmation_target"].removesuffix("/observed-61"))
    status = await _acknowledge(service, "snapshot", 7, review)
    assert (status["status"], status["accepted"], status["image_id"]) == ("unknown", None, None)
    assert status["operator_disposition"]["observed_resources"] == [{"id": 61, "status": "available", "image_size": 1.2}]
    journal.remember(receipt, {"status": "success", "accepted": True, "image_id": 61}, from_submission=True)
    assert journal.summary(journal.find("create", "7", marker=marker)) == status
    refusal, accepted = [json.loads(line) for line in Path(service._config.audit_path).read_text().splitlines()]
    assert refusal["action"] == "hetzner_acknowledgement_refused"
    assert {"marker", "target", "confirmation"}.isdisjoint(refusal)
    assert accepted["observed_ids"] == [61]
    with pytest.raises(ValueError, match="No unresolved Cloud receipt"):
        await _acknowledge(service, "snapshot", 7, review)


@pytest.mark.parametrize("response, error", [
    ((401, "unauthorized"), "current Cloud inventory"),
    ((503, "service_error"), "current Cloud inventory"),
    ({"images": [], "meta": {"pagination": {"next_page": 2}}}, "current Cloud inventory"),
    (_page("images", [_snapshot("foreign-marker")]), "current Cloud inventory"),
    ("creating", "Check status"),
])
@pytest.mark.asyncio
async def test_snapshot_ack_requires_complete_current_authenticated_evidence(receipts, response, error):
    service, responses = receipts
    _, receipt = _claim(service, "create", "7", server_id=7)
    responses["/images"] = (
        _page("images", [_snapshot(receipt["marker"], status=response)]) if isinstance(response, str) else response
    )
    with pytest.raises(ValueError, match=error):
        await service.prepare_cloud_recovery_acknowledgement("snapshot", 7, marker=receipt["marker"])


@pytest.mark.parametrize("action", [{"action": {"id": 29, "status": "running"}}, {"action": {"id": 29, "status": "success"}}])
@pytest.mark.asyncio
async def test_recorded_action_must_use_normal_reconciliation_when_available(receipts, action):
    service, responses = receipts
    journal, receipt = _claim(service, "create", "7", server_id=7)
    journal.remember(receipt, {"status": "pending", "action_id": 29, "accepted": True}, from_submission=True)
    responses["/servers/actions/29"] = action
    with pytest.raises(ValueError, match="Check status"):
        await service.prepare_cloud_recovery_acknowledgement("snapshot", 7, marker=receipt["marker"])


@pytest.mark.parametrize("operation, target", [("grouped-launch", "web-1"), ("rebuild", 7)])
@pytest.mark.asyncio
async def test_missing_prerequisite_does_not_prove_original_outcome(receipts, operation, target):
    service, responses = receipts
    if operation == "grouped-launch":
        journal = service._grouped_launch_journal()
        receipt = journal.prepare_launch("web-1", "web-1", 23, "review")
        assert journal.claim(receipt, "submitted")
        path, field, resource_id = "/placement_groups/23", "placement_group", 23
    else:
        _, receipt = _claim(service, "rebuild", "7", server_id=7, image_id=51)
        path, field, resource_id = "/images/51", "rebuild_source_image", 51
    responses[path] = (503, "not_found")
    with pytest.raises(ValueError, match="current Cloud inventory"):
        await service.prepare_cloud_recovery_acknowledgement(operation, target, marker=receipt["marker"])
    responses[path] = (404, "not_found")
    review = await service.prepare_cloud_recovery_acknowledgement(operation, target, marker=receipt["marker"])
    assert review["overview"][field] == {"id": resource_id, "observation": "not_found"}
    result = await _acknowledge(service, operation, target, review)
    assert result["status"] == "unknown"
    assert result["operator_disposition"]["prerequisite_observations"] == review["overview"]


@pytest.mark.asyncio
async def test_missing_rebuild_target_requires_consistent_authenticated_inventory(receipts):
    service, responses = receipts
    _, receipt = _claim(service, "rebuild", "7", server_id=7, image_id=51)
    responses["/servers/7"] = (404, "not_found")
    responses["/images/51"] = (404, "not_found")
    responses["/servers"] = _page("servers", [{"id": 7}])
    with pytest.raises(ValueError, match="current Cloud inventory"):
        await service.prepare_cloud_recovery_acknowledgement("rebuild", 7, marker=receipt["marker"])
    responses["/servers"] = _page("servers", [{"id": 8}])
    review = await service.prepare_cloud_recovery_acknowledgement("rebuild", 7, marker=receipt["marker"])
    assert review["overview"] == {
        "rebuild_target": {"id": 7, "observation": "not_found"},
        "rebuild_source_image": {"id": 51, "observation": "not_found"},
    }
    result = await _acknowledge(service, "rebuild", 7, review)
    assert result["status"] == "unknown" and result["action_id"] is None
    assert result["operator_disposition"]["prerequisite_observations"] == review["overview"]


@pytest.mark.parametrize("change", [{"locked": True}, {"status": "starting"}], ids=["locked", "starting"])
@pytest.mark.asyncio
async def test_rebuild_acknowledgement_rejects_a_target_that_became_busy(receipts, change):
    service, responses = receipts
    journal, receipt = _claim(service, "rebuild", "7", server_id=7, image_id=51)
    responses["/images/51"] = {"image": {"id": 51, "status": "available"}}
    review = await service.prepare_cloud_recovery_acknowledgement("rebuild", 7, marker=receipt["marker"])
    responses["/servers/7"]["server"].update(change)
    with pytest.raises(ValueError, match="Check status"):
        await _acknowledge(service, "rebuild", 7, review)
    current = journal.find("rebuild", "7", marker=receipt["marker"])
    assert current["status"] == "unknown" and current["operator_disposition"] is None


@pytest.mark.parametrize("legacy", [False, True], ids=["stable", "legacy"])
@pytest.mark.asyncio
async def test_launch_disposition_releases_fence_through_rotation_and_across_projects(receipts, recovery_config, legacy):
    service, _ = receipts
    journal, receipt = _claim(service, "clone", "web-1", name="web-1", image_id=51)
    foreign = HetznerService(
        replace(recovery_config, api_token="other-test-token", recovery_project_id="2" * 32), allow_ambient_token=False,
    )
    other_journal = foreign._image_recovery_journal()
    marker = receipt["marker"]
    with pytest.raises(ValueError, match="No unresolved Cloud receipt") as known:
        await foreign.prepare_cloud_recovery_acknowledgement("clone", "web-1", marker=marker)
    with pytest.raises(ValueError) as missing:
        await foreign.prepare_cloud_recovery_acknowledgement("clone", "web-1", marker="a" * 32)
    assert str(known.value) == str(missing.value) and marker not in str(known.value)
    review = await service.prepare_cloud_recovery_acknowledgement("clone", "web-1", marker=marker)
    old_scope = hashlib.sha256(f'{receipt["scope"]}:{receipt["origin"]}'.encode()).hexdigest()
    await _acknowledge(service, "clone", "web-1", review)
    with sqlite3.connect(journal._path) as db:
        if legacy:
            db.execute("UPDATE operator_dispositions SET scope = ? WHERE marker = ?", (old_scope, marker))
        else:
            assert db.execute("SELECT scope FROM operator_dispositions").fetchone()[0] == receipt["scope"]
    rotated = HetznerService(replace(recovery_config, api_token="rotated-test-token"), allow_ambient_token=False)
    for new_service in (rotated, foreign):
        new_journal = new_service._image_recovery_journal()
        new_journal.require_server_launch_resolved("WEB-1")
        assert await new_service.cloud_recovery_repeat_warning("clone", "WEB-1") == review["impact"]
    assert other_journal.disposition_fingerprint("clone", "WEB-1") == journal.disposition_fingerprint("clone", "web-1")


@pytest.mark.parametrize("operation, receipt_operation", [("snapshot", "create"), ("rebuild", "rebuild")])
@pytest.mark.asyncio
async def test_foreign_target_requires_fresh_impact_review_without_disclosing_receipt(
    receipts, recovery_config, operation, receipt_operation,
):
    service, responses = receipts
    other = HetznerService(
        replace(recovery_config, api_token="other-test-token", recovery_project_id="2" * 32), allow_ambient_token=False,
    )
    journal = other._image_recovery_journal()
    fields = {"marker": None, "server_id": 7, "image_id": 51 if operation == "rebuild" else None, "name": None}
    old = journal.prepare(receipt_operation, "7", **fields)
    _, receipt = _claim(service, receipt_operation, "7", server_id=7, image_id=fields["image_id"])
    responses["/images/51"] = {"image": {"id": 51, "status": "available"}}
    review = await service.prepare_cloud_recovery_acknowledgement(operation, 7, marker=receipt["marker"])
    await _acknowledge(service, operation, 7, review)
    warning = await other.cloud_recovery_repeat_warning(operation, 7)
    assert warning == review["impact"] and receipt["marker"] not in warning
    with pytest.raises(ImageRecoveryError, match="fresh review"):
        journal.claim(old, "old")
    assert journal.claim(journal.prepare(receipt_operation, "7", **fields), "fresh")


@pytest.mark.asyncio
async def test_network_recheck_releases_write_lock_and_detects_receipt_change(receipts):
    service, responses = receipts
    journal, receipt = _claim(service, "create", "7", server_id=7)
    review = await service.prepare_cloud_recovery_acknowledgement("snapshot", 7, marker=receipt["marker"])

    def change_receipt(**kwargs):
        # This journal write needs to acquire its own BEGIN IMMEDIATE connection.
        journal.remember(receipt, {"status": "pending", "action_id": 29, "accepted": True}, from_submission=True)
        return _page("images", [])

    responses["/images"] = change_receipt
    with pytest.raises(HetznerError, match="receipt changed"):
        await _acknowledge(service, "snapshot", 7, review)
    assert journal.find("create", "7", marker=receipt["marker"])["operator_disposition"] is None


@pytest.mark.parametrize("operation", ["clone", "grouped-launch"])
@pytest.mark.asyncio
async def test_renamed_marker_candidate_remains_an_observation(receipts, operation):
    service, responses = receipts
    if operation == "clone":
        _, receipt = _claim(service, "clone", "web-1", name="web-1", image_id=51)
        label = "servonaut-clone-request"
    else:
        journal = service._grouped_launch_journal()
        receipt = journal.prepare_launch("web-1", "web-1", 23, "review")
        assert journal.claim(receipt, "submitted")
        responses["/placement_groups/23"] = (404, "not_found")
        label = "servonaut-placement-launch"
    candidate = {
        "id": 61, "name": "renamed", "status": "running", "locked": False, "labels": {label: receipt["marker"]},
    }
    for busy in ({"locked": True}, {"status": "starting"}):
        responses["/servers"] = _page("servers", [{**candidate, **busy}])
        with pytest.raises(ValueError, match="Check status"):
            await service.prepare_cloud_recovery_acknowledgement(operation, "web-1", marker=receipt["marker"])
    responses["/servers"] = _page("servers", [candidate])
    review = await service.prepare_cloud_recovery_acknowledgement(operation, "web-1", marker=receipt["marker"])
    assert review["target"] == "web-1" and review["confirmation_target"].endswith("/observed-61")
    assert review["overview"]["observed_resources"][0]["name"] == "renamed"
    status = await _acknowledge(service, operation, "web-1", review)
    assert status["status"] == "unknown" and status["server_id"] is None
    assert status["operator_disposition"]["observed_ids"] == [61]


@pytest.mark.parametrize("server_exists", [False, True])
@pytest.mark.asyncio
async def test_grouped_terminal_action_can_be_reviewed_after_resource_changes(receipts, server_exists):
    service, responses = receipts
    journal = service._grouped_launch_journal()
    receipt = journal.prepare_launch("web-1", "web-1", 23, "review")
    assert journal.claim(receipt, "submitted")
    journal.remember(receipt, {"status": "pending", "accepted": True, "server_id": 31, "action_id": 19}, from_submission=True)
    action = {"id": 19, "status": "running", "command": "create_server", "resources": [{"type": "server", "id": 31}]}
    responses["/servers/actions/19"] = {"action": action}
    responses["/placement_groups/23"] = (404, "not_found")
    responses["/servers/31"] = {"server": {
        "id": 31, "name": "renamed", "status": "running", "locked": False, "labels": {}, "placement_group": None,
    }} if server_exists else (404, "not_found")
    with pytest.raises(ValueError, match="Check status"):
        await service.prepare_cloud_recovery_acknowledgement("grouped-launch", "web-1", marker=receipt["marker"])
    action["status"] = "success"
    if server_exists:
        group = {"id": 23, "name": "spread-group", "type": "spread", "servers": [31]}
        server = responses["/servers/31"]["server"]
        server.update(placement_group=group, labels={"servonaut-placement-launch": receipt["marker"]})
        responses["/placement_groups/23"] = {"placement_group": group}
        responses["/servers"] = _page("servers", [server])
        with pytest.raises(ValueError, match="Check status"):
            await service.prepare_cloud_recovery_acknowledgement("grouped-launch", "web-1", marker=receipt["marker"])
        server["placement_group"] = None
        group["servers"].clear()
    review = await service.prepare_cloud_recovery_acknowledgement("grouped-launch", "web-1", marker=receipt["marker"])
    assert review["overview"]["recorded_action"] == {"id": 19, "status": "success"}
    assert review["overview"]["recorded_server"]["id"] == 31
    result = await _acknowledge(service, "grouped-launch", "web-1", review)
    assert (result["status"], result["accepted"], result["server_id"], result["action_id"]) == ("pending", True, 31, 19)
    assert result["operator_disposition"]["observed_ids"] == ([31] if server_exists else [])


@pytest.mark.asyncio
async def test_deleted_snapshot_source_is_reported_after_complete_inventory(receipts):
    service, responses = receipts
    _, receipt = _claim(service, "create", "7", server_id=7)
    responses["/servers/7"] = (404, "not_found")
    review = await service.prepare_cloud_recovery_acknowledgement("snapshot", 7, marker=receipt["marker"])
    assert review["overview"]["source_server"] == {"id": 7, "observation": "not_found"}
    result = await _acknowledge(service, "snapshot", 7, review)
    assert result["status"] == "unknown" and result["image_id"] is None


@pytest.mark.parametrize("operation, receipt_operation", [("snapshot", "create"), ("clone", "clone")])
@pytest.mark.asyncio
async def test_terminal_action_and_missing_recorded_paid_resource_remain_separate_evidence(
    receipts, operation, receipt_operation,
):
    service, responses = receipts
    snapshot = operation == "snapshot"
    target = 7 if snapshot else "web-1"
    journal, receipt = _claim(
        service, receipt_operation, str(target), name=None if snapshot else target,
        server_id=7 if snapshot else None, image_id=None if snapshot else 51,
    )
    resource = "image" if snapshot else "server"
    journal.remember(
        receipt, {"status": "pending", "accepted": True, "action_id": 19, f"{resource}_id": 31},
        from_submission=True,
    )
    rows = [{"type": resource, "id": 31}]
    if snapshot:
        rows.append({"type": "server", "id": 7})
    action = {
        "id": 19, "command": "create_image" if snapshot else "create_server", "status": "success",
        "resources": rows,
    }
    responses["/servers/actions/19"] = {"action": action}
    path = f"/{resource}s/31"
    # An exact lookup must trigger normal status even when the marker listing is empty.
    present = {**_snapshot("different-marker"), "id": 31} if snapshot else {
        "id": 31, "name": "renamed", "status": "off", "locked": False, "labels": {},
    }
    responses[path] = {resource: present}
    with pytest.raises(ValueError, match="Check status"):
        await service.prepare_cloud_recovery_acknowledgement(operation, target, marker=receipt["marker"])

    responses[path] = (404, "not_found")
    review = await service.prepare_cloud_recovery_acknowledgement(operation, target, marker=receipt["marker"])
    assert review["confirmation_target"].endswith("/recorded-31")
    assert review["overview"][f"recorded_{resource}"] == {"id": 31, "observation": "not_found"}
    action["status"] = "error"
    with pytest.raises(ValueError, match="Check status"):
        await _acknowledge(service, operation, target, review)
    assert journal.find(receipt_operation, str(target), marker=receipt["marker"])["operator_disposition"] is None
    action["status"] = "success"
    result = await _acknowledge(service, operation, target, review)
    assert (result["status"], result[f"{resource}_id"], result["action_id"]) == ("pending", 31, 19)


@pytest.mark.parametrize("locked, server_id, allowed", [(True, 8, False), (False, 7, False), (False, 8, True)])
@pytest.mark.asyncio
async def test_snapshot_requires_unlocked_source_and_no_relevant_running_action(receipts, locked, server_id, allowed):
    service, responses = receipts
    _, receipt = _claim(service, "create", "7", server_id=7)
    responses["/servers/7"]["server"]["locked"] = locked
    responses["/servers/actions"] = _page("actions", [{
        "id": 31, "command": "create_image", "status": "running", "resources": [{"type": "server", "id": server_id}],
    }])
    if allowed:
        assert await service.prepare_cloud_recovery_acknowledgement("snapshot", 7, marker=receipt["marker"])
    else:
        with pytest.raises(ValueError, match="Check status"):
            await service.prepare_cloud_recovery_acknowledgement("snapshot", 7, marker=receipt["marker"])


@pytest.mark.asyncio
async def test_missing_action_resource_type_cannot_exclude_the_reviewed_server(receipts):
    service, responses = receipts
    _, receipt = _claim(service, "create", "7", server_id=7)
    responses["/servers/actions"] = _page("actions", [{
        "id": 31, "command": "create_image", "status": "running",
        "resources": [{"type": "server", "id": 8}, {"id": 7}],
    }])
    with pytest.raises(ValueError, match="current Cloud inventory"):
        await service.prepare_cloud_recovery_acknowledgement("snapshot", 7, marker=receipt["marker"])


@pytest.mark.parametrize("operation", ["create", "clone"])
@pytest.mark.asyncio
async def test_only_repeated_paid_image_write_requires_current_monthly_quote(operation):
    quote = AsyncMock(return_value=None)
    submit = AsyncMock(return_value={"status": "pending"})
    warning = AsyncMock(return_value=None)
    service = SimpleNamespace(
        create_snapshot=submit, clone_from_snapshot=submit, cloud_recovery_repeat_warning=warning,
        prepare_image_recovery=AsyncMock(return_value="1" * 32),
        get_snapshot_source=AsyncMock(return_value={"name": "web-1"}),
        get_server_image=AsyncMock(return_value={"status": "available", "type": "snapshot"}),
        image_clone_defaults=lambda: ("cx23", "fsn1"),
        get_clone_ssh_keys=AsyncMock(return_value=[]), get_snapshot_price=quote, get_clone_price=quote,
    )
    arguments = {"server_id": 7, "description": "New snapshot"} if operation == "create" else {"image_id": 51, "name": "web-1"}
    first = await prepare_image_action(service, "fixture", operation, arguments)
    assert first.preview["price"] is None
    warning.return_value = "A previous request may already be billed."
    with pytest.raises(ValueError, match="current monthly price"):
        await prepare_image_action(service, "fixture", operation, arguments)
    valid = {"currency": "EUR", "monthly_price_per_gb_gross": "0.02"} if operation == "create" else {
        "currency": "EUR", "monthly_price_gross": "5.5", "primary_ipv4_monthly_price_gross": "0.5",
    }
    quote.return_value = valid
    reviewed = await prepare_image_action(service, "fixture", operation, arguments)
    assert reviewed.preview["price"] == valid
    quote.return_value = {**valid, "currency": "USD"}
    with pytest.raises(ValueError, match="current price changed"):
        await reviewed.submit()
    submit.assert_not_awaited()
    quote.return_value = valid
    assert await reviewed.submit() == {"status": "pending"}
