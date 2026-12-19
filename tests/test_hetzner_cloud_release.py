"""Typed local release of Cloud receipts that the current token cannot check."""

import json
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from servonaut.config.schema import mutation_confirm_ttl_seconds
from servonaut.services.hetzner_cloud_recovery import CLOUD_REPEAT_IMPACT
from servonaut.services.hetzner_image_recovery import ImageRecoveryError
from servonaut.services.hetzner_image_actions import prepare_image_action
from hcloud import APIException
from requests.exceptions import ConnectionError as RequestsConnectionError

from servonaut.services.hetzner_service import HetznerError, HetznerService
from tests.test_hetzner_image_recovery import recovery_config  # noqa: F401

DISPOSITION = "operator_released_without_provider_evidence"
CASES = [("clone", "web-1"), ("snapshot", 7), ("rebuild", 7), ("grouped-launch", "web-1")]


def _stub_provider(service: HetznerService, monkeypatch, *, found: bool = False, error: Exception | None = None) -> list:
    """Replace the saved-ID status reads. Returns the reads made, in order."""
    reads: list = []

    def read(_client, _target, **ids):
        reads.append(ids)
        if error is not None:
            raise error
        return {"image": object() if found else None, "server": object() if found else None,
                "image_id": ids.get("image_id"), "server_id": ids.get("server_id")}

    monkeypatch.setattr(service, "_get_image_action_client", lambda **_kwargs: object())
    monkeypatch.setattr(service, "_read_snapshot_status", read)
    monkeypatch.setattr(service, "_read_clone_status", lambda client, target, **ids: read(client, target, **ids))
    return reads


def _submit(service: HetznerService, operation: str, target: Any) -> tuple[Any, Any]:
    if operation == "grouped-launch":
        journal = service._grouped_launch_journal()
        receipt = journal.prepare_launch("web-1", "web-1", 23, "review")
    else:
        journal = service._image_recovery_journal()
        fields = {
            "clone": ("clone", "web-1", {"name": "web-1", "image_id": 51, "server_id": None}),
            "snapshot": ("create", "7", {"server_id": 7, "image_id": None, "name": None}),
            "rebuild": ("rebuild", "7", {"server_id": 7, "image_id": 51, "name": None}),
        }
        kind, name, columns = fields[operation]
        receipt = journal.prepare(kind, name, marker=None, **columns)
    assert journal.claim(receipt, "submitted")
    return journal, receipt


@pytest.fixture
def held(recovery_config, monkeypatch):  # noqa: F811
    def make(operation: str, target: Any, **config: Any):
        original = HetznerService(replace(recovery_config, **config), allow_ambient_token=False)
        journal, receipt = _submit(original, operation, target)
        rotated = HetznerService(
            replace(recovery_config, api_token="rotated-test-token", **config), allow_ambient_token=False,
        )
        rotated.reads = _stub_provider(rotated, monkeypatch)
        return original, rotated, journal, receipt
    return make


async def _release(service: HetznerService, operation: str, target: Any, review: dict, **changes: Any) -> dict:
    args = {"marker": review["marker"], "review": review, "confirmation": review["confirmation_target"], "surface": "cli"}
    return await service.release_cloud_recovery(operation, target, **{**args, **changes})


def _rows(service: HetznerService) -> list[dict]:
    return [json.loads(line) for line in Path(service._config.audit_path).read_text().splitlines()]


def _assert_refused(service: HetznerService, journal: Any, receipt: Any, operation: str, kind: str, target: str) -> None:
    last = _rows(service)[-1]
    assert last["action"] == "hetzner_acknowledgement_refused" and last["proof_mode"] == "no_provider_evidence"
    assert {"marker", "target", "confirmation"}.isdisjoint(last)
    current = journal.find(kind, target, marker=receipt["marker"]) if operation != "grouped-launch" else receipt
    assert current is not None


@pytest.mark.parametrize("label, expected", [("staging", "staging"), ("", "hetzner")])
@pytest.mark.parametrize("operation, target", CASES)
@pytest.mark.asyncio
async def test_review_content(held, monkeypatch, operation, target, label, expected):
    _, rotated, journal, receipt = held(operation, target, label=label)
    if operation == "grouped-launch":
        _stub_launch_reads(rotated, monkeypatch, in_group=False)
    if operation in ("clone", "grouped-launch"):
        journal.remember(receipt, {"status": "pending", "server_id": 31, "action_id": 29, "accepted": True}, from_submission=True)
    review = await rotated.prepare_cloud_recovery_release(operation, target, marker=receipt["marker"])
    name = "web-1" if operation in ("clone", "grouped-launch") else "7"
    assert review["confirmation_target"] == f"{expected}/{operation}/{name}/release-unverified"
    assert review["notice"] == "The current token can't check the outcome of this submission."
    assert review["proof_mode"] == "no_provider_evidence"
    assert review["impact"] == CLOUD_REPEAT_IMPACT[operation]
    release = review["release"]
    assert bool(rotated.reads) == (operation == "clone")
    assert (release["operation"], release["name"]) == (operation, name)
    assert release["submitted_around"].endswith(" UTC")
    assert any("Hetzner Console" in line for line in release["checklist"])
    assert any(name in line for line in release["checklist"][1:2])
    if operation in ("clone", "grouped-launch"):
        assert release["provider_ids"] == {"server_id": 31, "action_id": 29}
    else:
        assert all(isinstance(value, int) for value in release["provider_ids"].values())


@pytest.mark.asyncio
async def test_accepted_release_unblocks_without_claiming_nonexistence(held):
    _, rotated, journal, receipt = held("clone", "web-1")
    with pytest.raises(Exception, match="current token can't check"):
        rotated._image_recovery_journal().require_server_launch_resolved("WEB-1")
    review = await rotated.prepare_cloud_recovery_release("clone", "web-1", marker=receipt["marker"])
    result = await _release(rotated, "clone", "web-1", review)
    assert (result["status"], result["accepted"]) == ("unknown", None)
    disposition = result["operator_disposition"]
    assert disposition["disposition"] == DISPOSITION
    assert disposition["proof_mode"] == "no_provider_evidence" and disposition["fence_active"] is False
    rows = _rows(rotated)
    assert [row["action"] for row in rows] == ["hetzner_acknowledgement_requested"]
    assert rows[0]["disposition"] == DISPOSITION and rows[0]["proof_mode"] == "no_provider_evidence"
    rotated._image_recovery_journal().require_server_launch_resolved("WEB-1")
    assert rotated._image_recovery_journal().prepare(
        "clone", "web-1", marker=None, name="web-1", image_id=51, server_id=None,
    )


@pytest.mark.asyncio
async def test_failed_unreconciled_snapshot_can_be_released(held):
    _, rotated, journal, receipt = held("snapshot", 7)
    journal.remember(receipt, {"status": "failed", "accepted": False, "image_id": 51}, from_submission=True)
    assert journal.summary(rotated._image_recovery_journal().find_unverified("create", "7", receipt["marker"]))["requires_reconciliation"]
    review = await rotated.prepare_cloud_recovery_release("snapshot", 7, marker=receipt["marker"])
    result = await _release(rotated, "snapshot", 7, review)
    disposition = result["operator_disposition"]
    assert disposition["disposition"] == DISPOSITION and disposition["fence_active"] is False
    assert disposition["provider_status"] == "failed" and result["status"] == "failed"
    assert rotated._image_recovery_journal().prepare("create", "7", marker=None, server_id=7, image_id=None, name=None)
    assert await rotated.cloud_recovery_repeat_warning("snapshot", 7) == CLOUD_REPEAT_IMPACT["snapshot"]


@pytest.mark.asyncio
async def test_refused_over_mcp(held):
    _, rotated, journal, receipt = held("clone", "web-1")
    review = await rotated.prepare_cloud_recovery_release("clone", "web-1", marker=receipt["marker"])
    with pytest.raises(ValueError, match="local CLI or workspace"):
        await _release(rotated, "clone", "web-1", review, surface="mcp")
    _assert_refused(rotated, journal, receipt, "clone", "clone", "web-1")
    assert journal.find("clone", "web-1", marker=receipt["marker"])["operator_disposition"] is None


@pytest.mark.asyncio
async def test_refused_with_unverified_identity(held):
    _, rotated, _, receipt = held("clone", "web-1")
    blind = HetznerService(replace(rotated._config, recovery_project_id=""), allow_ambient_token=False)
    with pytest.raises(ValueError, match="project identity could not be verified"):
        await blind.prepare_cloud_recovery_release("clone", "web-1", marker=receipt["marker"])
    review = await rotated.prepare_cloud_recovery_release("clone", "web-1", marker=receipt["marker"])
    with pytest.raises(ValueError, match="project identity could not be verified"):
        await _release(blind, "clone", "web-1", review)
    assert _rows(blind)[-1]["action"] == "hetzner_acknowledgement_refused"


@pytest.mark.asyncio
async def test_foreign_project_is_indistinguishable_from_unknown_marker(held):
    _, rotated, journal, receipt = held("clone", "web-1")
    foreign = HetznerService(replace(rotated._config, recovery_project_id="2" * 32), allow_ambient_token=False)
    messages = []
    for marker in (receipt["marker"], "a" * 32):
        with pytest.raises(ValueError, match="No unresolved Cloud receipt") as error:
            await foreign.prepare_cloud_recovery_release("clone", "web-1", marker=marker)
        messages.append(str(error.value))
        assert marker not in messages[-1]
    assert messages[0] == messages[1]
    assert journal.find("clone", "web-1", marker=receipt["marker"])["operator_disposition"] is None


@pytest.mark.asyncio
async def test_wrong_phrase_and_forged_or_expired_review(held):
    _, rotated, journal, receipt = held("clone", "web-1")
    review = await rotated.prepare_cloud_recovery_release("clone", "web-1", marker=receipt["marker"])
    with pytest.raises(ValueError, match="did not match"):
        await _release(rotated, "clone", "web-1", review, confirmation="staging/clone/web-1/acknowledge")
    _assert_refused(rotated, journal, receipt, "clone", "clone", "web-1")
    with pytest.raises(ValueError, match="fresh"):
        await _release(rotated, "clone", "web-1", {**review, "prepared_at": "now"})
    with pytest.raises(ValueError, match="expired"):
        await _release(rotated, "clone", "web-1", {**review, "prepared_at": time.time() - mutation_confirm_ttl_seconds() - 5})
    _assert_refused(rotated, journal, receipt, "clone", "clone", "web-1")
    assert journal.find("clone", "web-1", marker=receipt["marker"])["operator_disposition"] is None


@pytest.mark.asyncio
async def test_stale_review_and_second_use_are_refused(held):
    _, rotated, journal, receipt = held("clone", "web-1")
    review = await rotated.prepare_cloud_recovery_release("clone", "web-1", marker=receipt["marker"])
    journal.remember(receipt, {"status": "pending", "server_id": 31, "action_id": 29, "accepted": True}, from_submission=True)
    with pytest.raises(ValueError, match="changed|did not match"):
        await _release(rotated, "clone", "web-1", review)
    fresh = await rotated.prepare_cloud_recovery_release("clone", "web-1", marker=receipt["marker"])
    await _release(rotated, "clone", "web-1", fresh)
    with pytest.raises(ValueError, match="No unresolved Cloud receipt"):
        await _release(rotated, "clone", "web-1", fresh)
    _assert_refused(rotated, journal, receipt, "clone", "clone", "web-1")


@pytest.mark.asyncio
async def test_verified_original_connection_cannot_release(held):
    original, rotated, _, receipt = held("clone", "web-1")
    with pytest.raises(ValueError, match="can be released without provider evidence"):
        await original.prepare_cloud_recovery_release("clone", "web-1", marker=receipt["marker"])
    review = await rotated.prepare_cloud_recovery_release("clone", "web-1", marker=receipt["marker"])
    with pytest.raises(ValueError, match="can be released without provider evidence"):
        await _release(original, "clone", "web-1", review)
    assert _rows(original)[-1]["action"] == "hetzner_acknowledgement_refused"


@pytest.mark.asyncio
async def test_paid_repeat_gate_is_unchanged_after_release(held):
    _, rotated, journal, receipt = held("snapshot", 7)
    review = await rotated.prepare_cloud_recovery_release("snapshot", 7, marker=receipt["marker"])
    await _release(rotated, "snapshot", 7, review)
    warning = await rotated.cloud_recovery_repeat_warning("snapshot", 7)
    assert warning == CLOUD_REPEAT_IMPACT["snapshot"] and "may exist and be billed" in warning
    quote = AsyncMock(return_value=None)
    service = SimpleNamespace(
        create_snapshot=AsyncMock(), cloud_recovery_repeat_warning=rotated.cloud_recovery_repeat_warning,
        prepare_image_recovery=AsyncMock(return_value="1" * 32), get_snapshot_source=AsyncMock(return_value={"name": "web-1"}),
        get_snapshot_price=quote,
    )
    arguments = {"server_id": 7, "description": "New snapshot"}
    with pytest.raises(ValueError, match="current monthly price"):
        await prepare_image_action(service, "fixture", "create", arguments)
    quote.return_value = {"currency": "EUR", "monthly_price_per_gb_gross": "0.02"}
    preview = (await prepare_image_action(service, "fixture", "create", arguments)).preview
    assert "may exist and be billed" in preview["previous_outcome_warning"]


@pytest.mark.asyncio
async def test_review_prepared_before_release_needs_a_fresh_review(held, recovery_config):  # noqa: F811
    original = HetznerService(recovery_config, allow_ambient_token=False)
    journal = original._image_recovery_journal()
    columns = {"name": "web-1", "image_id": 51, "server_id": None}
    early = journal.prepare("clone", "web-1", marker=None, **columns)
    receipt = journal.prepare("clone", "web-1", marker=None, **columns)
    assert journal.claim(receipt, "submitted")
    rotated = HetznerService(replace(recovery_config, api_token="rotated-test-token"), allow_ambient_token=False)
    review = await rotated.prepare_cloud_recovery_release("clone", "web-1", marker=receipt["marker"])
    await _release(rotated, "clone", "web-1", review)
    assert rotated._refuse_unresolved_server_launch("web-1") is not None
    with pytest.raises(ImageRecoveryError, match="fresh review"):
        journal.claim(early, "submitted")


@pytest.mark.asyncio
async def test_hold_has_no_automatic_expiry(held, monkeypatch):
    _, rotated, _, receipt = held("clone", "web-1")
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 400 * 86400)
    with pytest.raises(HetznerError, match="current token can't check"):
        rotated._refuse_unresolved_server_launch("web-1")


def test_no_mcp_module_exposes_the_release():
    root = Path(__file__).resolve().parents[1] / "src" / "servonaut" / "mcp"
    for path in root.rglob("*.py"):
        text = path.read_text()
        assert "cloud_recovery_release" not in text and "release_cloud_recovery" not in text, path


def _accepted(journal: Any, receipt: Any, operation: str) -> None:
    ids = {"image_id": 51, "action_id": 29} if operation == "snapshot" else {"server_id": 31, "action_id": 29}
    journal.remember(receipt, {"status": "pending", "accepted": True, **ids}, from_submission=True)


@pytest.mark.parametrize("operation, target", [("snapshot", 7), ("clone", "web-1")])
@pytest.mark.asyncio
async def test_release_is_refused_when_saved_ids_let_the_token_check(held, monkeypatch, operation, target):
    _, rotated, journal, receipt = held(operation, target)
    _accepted(journal, receipt, operation)
    rotated.reads = _stub_provider(rotated, monkeypatch, found=True)
    with pytest.raises(ValueError, match=rf"can check this submission.*{operation}-status {target} --marker {receipt['marker']}"):
        await rotated.prepare_cloud_recovery_release(operation, target, marker=receipt["marker"])
    assert len(rotated.reads) == 1
    assert rotated._image_recovery_journal().find_unverified(journal_kind(operation), str(target), receipt["marker"]) is None
    verified = rotated._image_recovery_journal().find(journal_kind(operation), str(target), marker=receipt["marker"])
    assert verified["credential_verified"] and verified["operator_disposition"] is None
    last = _rows(rotated)[-1]
    assert last["action"] == "hetzner_acknowledgement_refused" and last["proof_mode"] == "no_provider_evidence"
    assert {"marker", "target", "confirmation"}.isdisjoint(last)


def journal_kind(operation: str) -> str:
    return "create" if operation == "snapshot" else operation


@pytest.mark.parametrize("operation, target", [("snapshot", 7), ("clone", "web-1")])
@pytest.mark.parametrize("error", [
    None, APIException("not_found", "gone", None), APIException("forbidden", "no access", None),
], ids=["absent", "not-found", "forbidden"])
@pytest.mark.asyncio
async def test_release_review_is_returned_when_saved_ids_cannot_be_read(held, monkeypatch, operation, target, error):
    _, rotated, journal, receipt = held(operation, target)
    _accepted(journal, receipt, operation)
    rotated.reads = _stub_provider(rotated, monkeypatch, error=error)
    review = await rotated.prepare_cloud_recovery_release(operation, target, marker=receipt["marker"])
    assert review["notice"] == "The current token can't check the outcome of this submission."
    assert len(rotated.reads) == 1
    result = await _release(rotated, operation, target, review)
    assert result["operator_disposition"]["disposition"] == DISPOSITION


@pytest.mark.parametrize("operation, target", [("snapshot", 7), ("clone", "web-1")])
@pytest.mark.parametrize("error", [
    RequestsConnectionError("down"), APIException("rate_limit_exceeded", "slow down", None),
    APIException(503, "unavailable", None), APIException("service_error", "oops", None),
], ids=["connection", "rate-limit", "http-503", "service-error"])
@pytest.mark.asyncio
async def test_transient_read_error_keeps_the_hold(held, monkeypatch, operation, target, error):
    _, rotated, journal, receipt = held(operation, target)
    _accepted(journal, receipt, operation)
    rotated.reads = _stub_provider(rotated, monkeypatch, error=error)
    with pytest.raises(ValueError, match="Could not complete the check of the saved IDs. The hold stays. Try again."):
        await rotated.prepare_cloud_recovery_release(operation, target, marker=receipt["marker"])
    assert rotated._image_recovery_journal().find_unverified(journal_kind(operation), str(target), receipt["marker"])
    assert _rows(rotated)[-1]["action"] == "hetzner_acknowledgement_refused"


@pytest.mark.asyncio
async def test_receipt_verified_after_the_review_cannot_be_released(held, monkeypatch):
    _, rotated, journal, receipt = held("snapshot", 7)
    _accepted(journal, receipt, "snapshot")
    rotated.reads = _stub_provider(rotated, monkeypatch)
    review = await rotated.prepare_cloud_recovery_release("snapshot", 7, marker=receipt["marker"])
    rotated._image_recovery_journal().verify_receipt_credential(receipt, 51)
    with pytest.raises(ValueError, match="No unresolved Cloud receipt"):
        await _release(rotated, "snapshot", 7, review)
    current = journal.find("create", "7", marker=receipt["marker"])
    assert current["operator_disposition"] is None


@pytest.mark.parametrize("accepted, expected", [
    (True, "not been checked with the current token.*clone-status NAME"), (False, "current token can't check it"),
])
@pytest.mark.asyncio
async def test_hold_refusal_names_the_status_command_only_when_saved_ids_exist(held, accepted, expected):
    _, rotated, journal, receipt = held("clone", "web-1")
    if accepted:
        _accepted(journal, receipt, "clone")
    with pytest.raises(Exception, match=expected):
        rotated._image_recovery_journal().require_server_launch_resolved("web-1")


async def _status(service: HetznerService, operation: str, target: Any, **kwargs: Any) -> dict:
    read = {
        "clone": service.get_clone_status, "snapshot": service.get_snapshot_status,
        "rebuild": service.get_rebuild_status, "grouped-launch": service.get_grouped_server_create_status,
    }[operation]
    return await read(target, **kwargs)


async def _release_hold(rotated: HetznerService, operation: str, target: Any, receipt: Any) -> None:
    review = await rotated.prepare_cloud_recovery_release(operation, target, marker=receipt["marker"])
    await _release(rotated, operation, target, review)


@pytest.mark.parametrize("operation, target", CASES)
@pytest.mark.asyncio
async def test_released_receipt_status_reports_the_release_without_a_provider_read(held, operation, target):
    _, rotated, _journal, receipt = held(operation, target)
    await _release_hold(rotated, operation, target, receipt)
    rotated.reads.clear()
    result = await _status(rotated, operation, target, marker=receipt["marker"])
    assert result["status"] == "unknown" and result["disposition"] == DISPOSITION
    assert "remains unverified" in result["next_step"]
    assert set(result) == {"status", "disposition", "next_step"}
    assert rotated.reads == []


@pytest.mark.asyncio
async def test_released_status_with_a_mismatching_supplied_id_is_refused(held):
    _, rotated, journal, receipt = held("snapshot", 7)
    _accepted(journal, receipt, "snapshot")
    await _release_hold(rotated, "snapshot", 7, receipt)
    with pytest.raises(HetznerError, match="do not match"):
        await rotated.get_snapshot_status(7, marker=receipt["marker"], image_id=52)


@pytest.mark.parametrize("operation, target", [("rebuild", 7), ("grouped-launch", "web-1")])
@pytest.mark.asyncio
async def test_unverified_status_error_points_to_the_release_without_the_marker(held, operation, target):
    _, rotated, _journal, receipt = held(operation, target)
    with pytest.raises(HetznerError, match="--release-unverified --marker MARKER") as raised:
        await _status(rotated, operation, target, marker=receipt["marker"])
    assert receipt["marker"] not in str(raised.value)
    await _release_hold(rotated, operation, target, receipt)
    result = await _status(rotated, operation, target, marker=receipt["marker"])
    assert result["disposition"] == DISPOSITION


@pytest.mark.parametrize("operation, target", [("snapshot", 7), ("clone", "web-1")])
@pytest.mark.asyncio
async def test_failed_receipt_refusal_points_to_the_release(held, operation, target):
    _, rotated, journal, receipt = held(operation, target)
    journal.remember(receipt, {"status": "failed", "accepted": False, "image_id": 51}, from_submission=True)
    with pytest.raises(HetznerError, match="--release-unverified --marker MARKER"):
        await _status(rotated, operation, target, marker=receipt["marker"])


@pytest.mark.parametrize("operation, target", [("snapshot", 7), ("clone", "web-1")])
@pytest.mark.asyncio
async def test_status_after_release_and_repeat_finds_the_repeat(held, operation, target):
    _, rotated, _journal, receipt = held(operation, target)
    await _release_hold(rotated, operation, target, receipt)
    journal = rotated._image_recovery_journal()
    columns = {"server_id": 7, "image_id": None} if operation == "snapshot" else {"image_id": 51, "server_id": None}
    repeat = journal.prepare(journal_kind(operation), str(target), marker=None, name=None if operation == "snapshot" else "web-1", **columns)
    assert journal.claim(repeat, "submitted")
    saved = {"image_id": 77} if operation == "snapshot" else {"server_id": 77}
    journal.remember(repeat, {"status": "pending", "accepted": True, "action_id": 5, **saved}, from_submission=True)
    kind = journal_kind(operation)
    for ids in ({}, {"action_id": 5}, saved):
        assert journal.find(kind, str(target), marker=None, **ids)["marker"] == repeat["marker"]


@pytest.mark.asyncio
async def test_released_status_for_an_unverified_credential_hides_saved_ids(held):
    original, rotated, journal, receipt = held("snapshot", 7)
    _accepted(journal, receipt, "snapshot")
    await _release_hold(rotated, "snapshot", 7, receipt)
    reduced = await rotated.get_snapshot_status(7, marker=receipt["marker"])
    assert set(reduced) == {"status", "disposition", "next_step"}
    full = await original.get_snapshot_status(7, marker=receipt["marker"])
    assert full["image_id"] == 51 and full["operator_disposition"]["disposition"] == DISPOSITION


def _stub_launch_reads(service: HetznerService, monkeypatch, *, in_group: bool, error: Exception | None = None) -> None:
    server = {"id": 31, "placement_group_id": 23}
    group = {"id": 23, "type": "spread", "server_ids": [31] if in_group else []}

    def find(_client, _marker, _server_id):
        if error is not None:
            raise error
        return server

    monkeypatch.setattr(service, "_get_image_action_client", lambda **_kwargs: object())
    monkeypatch.setattr("servonaut.services.hetzner_placement_groups._find_launch_server", find)
    monkeypatch.setattr("servonaut.services.hetzner_placement_groups._group", lambda _client, _id: object())
    monkeypatch.setattr("servonaut.services.hetzner_placement_groups._group_view", lambda _group: group)


def _saved_launch(journal, receipt) -> None:
    journal.remember(receipt, {"status": "pending", "server_id": 31, "action_id": 29, "accepted": True}, from_submission=True)


@pytest.mark.asyncio
async def test_grouped_launch_release_is_refused_when_the_saved_server_is_in_its_group(held, monkeypatch):
    _, rotated, journal, receipt = held("grouped-launch", "web-1")
    _saved_launch(journal, receipt)
    _stub_launch_reads(rotated, monkeypatch, in_group=True)
    with pytest.raises(ValueError, match=rf"can check this submission.*launch-status web-1 --marker {receipt['marker']}"):
        await rotated.prepare_cloud_recovery_release("grouped-launch", "web-1", marker=receipt["marker"])
    assert _rows(rotated)[-1]["action"] == "hetzner_acknowledgement_refused"


@pytest.mark.asyncio
async def test_grouped_launch_release_review_is_returned_when_the_server_is_not_in_its_group(held, monkeypatch):
    _, rotated, journal, receipt = held("grouped-launch", "web-1")
    _saved_launch(journal, receipt)
    _stub_launch_reads(rotated, monkeypatch, in_group=False)
    review = await rotated.prepare_cloud_recovery_release("grouped-launch", "web-1", marker=receipt["marker"])
    assert review["notice"] == "The current token can't check the outcome of this submission."


@pytest.mark.asyncio
async def test_grouped_launch_transient_read_error_keeps_the_hold(held, monkeypatch):
    _, rotated, journal, receipt = held("grouped-launch", "web-1")
    _saved_launch(journal, receipt)
    _stub_launch_reads(rotated, monkeypatch, in_group=True, error=RequestsConnectionError("down"))
    with pytest.raises(ValueError, match="Try again"):
        await rotated.prepare_cloud_recovery_release("grouped-launch", "web-1", marker=receipt["marker"])


@pytest.mark.parametrize("disposition", [DISPOSITION, "operator_acknowledged_unknown"])
def test_text_receipt_printer_reports_a_recorded_disposition(capsys, disposition):
    from servonaut.cli.hetzner_image_actions import _print_receipt

    _print_receipt({"account": "a", "status": "unknown", "operator_disposition": {"disposition": disposition}}, False)
    out = capsys.readouterr().out
    assert ("Released locally" if disposition == DISPOSITION else "Locally acknowledged") in out


def test_launch_receipt_formatter_keeps_the_released_next_step():
    from servonaut.utils.hetzner_placement_actions import grouped_server_recovery_receipt

    reduced = {"status": "unknown", "disposition": DISPOSITION, "next_step": "released step"}
    assert grouped_server_recovery_receipt("a", "web-1", reduced)["next_step"] == "released step"


@pytest.mark.parametrize("operation, target", [("snapshot", 7), ("clone", "web-1")])
@pytest.mark.parametrize("error", [
    APIException(403, "proxy forbidden", None), APIException(429, "proxy throttled", None),
    APIException("rate_limit_exceeded", "slow down", None), KeyError("image"),
], ids=["int-403", "int-429", "string-rate-limit", "malformed-payload"])
@pytest.mark.asyncio
async def test_unproven_read_failure_refuses_the_release(held, monkeypatch, operation, target, error):
    _, rotated, journal, receipt = held(operation, target)
    _accepted(journal, receipt, operation)
    rotated.reads = _stub_provider(rotated, monkeypatch, error=error)
    with pytest.raises(ValueError, match="Could not complete the check of the saved IDs. The hold stays. Try again."):
        await rotated.prepare_cloud_recovery_release(operation, target, marker=receipt["marker"])
    assert rotated._image_recovery_journal().find_unverified(journal_kind(operation), str(target), receipt["marker"])


@pytest.mark.parametrize("operation, target", [("snapshot", 7), ("clone", "web-1")])
@pytest.mark.asyncio
async def test_failing_credential_verification_after_a_successful_proof_refuses_the_release(
    held, monkeypatch, operation, target,
):
    from servonaut.services.hetzner_image_recovery import ImageRecoveryJournal

    _, rotated, journal, receipt = held(operation, target)
    _accepted(journal, receipt, operation)
    rotated.reads = _stub_provider(rotated, monkeypatch, found=True)

    def locked(*_args: Any, **_kwargs: Any) -> None:
        raise ImageRecoveryError("The recovery journal is busy.")

    monkeypatch.setattr(ImageRecoveryJournal, "verify_receipt_credential", locked)
    with pytest.raises(ValueError, match="Could not complete the check of the saved IDs. The hold stays. Try again."):
        await rotated.prepare_cloud_recovery_release(operation, target, marker=receipt["marker"])


@pytest.mark.parametrize("error", [
    APIException(403, "proxy forbidden", None), KeyError("server"),
    APIException("rate_limit_exceeded", "slow down", None),
], ids=["int-403", "malformed-payload", "string-rate-limit"])
@pytest.mark.asyncio
async def test_grouped_launch_unproven_read_failure_refuses_the_release(held, monkeypatch, error):
    _, rotated, journal, receipt = held("grouped-launch", "web-1")
    _saved_launch(journal, receipt)
    _stub_launch_reads(rotated, monkeypatch, in_group=True, error=error)
    with pytest.raises(ValueError, match="Try again"):
        await rotated.prepare_cloud_recovery_release("grouped-launch", "web-1", marker=receipt["marker"])


@pytest.mark.asyncio
async def test_grouped_launch_not_found_offers_the_release(held, monkeypatch):
    _, rotated, journal, receipt = held("grouped-launch", "web-1")
    _saved_launch(journal, receipt)
    _stub_launch_reads(rotated, monkeypatch, in_group=True, error=APIException("not_found", "gone", None))
    review = await rotated.prepare_cloud_recovery_release("grouped-launch", "web-1", marker=receipt["marker"])
    assert review["notice"] == "The current token can't check the outcome of this submission."


@pytest.mark.parametrize("operation, target", [("snapshot", 7), ("clone", "web-1"), ("grouped-launch", "web-1")])
@pytest.mark.asyncio
async def test_checkable_refusals_share_one_template(held, monkeypatch, operation, target):
    _, rotated, journal, receipt = held(operation, target)
    if operation == "grouped-launch":
        _saved_launch(journal, receipt)
        _stub_launch_reads(rotated, monkeypatch, in_group=True)
    else:
        _accepted(journal, receipt, operation)
        _stub_provider(rotated, monkeypatch, found=True)
    with pytest.raises(ValueError, match="or from Pending operations in Hetzner images"):
        await rotated.prepare_cloud_recovery_release(operation, target, marker=receipt["marker"])


@pytest.mark.asyncio
async def test_snapshot_wait_on_a_released_receipt_completes_with_the_released_summary(held):
    _, rotated, journal, receipt = held("snapshot", 7)
    _accepted(journal, receipt, "snapshot")
    await _release_hold(rotated, "snapshot", 7, receipt)
    result = await rotated.wait_for_snapshot(7, marker=receipt["marker"])
    assert result["disposition"] == DISPOSITION and set(result) == {"status", "disposition", "next_step"}


def _dispose(journal: Any, receipt: Any) -> None:
    from servonaut.services.hetzner_recovery_dispositions import append_disposition

    disposition = {"disposition": DISPOSITION, "fence_active": False, "marker": receipt["marker"], "recorded_at": time.time()}
    with journal._connect() as db:
        append_disposition(db, receipt["marker"], receipt["scope"], disposition, audit_path=journal_audit_path(journal))


def journal_audit_path(journal: Any) -> str:
    return str(journal._path.parent / "audit.jsonl")


def _repeat_snapshot(journal: Any, image_id: int) -> Any:
    receipt = journal.prepare("create", "7", marker=None, server_id=7, image_id=None, name=None)
    assert journal.claim(receipt, "submitted")
    journal.remember(receipt, {"status": "pending", "accepted": True, "image_id": image_id}, from_submission=True)
    return receipt


@pytest.mark.asyncio
async def test_find_keeps_a_newer_disposed_receipt_ambiguous_with_an_older_open_one(held):
    _, _rotated, journal, older = held("snapshot", 7)
    journal.remember(older, {"status": "success", "accepted": True, "image_id": 51, "action_id": 29}, from_submission=True)
    newer = _repeat_snapshot(journal, 78)
    _dispose(journal, newer)
    with pytest.raises(ImageRecoveryError, match=rf"{newer['marker']}, {older['marker']}"):
        journal.find("create", "7", marker=None)


@pytest.mark.asyncio
async def test_find_drops_only_disposed_receipts_older_than_the_open_one(held):
    _, _rotated, journal, released = held("snapshot", 7)
    _dispose(journal, released)
    repeat = _repeat_snapshot(journal, 78)
    assert journal.find("create", "7", marker=None)["marker"] == repeat["marker"]


def test_receipt_formatters_keep_a_released_next_step_for_a_verified_reader():
    from servonaut.services.hetzner_image_actions import image_action_receipt
    from servonaut.utils.hetzner_placement_actions import grouped_server_recovery_receipt

    full = {
        "status": "unknown", "marker": "m", "next_step": "released step",
        "operator_disposition": {"disposition": DISPOSITION, "fence_active": False},
    }
    assert image_action_receipt("a", dict(full))["next_step"] == "released step"
    assert grouped_server_recovery_receipt("a", "web-1", dict(full))["next_step"] == "released step"


def test_text_receipt_printer_reports_the_reduced_released_summary(capsys):
    from servonaut.cli.hetzner_image_actions import _print_receipt
    from servonaut.services.hetzner_image_actions import image_action_receipt

    reduced = {"status": "unknown", "disposition": DISPOSITION, "next_step": "released step"}
    _print_receipt(image_action_receipt("a", reduced), False)
    out = capsys.readouterr().out
    assert "Released locally without provider evidence" in out and "released step" in out


@pytest.mark.asyncio
async def test_unverified_reader_gets_an_ambiguity_error_without_markers_or_a_circular_hint(held):
    _, rotated, journal, older = held("snapshot", 7)
    journal.remember(older, {"status": "success", "accepted": True, "image_id": 51, "action_id": 29}, from_submission=True)
    newer = _repeat_snapshot(journal, 78)
    _dispose(journal, newer)
    verified = pytest.raises(ImageRecoveryError, match=rf"{newer['marker']}, {older['marker']}")
    with verified:
        journal.find("create", "7", marker=None)
    with pytest.raises(ImageRecoveryError, match=r"--marker MARKER") as unverified:
        rotated._image_recovery_journal().find("create", "7", marker=None)
    text = str(unverified.value)
    assert "snapshot-status SERVER_ID" not in text
    assert older["marker"] not in text and newer["marker"] not in text


@pytest.mark.asyncio
async def test_unverified_status_lookup_without_a_marker_reports_ambiguity(held):
    _, rotated, journal, older = held("snapshot", 7)
    journal.remember(older, {"status": "success", "accepted": True, "image_id": 51, "action_id": 29}, from_submission=True)
    _dispose(journal, _repeat_snapshot(journal, 78))
    with pytest.raises(HetznerError, match=r"--marker MARKER") as raised:
        await rotated.get_snapshot_status(7)
    assert "snapshot-status SERVER_ID" not in str(raised.value)


@pytest.mark.asyncio
async def test_grouped_launch_journal_failure_refuses_the_release(held, monkeypatch):
    from servonaut.services.hetzner_grouped_launch_recovery import GroupedLaunchJournal

    _, rotated, journal, receipt = held("grouped-launch", "web-1")
    _saved_launch(journal, receipt)
    _stub_launch_reads(rotated, monkeypatch, in_group=False)

    def locked(*_args: Any, **_kwargs: Any) -> None:
        raise ImageRecoveryError("The recovery journal is busy.")

    monkeypatch.setattr(GroupedLaunchJournal, "find_launch", locked)
    with pytest.raises(ValueError, match="The hold stays"):
        await rotated.prepare_cloud_recovery_release("grouped-launch", "web-1", marker=receipt["marker"])
    assert _rows(rotated)[-1]["action"] == "hetzner_acknowledgement_refused"


@pytest.mark.asyncio
async def test_grouped_launch_without_a_group_target_row_still_offers_the_release(held, monkeypatch):
    from servonaut.services.hetzner_grouped_launch_recovery import GroupedLaunchJournal, LaunchTargetMissing

    _, rotated, journal, receipt = held("grouped-launch", "web-1")
    _saved_launch(journal, receipt)
    _stub_launch_reads(rotated, monkeypatch, in_group=True)

    def missing(*_args: Any, **_kwargs: Any) -> None:
        raise LaunchTargetMissing("The stored grouped launch target could not be verified.")

    monkeypatch.setattr(GroupedLaunchJournal, "find_launch", missing)
    review = await rotated.prepare_cloud_recovery_release("grouped-launch", "web-1", marker=receipt["marker"])
    assert review["notice"] == "The current token can't check the outcome of this submission."


@pytest.mark.parametrize("operation, target", [("snapshot", 7), ("clone", "web-1"), ("grouped-launch", "web-1")])
@pytest.mark.asyncio
async def test_client_construction_failure_refuses_the_release(held, monkeypatch, operation, target):
    _, rotated, journal, receipt = held(operation, target)
    if operation == "grouped-launch":
        _saved_launch(journal, receipt)
        _stub_launch_reads(rotated, monkeypatch, in_group=False)
    else:
        _accepted(journal, receipt, operation)

    def unsupported(**_kwargs: Any) -> None:
        raise HetznerError("This hcloud version cannot guarantee a single submission.")

    monkeypatch.setattr(rotated, "_get_image_action_client", unsupported)
    with pytest.raises(ValueError, match="The hold stays"):
        await rotated.prepare_cloud_recovery_release(operation, target, marker=receipt["marker"])


@pytest.mark.parametrize("operation, target", [("snapshot", 7), ("clone", "web-1")])
@pytest.mark.asyncio
async def test_unclassified_status_reader_error_refuses_the_release(held, monkeypatch, operation, target):
    _, rotated, journal, receipt = held(operation, target)
    _accepted(journal, receipt, operation)
    rotated.reads = _stub_provider(rotated, monkeypatch, error=HetznerError("Multiple resources match this Hetzner request marker."))
    with pytest.raises(ValueError, match="The hold stays"):
        await rotated.prepare_cloud_recovery_release(operation, target, marker=receipt["marker"])


@pytest.mark.parametrize("operation, target", [("snapshot", 7), ("clone", "web-1")])
@pytest.mark.asyncio
async def test_status_reader_mismatch_still_offers_the_release(held, monkeypatch, operation, target):
    from servonaut.services.hetzner_service import HetznerReadMismatch

    _, rotated, journal, receipt = held(operation, target)
    _accepted(journal, receipt, operation)
    rotated.reads = _stub_provider(rotated, monkeypatch, error=HetznerReadMismatch("Image does not match this snapshot request."))
    review = await rotated.prepare_cloud_recovery_release(operation, target, marker=receipt["marker"])
    assert review["notice"] == "The current token can't check the outcome of this submission."
