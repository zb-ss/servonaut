"""Service-level policy and durable recovery for rebuilding existing servers."""

from __future__ import annotations

import asyncio
import sqlite3
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from servonaut.services.hetzner_image_recovery import _SCHEMA
from servonaut.services.hetzner_service import HetznerError
from tests.test_hetzner_image_recovery import _service, recovery_config


_SERVER = 17
_IMAGE = 51
_ACTION = 862
_PASSWORD = "synthetic-rebuild-response-only"


def _action(*, status: str = "running", action_id: int = _ACTION,
            command: str = "rebuild_server", server_id: int = _SERVER) -> SimpleNamespace:
    return SimpleNamespace(
        id=action_id, command=command, status=status,
        resources=[{"type": "server", "id": server_id}],
    )


@pytest.fixture
def client():
    stub = MagicMock()
    stub.servers.get_by_id.return_value = SimpleNamespace(
        id=_SERVER, name="example-server", status="running", locked=False, protection={"rebuild": False},
        server_type=SimpleNamespace(architecture="x86", disk=80), primary_disk_size=40,
        image=SimpleNamespace(id=45), volumes=[SimpleNamespace(id=132)],
    )
    stub.images.get_by_id.return_value = SimpleNamespace(
        id=_IMAGE, type="snapshot", description="Example image", status="available",
        architecture="x86", disk_size=40,
    )
    stub.servers.rebuild.return_value = SimpleNamespace(action=_action(), root_password=_PASSWORD)
    return stub


def _restore_legacy_schema(journal: Path) -> None:
    schema = _SCHEMA
    for field in ("accepted", "claim_order", "provider_proof_order"):
        schema = schema.replace(f"    {field} INTEGER,\n", "")
    with sqlite3.connect(journal) as db:
        db.execute("ALTER TABLE receipts RENAME TO receipts_before_upgrade")
        db.execute(schema)
        db.execute(
            """INSERT INTO receipts SELECT marker, scope, origin, operation, target, name,
               server_id, image_id, action_id, intent, review, resource_missing, status
               FROM receipts_before_upgrade"""
        )
        db.execute("DROP TABLE receipts_before_upgrade")
        db.execute("DROP TABLE IF EXISTS receipt_sequence")


@pytest.mark.asyncio
@pytest.mark.parametrize("response_shape", ["bare-action", "rebuild-response", "legacy-journal"])
async def test_provider_action_survives_restart_without_password_or_second_post(
    recovery_config, monkeypatch, client, response_shape, caplog,
):
    if response_shape == "bare-action":
        client.servers.rebuild.return_value = _action()
    service = _service(recovery_config, client, monkeypatch)
    review = await service.prepare_server_rebuild(_SERVER, _IMAGE)
    marker = review["marker"]
    assert review["server"]["volume_ids"] == [132]
    client.servers.rebuild.assert_not_called()
    receipt = await service.rebuild_from_image(_SERVER, _IMAGE, marker=marker)
    assert (receipt["status"], receipt["action_id"], receipt["image_id"]) == ("pending", _ACTION, _IMAGE)
    assert (await service.list_pending_image_actions())[0]["operation"] == "rebuild"
    journal = Path(recovery_config.audit_path).parent / "hetzner-image-recovery" / "receipts.sqlite3"
    if response_shape == "legacy-journal":
        _restore_legacy_schema(journal)

    restarted = _service(recovery_config, client, monkeypatch)
    client.servers.actions.get_by_id.return_value = _action(status="success")
    status = await restarted.get_rebuild_status(_SERVER, image_id=_IMAGE, marker=marker, action_id=_ACTION)
    assert (status["status"], status["action_id"], status["marker"]) == ("success", _ACTION, marker)
    assert status["accepted"] is True
    assert await restarted.rebuild_from_image(_SERVER, _IMAGE, marker=marker) == status
    assert await restarted.list_pending_image_actions() == []
    client.servers.actions.get_by_id.assert_called_once_with(_ACTION)
    client.servers.rebuild.assert_called_once_with(
        client.servers.get_by_id.return_value, client.images.get_by_id.return_value,
    )
    assert _PASSWORD not in str(receipt) + str(status)
    assert _PASSWORD not in caplog.text
    assert _PASSWORD not in Path(recovery_config.audit_path).read_text()
    assert _PASSWORD.encode() not in journal.read_bytes()


@pytest.mark.asyncio
async def test_migrated_rebuild_requires_fresh_exact_review_and_can_only_claim_once(
    recovery_config, monkeypatch, client,
) -> None:
    source = _service(recovery_config, client, monkeypatch)
    review = await source.prepare_server_rebuild(_SERVER, _IMAGE)
    marker = review["marker"]
    journal = Path(recovery_config.audit_path).parent / "hetzner-image-recovery" / "receipts.sqlite3"
    _restore_legacy_schema(journal)
    restarted = _service(recovery_config, client, monkeypatch)
    for server_id, image_id in ((_SERVER + 1, _IMAGE), (_SERVER, _IMAGE + 1)):
        with pytest.raises((HetznerError, ValueError)):
            await restarted.rebuild_from_image(server_id, image_id, marker=marker)
    with pytest.raises(HetznerError, match="confirmation expired"):
        await restarted.rebuild_from_image(_SERVER, _IMAGE, marker=marker)
    client.servers.rebuild.assert_not_called()

    fresh_marker = (await restarted.prepare_server_rebuild(_SERVER, _IMAGE))["marker"]
    assert fresh_marker != marker
    marker = fresh_marker
    client.servers.actions.get_by_id.return_value = _action()
    first, second = await asyncio.gather(
        restarted.rebuild_from_image(_SERVER, _IMAGE, marker=marker),
        restarted.rebuild_from_image(_SERVER, _IMAGE, marker=marker),
    )
    assert any(row["status"] == "pending" and row["action_id"] == _ACTION for row in (first, second))
    client.servers.rebuild.assert_called_once()
    [saved] = await restarted.list_pending_image_actions()
    assert (saved["marker"], saved["status"], saved["action_id"]) == (marker, "pending", _ACTION)


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["protection", "architecture", "capacity", "locked", "volumes", "unknown-volumes", "duplicate-volumes", "image", "server"])
async def test_submit_rechecks_reviewed_compatibility_and_exact_identity(recovery_config, monkeypatch, client, change):
    service = _service(recovery_config, client, monkeypatch)
    review = await service.prepare_server_rebuild(_SERVER, _IMAGE)
    server = client.servers.get_by_id.return_value
    image = client.images.get_by_id.return_value
    if change == "protection":
        server.protection["rebuild"] = True
    elif change == "architecture":
        image.architecture = "arm"
    elif change == "capacity":
        server.primary_disk_size = 20
    elif change == "locked":
        server.locked = True
    elif change == "volumes":
        server.volumes.append(SimpleNamespace(id=133))
    elif change == "unknown-volumes":
        server.volumes = None
    elif change == "duplicate-volumes":
        server.volumes *= 2
    elif change == "image":
        image.id = _IMAGE + 1
    else:
        server.id = _SERVER + 1
    with pytest.raises((HetznerError, ValueError)):
        await service.rebuild_from_image(_SERVER, _IMAGE, marker=review["marker"])
    client.servers.rebuild.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("unproven", ["lost-response", "wrong-command", "wrong-resource"])
async def test_unproven_rebuild_cannot_bind_foreign_action_or_be_submitted_again(
    recovery_config, monkeypatch, client, unproven,
):
    from requests.exceptions import ConnectionError

    service = _service(recovery_config, client, monkeypatch)
    review = await service.prepare_server_rebuild(_SERVER, _IMAGE)
    image = client.images.get_by_id.return_value
    image.id = _IMAGE + 1
    alternate = await service.prepare_server_rebuild(_SERVER, _IMAGE + 1)
    image.id = _IMAGE
    client.servers.rebuild.return_value = SimpleNamespace(
        action=_action(command="reboot_server" if unproven == "wrong-command" else "rebuild_server",
                       server_id=_SERVER + 1 if unproven == "wrong-resource" else _SERVER),
        root_password=_PASSWORD,
    )
    if unproven == "lost-response":
        client.servers.rebuild.side_effect = ConnectionError(_PASSWORD)
    receipt = await service.rebuild_from_image(_SERVER, _IMAGE, marker=review["marker"])
    assert receipt["status"] == "unknown" and receipt["action_id"] is None
    assert _PASSWORD not in str(receipt)
    restarted = _service(recovery_config, client, monkeypatch)
    assert (await restarted.get_rebuild_status(_SERVER))["marker"] == review["marker"]
    with pytest.raises(ValueError, match="does not match"):
        await restarted.get_rebuild_status(_SERVER, action_id=_ACTION, marker=review["marker"])
    with pytest.raises(HetznerError, match="unresolved"):
        await restarted.prepare_server_rebuild(_SERVER, _IMAGE)
    image.id = _IMAGE + 1
    with pytest.raises(HetznerError, match="different rebuild review"):
        await restarted.rebuild_from_image(_SERVER, _IMAGE + 1, marker=alternate["marker"])
    status = await restarted.rebuild_from_image(_SERVER, _IMAGE, marker=review["marker"])
    assert status["status"] == "unknown"
    client.servers.rebuild.assert_called_once()
    client.servers.actions.get_by_id.assert_not_called()


@pytest.mark.asyncio
async def test_rebuild_marker_and_status_are_bound_to_server_image_project_and_action(recovery_config, monkeypatch, client):
    service = _service(recovery_config, client, monkeypatch)
    review = await service.prepare_server_rebuild(_SERVER, _IMAGE)
    marker = review["marker"]
    other = _service(replace(recovery_config, api_token="other-test-token", recovery_project_id="2" * 32), client, monkeypatch)
    for selected, server, image in ((other, _SERVER, _IMAGE), (service, _SERVER + 1, _IMAGE), (service, _SERVER, _IMAGE + 1)):
        with pytest.raises(HetznerError, match="does not belong"):
            await selected.rebuild_from_image(server, image, marker=marker)
    await service.rebuild_from_image(_SERVER, _IMAGE, marker=marker)
    for unexpected in (
        _action(status="success", action_id=_ACTION + 1),
        _action(status="success", command="reboot_server"),
        _action(status="success", server_id=_SERVER + 1),
    ):
        client.servers.actions.get_by_id.return_value = unexpected
        status = await service.get_rebuild_status(_SERVER, marker=marker)
        assert (status["status"], status["action_id"]) == ("unknown", _ACTION)
    client.servers.rebuild.assert_called_once()


@pytest.mark.asyncio
async def test_concurrent_reviews_cannot_claim_two_rebuilds_for_one_server(recovery_config, monkeypatch, client):
    service = _service(recovery_config, client, monkeypatch)
    markers = [(await service.prepare_server_rebuild(_SERVER, _IMAGE))["marker"] for _ in range(2)]
    results = await asyncio.gather(
        *(service.rebuild_from_image(_SERVER, _IMAGE, marker=marker) for marker in markers),
        return_exceptions=True,
    )
    assert sum(isinstance(result, dict) and result["status"] == "pending" for result in results) == 1
    assert sum(isinstance(result, HetznerError) and "different rebuild review" in str(result) for result in results) == 1
    client.servers.rebuild.assert_called_once()


@pytest.mark.asyncio
async def test_completed_rebuild_invalidates_older_review_even_when_live_metadata_is_identical(
    recovery_config, monkeypatch, client,
):
    service = _service(recovery_config, client, monkeypatch)
    client.servers.rebuild.return_value = _action(status="success")
    first = await service.prepare_server_rebuild(_SERVER, _IMAGE)
    delayed = await service.prepare_server_rebuild(_SERVER, _IMAGE)
    assert (await service.rebuild_from_image(_SERVER, _IMAGE, marker=first["marker"]))["status"] == "success"
    with pytest.raises(HetznerError, match="different rebuild review"):
        await service.rebuild_from_image(_SERVER, _IMAGE, marker=delayed["marker"])
    assert (await service.get_rebuild_status(_SERVER))["marker"] == first["marker"]
    client.servers.rebuild.assert_called_once()
    fresh = await service.prepare_server_rebuild(_SERVER, _IMAGE)
    client.servers.rebuild.return_value = _action(status="success", action_id=_ACTION + 1)
    assert (await service.rebuild_from_image(_SERVER, _IMAGE, marker=fresh["marker"]))["status"] == "success"
    assert client.servers.rebuild.call_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(("code", "outcome"), [(499, "unknown"), ("protected", "failed")])
async def test_only_proven_provider_rejection_unlocks_an_unacknowledged_rebuild(
    recovery_config, monkeypatch, client, code, outcome,
):
    from hcloud import APIException

    service = _service(recovery_config, client, monkeypatch)
    review = await service.prepare_server_rebuild(_SERVER, _IMAGE)
    client.servers.rebuild.side_effect = APIException(code, _PASSWORD, None)
    receipt = await service.rebuild_from_image(_SERVER, _IMAGE, marker=review["marker"])
    assert receipt["status"] == outcome and _PASSWORD not in repr(receipt)
    if outcome == "unknown":
        with pytest.raises(HetznerError, match="unresolved"):
            await service.prepare_server_rebuild(_SERVER, _IMAGE)
    else:
        fresh = await service.prepare_server_rebuild(_SERVER, _IMAGE)
        assert fresh["marker"] != review["marker"]
