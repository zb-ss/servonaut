"""Exercise the installed hcloud SDK against the fake Hetzner HTTP API."""

from __future__ import annotations

from dataclasses import replace

import pytest

from e2e.harness.fake_providers.hetzner import REBUILD_RESPONSE_PASSWORD, token_for
from e2e.journeys.hetzner_images import REBUILD_IMAGE_ID, REBUILD_SERVER_ID, STAGING, seed_rebuild_target
from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_service import HetznerError, HetznerService

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


@pytest.fixture
def rebuild_providers(seed, providers, monkeypatch):
    from servonaut.config import manager

    seed_rebuild_target(seed, providers)
    config_dir = seed.config_path.parent
    monkeypatch.setattr(manager, "CONFIG_DIR", config_dir)
    state = providers.hetzner_projects.get(STAGING)
    config = HetznerConfig(
        enabled=True, api_token=token_for(STAGING), recovery_project_id="a" * 32,
        cache_path=str(config_dir / "cache.json"), audit_path=str(config_dir / "audit.jsonl"),
    )
    return state, config


async def test_sdk_rebuild_response_yields_only_the_authenticated_action(rebuild_providers, providers):
    state, config = rebuild_providers
    state.script_next_rebuild(pending=True)
    service = HetznerService(config, allow_ambient_token=False)
    review = await service.prepare_server_rebuild(REBUILD_SERVER_ID, REBUILD_IMAGE_ID)
    receipt = await service.rebuild_from_image(REBUILD_SERVER_ID, REBUILD_IMAGE_ID, marker=review["marker"])
    assert (receipt["status"], receipt["server_id"], receipt["image_id"]) == (
        "pending", REBUILD_SERVER_ID, REBUILD_IMAGE_ID,
    )
    assert receipt["action_id"] > 0
    assert REBUILD_RESPONSE_PASSWORD not in repr(receipt)
    state.finish_rebuild(receipt["action_id"])
    recovered = await service.get_rebuild_status(REBUILD_SERVER_ID, marker=review["marker"])
    assert recovered == {**receipt, "status": "success"}
    (mutation,) = providers.mutations("hetzner")
    assert mutation["body"] == {"image": REBUILD_IMAGE_ID}


@pytest.mark.parametrize("phase", ["submission", "poll"])
@pytest.mark.parametrize(
    "resource, verified",
    [
        ({"type": "image", "id": REBUILD_IMAGE_ID}, True),
        ({"type": "image", "id": REBUILD_IMAGE_ID + 1}, False),
        ({"type": "volume", "id": 777}, False),
        ({"type": "server", "id": REBUILD_SERVER_ID}, False),
        ({"type": "unrecognized"}, False),
    ],
    ids=["exact-image", "foreign-image", "unrelated-volume", "duplicate-server", "malformed-resource"],
)
async def test_sdk_rebuild_checks_exact_action_resources(rebuild_providers, providers, phase, resource, verified):
    state, config = rebuild_providers
    action_resources = [{"type": "server", "id": REBUILD_SERVER_ID}, resource]
    if phase == "submission":
        state.script_next_rebuild(response_resources=action_resources)
    else:
        state.script_next_rebuild(pending=True)
    service = HetznerService(config, allow_ambient_token=False)
    review = await service.prepare_server_rebuild(REBUILD_SERVER_ID, REBUILD_IMAGE_ID)
    marker = review["marker"]
    receipt = await service.rebuild_from_image(REBUILD_SERVER_ID, REBUILD_IMAGE_ID, marker=marker)
    action_id = receipt["action_id"]
    if phase == "poll":
        assert receipt["status"] == "pending" and type(action_id) is int
        state.finish_rebuild(action_id, response_resources=action_resources)
        service = HetznerService(config, allow_ambient_token=False)
        receipt = await service.get_rebuild_status(REBUILD_SERVER_ID, marker=marker)
        assert receipt["action_id"] == action_id
    if verified:
        assert receipt["status"] == "success" and type(receipt["action_id"]) is int
    else:
        assert receipt["status"] == ("pending" if phase == "submission" else "unknown")
        assert receipt["accepted"] is True
        if phase == "submission":
            assert receipt["action_id"] is None
        with pytest.raises(HetznerError, match="unresolved"):
            await service.prepare_server_rebuild(REBUILD_SERVER_ID, REBUILD_IMAGE_ID)
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.parametrize("accepted", [True, False], ids=["incomplete-success", "contradictory-http-503"])
async def test_sdk_rebuild_keeps_original_wire_acknowledgement_separate_from_decode(
    rebuild_providers, providers, monkeypatch, accepted,
):
    import json

    from requests import Response, Session

    state, config = rebuild_providers
    state.script_next_rebuild(pending=True)
    service = HetznerService(config, allow_ambient_token=False)
    review = await service.prepare_server_rebuild(REBUILD_SERVER_ID, REBUILD_IMAGE_ID)
    request = Session.request

    def corrupt(session, method, url, **kwargs):
        if method != "POST":
            return request(session, method, url, **kwargs)
        if not accepted:
            reply = Response()
            reply.status_code = 503
            reply._content = b'{"error":{"code":"protected","message":"fixture only","details":{}}}'
            return reply
        reply = request(session, method, url, **kwargs)
        data = reply.json()
        data["action"].pop("status")
        reply._content = json.dumps(data).encode()
        return reply

    monkeypatch.setattr(Session, "request", corrupt)
    receipt = await service.rebuild_from_image(REBUILD_SERVER_ID, REBUILD_IMAGE_ID, marker=review["marker"])
    restarted = HetznerService(config, allow_ambient_token=False)
    if accepted:
        assert receipt["status"] == "pending" and receipt["accepted"] is True
        assert receipt["action_id"] > 0
        assert REBUILD_RESPONSE_PASSWORD not in repr(receipt)
        state.finish_rebuild(receipt["action_id"])
        checked = await restarted.get_rebuild_status(REBUILD_SERVER_ID, marker=review["marker"])
        assert (checked["status"], checked["action_id"]) == ("success", receipt["action_id"])
    else:
        assert receipt["status"] == "unknown" and receipt["accepted"] is None
        with pytest.raises(HetznerError, match="unresolved"):
            await restarted.prepare_server_rebuild(REBUILD_SERVER_ID, REBUILD_IMAGE_ID)
    assert len(providers.mutations("hetzner")) == int(accepted)


async def test_sdk_completed_rebuild_expires_older_review_for_second_live_credential(rebuild_providers, providers):
    state, config = rebuild_providers
    alternate_token = token_for("alternate-rebuild")
    providers.hetzner_projects.add_token(STAGING, alternate_token)
    first = HetznerService(config, allow_ambient_token=False)
    alternate = HetznerService(
        replace(config, api_token=alternate_token, recovery_project_id="b" * 32),
        allow_ambient_token=False,
    )
    server = state.servers[REBUILD_SERVER_ID]
    server.update(image=state.images[REBUILD_IMAGE_ID], status="off")
    delayed = await alternate.prepare_server_rebuild(REBUILD_SERVER_ID, REBUILD_IMAGE_ID)
    review = await first.prepare_server_rebuild(REBUILD_SERVER_ID, REBUILD_IMAGE_ID)
    result = await first.rebuild_from_image(REBUILD_SERVER_ID, REBUILD_IMAGE_ID, marker=review["marker"])
    assert result["status"] == "success"
    with pytest.raises(HetznerError, match="different rebuild review") as declined:
        await alternate.rebuild_from_image(REBUILD_SERVER_ID, REBUILD_IMAGE_ID, marker=delayed["marker"])
    assert review["marker"] not in str(declined.value)
    assert alternate_token not in str(declined.value)
    assert len(providers.mutations("hetzner")) == 1
    fresh = await alternate.prepare_server_rebuild(REBUILD_SERVER_ID, REBUILD_IMAGE_ID)
    assert fresh["marker"] != delayed["marker"]
