"""Exercise Cloud DNS receipt recovery through the loopback provider transport."""

from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
from requests import Session
from requests.exceptions import ConnectTimeout

from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, token_for
from e2e.harness.hetzner_dns import STAGING_ZONE_ID
from e2e.harness.hetzner_dns_fixtures import STAGING, seed_projects
from servonaut.config.schema import HetznerConfig
from servonaut.services import hetzner_dns
from servonaut.services.hetzner_service import HetznerService
from servonaut.utils import hetzner_recovery_acknowledgement

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]
SET_TTL = {"zone": STAGING_ZONE_ID, "ttl": 600}


class InterruptedSubmission(BaseException):
    """An exit before the submitting process can write its result."""


@pytest.fixture
def dns_cloud(seed, providers, monkeypatch):
    from servonaut.config import manager

    seed_projects(seed, providers)
    directory = seed.config_path.parent
    monkeypatch.setattr(manager, "CONFIG_DIR", directory)
    config = HetznerConfig(enabled=True, audit_path=str(directory / "dns-audit.jsonl"))

    def factory(account=STAGING, *, audit_path=None):
        current = replace(config, label=account, api_token=token_for(account), audit_path=audit_path or config.audit_path)
        return HetznerService(current, allow_ambient_token=False)

    return directory, providers.hetzner_projects.get(STAGING).dns, factory


async def _apply(service, operation, **arguments):
    review = await service.prepare_dns_action(operation, **arguments)
    return await service.apply_dns_action(operation, expected=review, **arguments)


async def _ack(service, review):
    return await service.acknowledge_dns_receipt(
        review["marker"], account=STAGING, review=review, confirmation=review["confirmation_target"], surface="cli",
    )


async def test_original_scope_dns_ack_is_single_use_and_keeps_original_provider_evidence(dns_cloud, providers):
    directory, state, factory = dns_cloud
    state.script_next_action("change_ttl", "dropped")
    original = await _apply(factory(), "set_zone_ttl", **SET_TTL)
    assert original["status"] == "unknown" and original["accepted"] is None and original["actions"] == []
    marker = original["submission_id"]
    (submission,) = providers.mutations("hetzner")
    before = providers.requests("hetzner", account=PRIMARY_LABEL)
    with pytest.raises(ValueError, match="project connection") as denied:
        await factory(PRIMARY_LABEL).prepare_dns_acknowledgement(marker, account=PRIMARY_LABEL)
    assert marker not in str(denied.value) and providers.requests("hetzner", account=PRIMARY_LABEL) == before
    service = factory()
    reviewed = await service.prepare_dns_acknowledgement(marker, account=STAGING)
    state.zones[STAGING_ZONE_ID]["ttl"] = 900
    with pytest.raises(ValueError, match="changed"):
        await _ack(service, reviewed)

    reviewed = await service.prepare_dns_acknowledgement(marker, account=STAGING)
    audit_failure = factory(audit_path=str(directory))
    with pytest.raises(ValueError, match="durably audit"):
        await _ack(audit_failure, reviewed)
    [pending] = await service.list_pending_dns_actions()
    assert pending["submission_id"] == marker
    assert "operator_disposition" not in pending
    disposed = await _ack(service, reviewed)
    assert disposed["status"] == "unknown" and disposed["accepted"] is None and disposed["actions"] == []
    assert disposed["operator_disposition"]["fence_active"] is False
    assert await factory().get_dns_action_status(original) == disposed
    assert await factory().list_pending_dns_actions() == []
    with pytest.raises(ValueError, match="project connection"):
        await _ack(service, reviewed)
    fresh = await factory().prepare_dns_action("set_zone_ttl", **SET_TTL)
    assert fresh["review_id"] != marker and "earlier" in fresh["repeat_warning"]
    assert providers.mutations("hetzner") == [submission]


async def test_dns_running_action_cannot_be_manually_acknowledged(dns_cloud, providers):
    _, state, factory = dns_cloud
    state.script_next_action("change_ttl", "running")
    pending = await _apply(factory(), "set_zone_ttl", **SET_TTL)
    with pytest.raises(ValueError, match="recorded DNS action status"):
        await factory().prepare_dns_acknowledgement(pending["submission_id"], account=STAGING)
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.parametrize("operation, arguments, command", [
    ("set_zone_ttl", SET_TTL, "change_ttl"),
    ("create_zone", {"name": "new-zone-example.net"}, "create_zone"),
])
async def test_dns_lost_action_id_keeps_fence_until_running_inventory_is_complete(
    dns_cloud, providers, operation, arguments, command,
):
    _, state, factory = dns_cloud
    service = factory()
    state.script_next_action(command, "running_dropped")
    receipt = await _apply(service, operation, **arguments)
    [action] = state.actions.values()
    marker = receipt["submission_id"]
    assert receipt["status"] == "unknown" and receipt["actions"] == []
    assert action["status"] == "running"

    with pytest.raises(ValueError, match="still running"):
        await service.prepare_dns_acknowledgement(marker, account=STAGING)
    state.finish_action(action["id"])
    state.incomplete_action_list = True
    with pytest.raises(ValueError, match="incomplete"):
        await service.prepare_dns_acknowledgement(marker, account=STAGING)
    state.incomplete_action_list = False
    review = await service.prepare_dns_acknowledgement(marker, account=STAGING)

    state.action_read_error = (503, "action_unavailable")
    with pytest.raises(ValueError, match="Could not verify the running DNS actions"):
        await _ack(service, review)
    [pending] = await service.list_pending_dns_actions()
    assert pending["submission_id"] == marker
    state.action_read_error = None
    assert (await _ack(service, review))["status"] == "unknown"
    assert len(providers.mutations("hetzner")) == 1


async def test_dns_delete_absence_cannot_release_a_lost_running_action(dns_cloud):
    _, state, factory = dns_cloud
    service = factory()
    state.script_next_action("delete_zone", "running_dropped")
    receipt = await _apply(service, "delete_zone", zone=STAGING_ZONE_ID)
    [action] = state.actions.values()
    zone = state.zones.pop(STAGING_ZONE_ID)
    assert (await service.get_dns_action_status(receipt))["status"] == "unknown"
    assert len(await service.list_pending_dns_actions()) == 1
    state.zones[STAGING_ZONE_ID] = zone
    state.finish_action(action["id"])
    assert (await service.get_dns_action_status(receipt))["status"] == "absent"
    assert await service.list_pending_dns_actions() == []


async def test_dns_lost_mutation_can_be_acknowledged_after_original_zone_is_deleted(dns_cloud, providers):
    _, state, factory = dns_cloud
    service = factory()
    state.script_next_action("change_ttl", "running_dropped")
    receipt = await _apply(service, "set_zone_ttl", **SET_TTL)
    [action] = state.actions.values()
    marker = receipt["submission_id"]
    name = state.zones.pop(STAGING_ZONE_ID)["name"]

    original_requests = providers.requests("hetzner", account=PRIMARY_LABEL)
    with pytest.raises(ValueError, match="project connection") as refused:
        await factory(PRIMARY_LABEL).prepare_dns_acknowledgement(marker, account=PRIMARY_LABEL)
    assert marker not in str(refused.value)
    assert providers.requests("hetzner", account=PRIMARY_LABEL) == original_requests
    with pytest.raises(ValueError, match="still running"):
        await service.prepare_dns_acknowledgement(marker, account=STAGING)

    state.finish_action(action["id"])
    state.generic_missing = True
    with pytest.raises(ValueError, match="original authenticated project"):
        await service.prepare_dns_acknowledgement(marker, account=STAGING)
    state.generic_missing = False
    state.incomplete_action_list = True
    with pytest.raises(ValueError, match="incomplete"):
        await service.prepare_dns_acknowledgement(marker, account=STAGING)
    state.incomplete_action_list = False

    review = await service.prepare_dns_acknowledgement(marker, account=STAGING)
    assert review["confirmation_target"].endswith(f"/zone-{STAGING_ZONE_ID}-absent")
    assert review["overview"]["original_zone"] == {"id": STAGING_ZONE_ID, "observation": "not_found"}
    disposition = await _ack(service, review)
    assert disposition["status"] == "unknown" and disposition["accepted"] is None and not disposition["actions"]
    assert disposition["operator_disposition"]["proof_mode"] == "original_connection_zone_absence"
    assert await service.get_dns_action_status(receipt) == disposition
    assert not await service.list_pending_dns_actions()
    assert (await _apply(service, "create_zone", name=name))["status"] == "success"
    assert len(providers.mutations("hetzner")) == 2


@pytest.mark.parametrize("may_have_sent", [False, True])
async def test_interrupted_dns_claim_distinguishes_preflight_from_an_unrecorded_reply(
    dns_cloud, providers, monkeypatch, may_have_sent,
):
    _, _, factory = dns_cloud
    service = factory()
    review = await service.prepare_dns_action("set_zone_ttl", **SET_TTL)

    def interrupt(*args, **kwargs):
        if may_have_sent:
            send(*args, **kwargs)
        raise InterruptedSubmission

    send = hetzner_dns._send_dns_request
    function = "_send_dns_request" if may_have_sent else "review_dns_action"
    with monkeypatch.context() as patch:
        patch.setattr(hetzner_dns, function, interrupt)
        with pytest.raises(InterruptedSubmission):
            await service.apply_dns_action("set_zone_ttl", expected=review, **SET_TTL)

    [receipt] = await service.list_pending_dns_actions()
    assert receipt["submission_started"] is may_have_sent
    assert receipt["accepted"] is None and receipt["actions"] == []
    if may_have_sent:
        acknowledgement = await service.prepare_dns_acknowledgement(receipt["submission_id"], account=STAGING)
        result = await _ack(service, acknowledgement)
        assert result["status"] == "unknown" and result["operator_disposition"]["fence_active"] is False
    else:
        with pytest.raises(ValueError, match="eligible DNS receipt"):
            await service.prepare_dns_acknowledgement(receipt["submission_id"], account=STAGING)
        result = await service.get_dns_action_status(receipt)
        assert result["status"] == "failed" and result["request_not_sent"] is True
    assert await service.list_pending_dns_actions() == []
    assert len(providers.mutations("hetzner")) == int(may_have_sent)


async def test_dns_terminal_action_on_deleted_zone_remains_causal_and_releases_hold(dns_cloud, providers):
    _, state, factory = dns_cloud
    service = factory()
    name = state.zones[STAGING_ZONE_ID]["name"]
    state.script_next_action("change_ttl", "running")
    receipt = await _apply(service, "set_zone_ttl", **SET_TTL)
    [action] = receipt["actions"]
    state.finish_action(action["id"])
    del state.zones[STAGING_ZONE_ID]
    state.generic_missing = True
    assert (await service.get_dns_action_status(receipt))["status"] == "pending"
    state.generic_missing = False
    resolved = await service.get_dns_action_status(receipt)
    assert resolved["status"] == "partial" and resolved["accepted"] is True
    assert resolved["actions"] == [{**action, "status": "success"}]
    assert await service.list_pending_dns_actions() == []
    assert (await _apply(service, "create_zone", name=name))["status"] == "success"
    assert len(providers.mutations("hetzner")) == 2


async def test_dns_acknowledgement_overview_and_provider_verification_run_outside_write_transaction(
    dns_cloud, providers, monkeypatch,
):
    _, state, factory = dns_cloud
    service = factory()
    state.script_next_action("create_rrset", "dropped")
    args = {"zone": STAGING_ZONE_ID, "name": "api", "record_type": "A", "records": [{"value": "192.0.2.40"}]}
    original = await _apply(service, "create_rrset", **args)
    review = await service.prepare_dns_acknowledgement(original["submission_id"], account=STAGING)
    assert review["overview"]["zone"] == state.zones[STAGING_ZONE_ID]["name"]
    assert review["overview"]["record_name"] == "api"
    assert review["overview"]["expected"]["records"] == [{"value": "192.0.2.40", "comment": None}]
    evidence = hetzner_dns._dns_ack_evidence

    def concurrent_update(api, receipt):
        changed = {**receipt, "error": "Receipt changed during evidence collection."}
        hetzner_dns._journal(api).update(receipt, changed)
        return evidence(api, receipt)

    monkeypatch.setattr(hetzner_dns, "_dns_ack_evidence", concurrent_update)
    with pytest.raises(ValueError, match="receipt changed"):
        await _ack(service, review)
    [pending] = await service.list_pending_dns_actions()
    assert pending["error"] == "Receipt changed during evidence collection."
    assert "operator_disposition" not in pending
    assert len(providers.mutations("hetzner")) == 1


async def test_dns_acknowledgement_expiry_is_rechecked_after_the_write_lock(dns_cloud, monkeypatch):
    directory, state, factory = dns_cloud
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(hetzner_recovery_acknowledgement, "time", SimpleNamespace(time=lambda: clock.now))
    state.script_next_action("change_ttl", "dropped")
    service = factory()
    receipt = await _apply(service, "set_zone_ttl", **SET_TTL)
    marker = receipt["submission_id"]
    review = await service.prepare_dns_acknowledgement(marker, account=STAGING)
    acknowledge = hetzner_dns.DNSReceipts.acknowledge

    def delayed_lock(journal, marker, build, *, audit_path):
        def build_after_lock(current):
            clock.now = review["expires_at"]
            return build(current)

        return acknowledge(journal, marker, build_after_lock, audit_path=audit_path)

    monkeypatch.setattr(hetzner_dns.DNSReceipts, "acknowledge", delayed_lock)
    with pytest.raises(ValueError, match="review expired"):
        await _ack(service, review)
    [pending] = await service.list_pending_dns_actions()
    assert pending["submission_id"] == marker and "operator_disposition" not in pending
    refusal = json.loads((directory / "dns-audit.jsonl").read_text().splitlines()[-1])
    assert {key: value for key, value in refusal.items() if key != "timestamp"} == {
        "action": "hetzner_acknowledgement_refused", "family": "dns",
        "operation": None, "surface": "cli", "success": False,
    }


async def test_dns_delete_absence_is_distinct_from_causal_acknowledgement(dns_cloud, providers):
    _, state, factory = dns_cloud
    state.script_next_action("delete_zone", "dropped")
    deleted = await _apply(factory(), "delete_zone", zone=STAGING_ZONE_ID)
    assert deleted["status"] == "absent" and deleted["accepted"] is None and deleted["actions"] == []
    assert not await factory().list_pending_dns_actions()
    assert len(providers.mutations("hetzner")) == 1


async def test_proven_dns_connect_timeout_releases_fence_without_resubmitting(dns_cloud, providers, monkeypatch):
    _, _, factory = dns_cloud
    original = Session.request

    def request(session, method, url, **kwargs):
        if method.upper() == "POST":
            raise ConnectTimeout("synthetic connection was never established")
        return original(session, method, url, **kwargs)

    monkeypatch.setattr(Session, "request", request)
    first = await _apply(factory(), "set_zone_ttl", **SET_TTL)
    assert first["status"] == "failed" and first["accepted"] is False and first["request_not_sent"] is True
    second = await factory().prepare_dns_action("set_zone_ttl", **SET_TTL)
    assert second["review_id"] != first["submission_id"]
    assert not await factory().list_pending_dns_actions()
    assert providers.mutations("hetzner") == []


async def test_dns_documented_create_rrset_ack_and_contextual_rejection(dns_cloud, providers):
    _, state, factory = dns_cloud
    arguments = {"zone": STAGING_ZONE_ID, "name": "api", "record_type": "A", "ttl": 600,
                 "records": [{"value": "192.0.2.45"}]}
    created = await _apply(factory(), "create_rrset", **arguments)
    assert created["status"] == "success" and created["accepted"] is True
    assert created["actions"][0]["command"] == "create_rrset"
    assert created["observed"]["zone_id"] == STAGING_ZONE_ID
    state.script_next_action("change_ttl", "error")
    state.next_write_error = (422, "invalid_input")
    rejected = await _apply(factory(), "set_zone_ttl", **SET_TTL)
    assert rejected["status"] == "failed" and rejected["provider_error_code"] == "invalid_input"
    assert "record format" in rejected["error"] and "Test DNS request error" not in rejected["error"]
    assert len(providers.mutations("hetzner")) == 2
