"""Exercise the real SDK transport and the project-bound volume journal."""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict, deque
from urllib.parse import urlsplit

import pytest
from requests import Response, Session
from requests.exceptions import ConnectTimeout, Timeout

from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_service import HetznerError, HetznerService
from servonaut.services.hetzner_volume_api import VOLUME_MARKER_LABEL

pytest.importorskip("hcloud")
pytestmark = pytest.mark.asyncio

VOLUME_ID = 11
SERVER_ID = 23
ACTION_ID = 37
LOCATION = "fsn1"
CREATE = {"name": "example-storage", "size": 25, "location": LOCATION}
ATTACH = {"volume_id": VOLUME_ID, "server_id": SERVER_ID}


def volume(**overrides):
    return {
        "id": VOLUME_ID, "name": "example-storage", "size": 25, "location": {"name": LOCATION},
        "assignee": None, "server": None, "status": "available", "labels": {},
        "protection": {"delete": False}, "created": "2026-01-01T00:00:00Z", **overrides,
    }


def action(command, status="success", **overrides):
    return {
        "id": ACTION_ID, "command": command, "status": status,
        "resources": [{"type": "volume", "id": VOLUME_ID}], **overrides,
    }


def pagination(items, *, page=1, last=1, total=None):
    return {
        "volumes": items,
        "meta": {"pagination": {"page": page, "last_page": last, "total_entries": total,
                                "next_page": page + 1 if page < last else None}},
    }


def refusal(code):
    return {"error": {"code": code, "message": "redacted fixture error", "details": {}}}


class Wire:
    def __init__(self):
        self.calls = []
        self.replies = defaultdict(deque)
        self.current_volume = volume()
        self.server = {"id": SERVER_ID, "name": "example-server", "location": {"name": LOCATION}}

    def reply(self, method, path, body, status=200):
        self.replies[method, path].append((status, body))

    def request(self, *, method, url, timeout, allow_redirects, headers, **kwargs):
        path = urlsplit(url).path.removeprefix("/v1")
        assert allow_redirects is False and timeout > 0
        self.calls.append((method, path, kwargs.get("json"), kwargs.get("params")))
        queued = self.replies[method, path]
        if queued:
            status, body = queued.popleft()
        elif (method, path) == ("GET", "/volumes"):
            status, body = 200, pagination([], total=0)
        elif (method, path) == ("GET", f"/volumes/{VOLUME_ID}"):
            status, body = 200, {"volume": self.current_volume}
        elif method == "GET" and path in {"/volumes/actions", f"/volumes/{VOLUME_ID}/actions"}:
            status, body = 200, {"actions": [], "meta": pagination([], total=0)["meta"]}
        elif (method, path) == ("GET", f"/servers/{SERVER_ID}"):
            status, body = 200, {"server": self.server}
        elif (method, path) == ("GET", "/locations"):
            assert headers["Authorization"].startswith("Bearer ")
            status, body = 200, {"locations": [{"id": 1, "name": LOCATION, "network_zone": "eu-central"}]}
        elif (method, path) == ("GET", "/pricing"):
            status, body = 200, {"pricing": {
                "currency": "USD", "volume": {"price_per_gb_month": {"net": "0.04", "gross": "0.05"}},
            }}
        else:
            raise AssertionError(f"Unexpected fixture call: {method} {path}")
        if isinstance(body, Exception):
            raise body
        if callable(body):
            body = body()
        response = Response()
        response.status_code = status
        response._content = body if isinstance(body, bytes) else json.dumps(body).encode() if body else b""
        return response

    @property
    def writes(self):
        return [(method, path, body) for method, path, body, _ in self.calls if method != "GET"]


@pytest.fixture
def setup(tmp_path, monkeypatch):
    wire = Wire()
    monkeypatch.setattr(Session, "request", lambda _, **kwargs: wire.request(**kwargs))
    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", tmp_path)
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", "http://127.0.0.1:9090/v1")

    def service(credential="fixture-original"):
        return HetznerService(HetznerConfig(
            api_token=credential, recovery_project_id="3" * 32,
            cache_path=str(tmp_path / "cache.json"), audit_path=str(tmp_path / "audit.jsonl"),
        ), allow_ambient_token=False)

    return service, wire


async def test_lists_all_pages_and_reads_legacy_and_typed_assignments(setup):
    service, wire = setup
    legacy = volume(server=SERVER_ID)
    del legacy["assignee"]
    typed = volume(id=12, assignee={"type": "other-resource", "id": SERVER_ID})
    wire.reply("GET", "/volumes", pagination([legacy], last=2, total=2))
    wire.reply("GET", "/volumes", pagination([typed], page=2, last=2, total=2))
    records = await service().list_volumes()
    assert [(row["id"], row["assignee"], row["attachment_known"]) for row in records] == [
        (VOLUME_ID, {"type": "server", "id": SERVER_ID}, True),
        (12, {"type": "other-resource", "id": SERVER_ID}, True),
    ]
    assert [params["page"] for _, _, _, params in wire.calls] == [1, 2]


async def test_inventory_rejects_inconsistent_last_page(setup):
    service, wire = setup
    wire.reply("GET", "/volumes", pagination([volume()], last=3))
    wire.reply("GET", "/volumes", pagination([volume(id=12)], page=2, last=2))
    with pytest.raises(ValueError, match="invalid volume pagination"):
        await service().list_volumes()


@pytest.mark.parametrize(("change", "message"), [
    ({"assignee": {"id": SERVER_ID, "type": "other-resource"}}, "already attached"),
    ({"assignee": None, "server": SERVER_ID}, "verifiable volume assignment"),
    ({"assignee": {"id": SERVER_ID, "type": "server"}, "server": None}, "verifiable volume assignment"),
    ({"assignee": {"id": SERVER_ID, "type": "server"}, "server": 99}, "verifiable volume assignment"),
    ({"location": {"name": "hel1"}}, "same Hetzner location"),
])
async def test_ineligible_attach_cannot_reach_the_provider_write(setup, change, message):
    service, wire = setup
    wire.current_volume.update(change)
    with pytest.raises(ValueError, match=message):
        await service().prepare_volume_action("attach", **ATTACH)
    assert not wire.writes


@pytest.mark.parametrize(("operation", "arguments", "change", "message"), [
    ("grow", {"size": 24}, {}, "exceed its current size"),
    ("delete", {}, {"protection": {"delete": True}}, "deletion protection"),
    ("delete", {}, {"assignee": {"id": SERVER_ID, "type": "other-resource"}}, "Detach the volume"),
    ("detach", {}, {"assignee": {"id": SERVER_ID, "type": "other-resource"}}, "attached to a Cloud server"),
])
async def test_other_ineligible_writes_are_refused(setup, operation, arguments, change, message):
    service, wire = setup
    wire.current_volume.update(change)
    with pytest.raises(ValueError, match=message):
        await service().prepare_volume_action(operation, volume_id=VOLUME_ID, **arguments)
    assert not wire.writes


async def test_check_legacy_server_location_but_reject_conflicting_locations(setup):
    service, wire = setup
    wire.server["datacenter"] = {"location": {"name": "hel1"}}
    with pytest.raises(ValueError, match="conflicting locations"):
        await service().prepare_volume_action("attach", **ATTACH)
    wire.server["datacenter"]["location"]["name"] = LOCATION
    del wire.server["location"]
    review = await service().prepare_volume_action("attach", **ATTACH)
    assert review["server"]["location"] == LOCATION
    assert not wire.writes


async def test_attach_uses_typed_wire_and_persists_action_separately_from_assignment(setup):
    factory, wire = setup
    service = factory()
    resource = {"type": "server", "id": SERVER_ID}
    path = f"/volumes/{VOLUME_ID}/actions/attach"
    wire.reply("POST", path, {"action": action("attach_volume", resources=[
        {"type": "volume", "id": VOLUME_ID}, resource,
    ])}, 201)
    review = await service.prepare_volume_action("attach", **ATTACH)
    pending = await service.apply_volume_action("attach", expected=review, **ATTACH)
    assert (pending["status"], pending["accepted"], pending["action_status"]) == ("pending", True, "success")
    assert wire.writes == [("POST", path, {"assignee": resource, "automount": False})]
    wire.current_volume.update(assignee=resource, server=SERVER_ID)
    verified = await factory().get_volume_action_status("attach", VOLUME_ID, marker=review["marker"])
    assert verified["status"] == "success"
    assert verified["volume"]["assignee"] == resource
    assert len(wire.writes) == 1


async def test_stale_attach_review_is_refused(setup):
    factory, wire = setup
    service = factory()
    review = await service.prepare_volume_action("attach", **ATTACH)
    wire.server["location"]["name"] = "hel1"
    with pytest.raises(ValueError, match="same Hetzner location"):
        await service.apply_volume_action("attach", expected=review, **ATTACH)
    assert not wire.writes


@pytest.mark.parametrize(("operation", "arguments", "method", "suffix", "payload", "command", "change"), [
    ("grow", {"size": 35}, "POST", "/actions/resize", {"size": 35}, "resize_volume", {"size": 35}),
    ("rename", {"name": "renamed-storage"}, "PUT", "", {"name": "renamed-storage"}, None,
     {"name": "renamed-storage"}),
    ("protect", {"delete": True}, "POST", "/actions/change_protection", {"delete": True},
     "change_protection", {"protection": {"delete": True}}),
    ("detach", {}, "POST", "/actions/detach", None, "detach_volume", {"assignee": None, "server": None}),
])
async def test_volume_edit_wire_paths_and_bodies(setup, operation, arguments, method, suffix, payload, command, change):
    factory, wire = setup
    service = factory()
    if operation == "detach":
        wire.current_volume["server"] = SERVER_ID
        del wire.current_volume["assignee"]
    path = f"/volumes/{VOLUME_ID}{suffix}"
    args = {"volume_id": VOLUME_ID, **arguments}
    review = await service.prepare_volume_action(operation, **args)
    if operation == "grow":
        assert review["pricing"]["estimated_monthly_increase_gross"] == "0.50"

    def respond():
        wire.current_volume.update(change)
        if command is None:
            return {"volume": wire.current_volume}
        if operation == "detach":
            return {"action": action(command, resources=[{"type": "server", "id": SERVER_ID}])}
        return {"action": action(command)}

    wire.reply(method, path, respond, 201 if command else 200)
    receipt = await service.apply_volume_action(operation, expected=review, **args)
    assert (receipt["status"], receipt["accepted"]) == ("success", True)
    assert wire.writes == [(method, path, payload)]


@pytest.mark.parametrize("acknowledged", [False, True])
async def test_observed_absence_is_distinct_from_acknowledged_deletion(setup, acknowledged):
    factory, wire = setup
    service = factory()
    args = {"volume_id": VOLUME_ID}
    path = f"/volumes/{VOLUME_ID}"
    review = await service.prepare_volume_action("delete", **args)
    wire.reply("DELETE", path, None if acknowledged else Timeout("lost response"), 204)
    result = await service.apply_volume_action("delete", expected=review, **args)
    assert result["status"] == ("pending" if acknowledged else "unknown")
    wire.reply("GET", path, refusal("not_found"), 404)
    result = await factory().get_volume_action_status("delete", VOLUME_ID, marker=review["marker"])
    assert result["observed"] == "absent"
    assert result["status"] == ("success" if acknowledged else "observed_absent")
    assert result["accepted"] is (True if acknowledged else None)
    assert wire.writes == [("DELETE", path, None)]


@pytest.mark.parametrize(("status", "body"), [
    (403, refusal("not_found")),
    (503, refusal("not_found")),
    (404, refusal("forbidden")),
    (404, b"Intermediary error"),
])
async def test_delete_accepts_only_documented_provider_absence(setup, status, body):
    factory, wire = setup
    args = {"volume_id": VOLUME_ID}
    path = f"/volumes/{VOLUME_ID}"
    review = await factory().prepare_volume_action("delete", **args)
    wire.reply("GET", path, {"volume": wire.current_volume})
    wire.reply("DELETE", path, None, 204)
    wire.reply("GET", path, body, status)

    receipt = await factory().apply_volume_action("delete", expected=review, **args)
    assert (receipt["status"], receipt["accepted"]) == ("pending", True)
    assert "observed" not in receipt
    wire.reply("GET", path, refusal("not_found"), 404)
    checked = await factory().get_volume_action_status("delete", VOLUME_ID, marker=review["marker"])
    assert (checked["status"], checked["observed"]) == ("success", "absent")
    assert wire.writes == [("DELETE", path, None)]


async def test_status_requires_the_recorded_provider_action_even_when_state_matches(setup):
    factory, wire = setup
    service = factory()
    args = {"volume_id": VOLUME_ID, "size": 35}
    path = f"/volumes/{VOLUME_ID}/actions/resize"
    action_path = f"/volumes/actions/{ACTION_ID}"
    running = action("resize_volume", status="running")
    review = await service.prepare_volume_action("grow", **args)
    wire.reply("POST", path, {"action": running}, 201)
    wire.reply("GET", action_path, {"action": running})
    pending = await service.apply_volume_action("grow", expected=review, **args)
    assert (pending["status"], pending["action_status"]) == ("pending", "running")

    wire.current_volume["size"] = 35
    wire.reply("GET", action_path, {"action": action("resize_volume", id=90)})
    read = await factory().get_volume_action_status("grow", VOLUME_ID, marker=review["marker"])
    assert (read["status"], read["action_id"], read["action_status"]) == ("pending", ACTION_ID, "running")

    wire.reply("GET", action_path, {"action": action("resize_volume")})
    confirmed = await factory().get_volume_action_status("grow", VOLUME_ID, marker=review["marker"])
    assert confirmed["status"] == "success"
    assert wire.writes == [("POST", path, {"size": 35})]


@pytest.mark.parametrize("extra", [
    {"type": "primary_ip", "id": 42},
    {"type": "server", "id": SERVER_ID},
    {"type": "volume", "id": VOLUME_ID},
])
async def test_volume_grow_rejects_unreviewed_or_duplicate_action_links(setup, extra):
    factory, wire = setup
    args = {"volume_id": VOLUME_ID, "size": 35}
    path = f"/volumes/{VOLUME_ID}/actions/resize"
    review = await factory().prepare_volume_action("grow", **args)
    bad_action = action("resize_volume")
    bad_action["resources"].append(extra)

    def accepted():
        wire.current_volume["size"] = 35
        return {"action": bad_action}

    wire.reply("POST", path, accepted, 201)
    receipt = await factory().apply_volume_action("grow", expected=review, **args)
    checked = await factory().get_volume_action_status("grow", VOLUME_ID, marker=review["marker"])
    for result in (receipt, checked):
        assert (result["status"], result["accepted"], result["action_id"]) == ("observed_state", True, None)
        assert result["observed_result"] == "expected_state"
    replay = await factory().apply_volume_action("grow", expected=review, **args)
    assert replay["status"] == "observed_state"
    assert wire.writes == [("POST", path, {"size": 35})]


@pytest.mark.parametrize("direct_resource", [False, True])
async def test_paid_create_requires_closed_action_links_before_trusting_action_id_or_volume_id(setup, direct_resource):
    factory, wire = setup
    review = await factory().prepare_volume_action("create", **CREATE)
    returned_action = action("create_volume")
    returned_action["resources"].append({"type": "primary_ip", "id": 42})
    reply = {"action": returned_action}
    if direct_resource:
        reply["volume"] = volume()
    wire.reply("POST", "/volumes", reply, 201)

    receipt = await factory().apply_volume_action("create", expected=review, **CREATE)
    checked = await factory().get_volume_action_status("create", CREATE["name"], marker=review["marker"])
    for result in (receipt, checked):
        assert (result["status"], result["accepted"], result["volume_id"], result["action_id"]) == (
            "pending", True, VOLUME_ID if direct_resource else None, None,
        )
    with pytest.raises(HetznerError, match="unresolved"):
        await factory().prepare_volume_action("create", **CREATE)
    assert len(wire.writes) == 1


@pytest.mark.parametrize("direct", [None, {"id": VOLUME_ID}])
async def test_paid_create_accepts_a_matching_action_without_a_complete_direct_resource(setup, direct):
    factory, wire = setup
    review = await factory().prepare_volume_action("create", **CREATE)
    returned = {"action": action("create_volume")}
    if direct is not None:
        returned["volume"] = direct
    wire.reply("POST", "/volumes", returned, 201)

    receipt = await factory().apply_volume_action("create", expected=review, **CREATE)
    assert (receipt["status"], receipt["accepted"], receipt["volume_id"], receipt["action_id"]) == (
        "success", True, VOLUME_ID, ACTION_ID,
    )
    assert len(wire.writes) == 1


async def test_acknowledged_pending_create_fences_new_and_prepared_writes_for_its_id(setup):
    factory, wire = setup
    service = factory()
    delete_args = {"volume_id": VOLUME_ID}
    delete_review = await service.prepare_volume_action("delete", **delete_args)
    create_review = await service.prepare_volume_action("create", **CREATE)
    running = action("create_volume", status="running")
    action_path = f"/volumes/actions/{ACTION_ID}"
    wire.reply("POST", "/volumes", {"volume": volume(), "action": running}, 201)
    wire.reply("GET", action_path, {"action": running})
    pending = await service.apply_volume_action("create", expected=create_review, **CREATE)
    assert (pending["status"], pending["accepted"], pending["volume_id"]) == ("pending", True, VOLUME_ID)

    with pytest.raises(HetznerError, match="operation is unresolved"):
        await factory().prepare_volume_action("delete", **delete_args)
    with pytest.raises(HetznerError, match="operation is unresolved"):
        await factory().apply_volume_action("delete", expected=delete_review, **delete_args)
    assert [method for method, *_ in wire.writes] == ["POST"]

    wire.reply("GET", action_path, {"action": action("create_volume", status="error")})
    failed = await factory().get_volume_action_status("create", CREATE["name"], marker=create_review["marker"])
    assert (failed["status"], failed["volume_id"], failed["requires_reconciliation"]) == ("failed", VOLUME_ID, True)
    assert (await factory().prepare_volume_action("delete", **delete_args))["volume"]["id"] == VOLUME_ID
    assert [method for method, *_ in wire.writes] == ["POST"]


async def test_unused_confirmations_expire_but_claimed_unknown_remains_fenced(setup, monkeypatch):
    factory, wire = setup
    monkeypatch.setenv("SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS", "12")
    clock = [1000.0]
    monkeypatch.setattr("servonaut.services.hetzner_image_recovery.time", lambda: clock[0])
    service = factory()
    expired = await service.prepare_volume_action("create", **CREATE)
    clock[0] += 12

    with pytest.raises(HetznerError, match="confirmation expired"):
        await factory().apply_volume_action("create", expected=expired, **CREATE)
    assert not wire.writes

    current = await factory().prepare_volume_action("create", **CREATE)
    wire.reply("POST", "/volumes", Timeout("lost response"))
    assert (await factory().apply_volume_action("create", expected=current, **CREATE))["status"] == "unknown"
    clock[0] += 100 * 12
    replay = await factory().prepare_volume_action("create", marker=current["marker"], **CREATE)
    assert (await factory().apply_volume_action("create", expected=replay, **CREATE))["status"] == "unknown"
    with pytest.raises(HetznerError, match="operation is unresolved"):
        await factory().prepare_volume_action("create", **CREATE)
    assert len(wire.writes) == 1


async def test_confirmation_expiry_is_rechecked_at_the_claim(setup, monkeypatch):
    factory, wire = setup
    monkeypatch.setenv("SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS", "12")
    clock = [1000.0]
    monkeypatch.setattr("servonaut.services.hetzner_image_recovery.time", lambda: clock[0])
    service = factory()
    args = {"volume_id": VOLUME_ID}
    review = await service.prepare_volume_action("delete", **args)

    def slow_read():
        clock[0] += 12
        return {"volume": wire.current_volume}

    wire.reply("GET", f"/volumes/{VOLUME_ID}", slow_read)
    with pytest.raises(HetznerError, match="confirmation expired"):
        await service.apply_volume_action("delete", expected=review, **args)
    assert not wire.writes


@pytest.mark.parametrize(("response", "http", "status", "accepted"), [
    (Timeout("lost response"), None, "unknown", None),
    (ConnectTimeout("connection expired"), None, "not_sent", False),
    (b"invalid JSON", 201, "pending", True),
    (refusal("token_readonly"), 403, "failed", False),
    (refusal("rate_limit_exceeded"), 429, "failed", False),
    (refusal("service_error"), 503, "unknown", None),
    ({"message": "unexpected proxy page"}, 200, "unknown", None),
])
async def test_create_writes_once_for_definite_and_ambiguous_responses(setup, response, http, status, accepted):
    factory, wire = setup
    service = factory()
    review = await service.prepare_volume_action("create", **CREATE)
    assert review["pricing"]["estimated_monthly_total_gross"] == "1.25"
    wire.reply("POST", "/volumes", response, http)
    result = await service.apply_volume_action("create", expected=review, **CREATE)
    assert (result["status"], result["accepted"], result["volume_id"]) == (status, accepted, None)
    assert wire.writes == [("POST", "/volumes", {**CREATE, "labels": {VOLUME_MARKER_LABEL: review["marker"]}})]
    lookup = await factory().get_volume_action_status("create", CREATE["name"], marker=review["marker"])
    assert (lookup["status"], lookup["accepted"], lookup["volume_id"]) == (status, accepted, None)
    assert len(wire.writes) == 1


async def test_volume_create_connection_failure_releases_name_for_fresh_review(setup):
    factory, wire = setup
    service = factory()
    review = await service.prepare_volume_action("create", **CREATE)
    wire.reply("POST", "/volumes", ConnectTimeout("connection expired"))
    result = await service.apply_volume_action("create", expected=review, **CREATE)
    assert result["status"] == "not_sent" and not result["accepted"]
    assert await service.list_pending_volume_actions() == []
    assert (await service.prepare_volume_action("create", **CREATE))["marker"] != review["marker"]
    assert len(wire.writes) == 1


async def test_accepted_volume_growth_with_unreadable_reply_waits_for_quiet_exact_state(setup):
    factory, wire = setup
    service = factory()
    args = {"volume_id": VOLUME_ID, "size": 35}
    review = await service.prepare_volume_action("grow", **args)

    def unreadable():
        wire.current_volume["size"] = args["size"]
        return b"<html>unreadable provider reply</html>"

    wire.reply("POST", f"/volumes/{VOLUME_ID}/actions/resize", unreadable, 201)
    running = {"actions": [action("resize_volume", "running")], "meta": pagination([], total=1)["meta"]}
    wire.reply("GET", f"/volumes/{VOLUME_ID}/actions", running)
    initial = await service.apply_volume_action("grow", expected=review, **args)
    assert (initial["status"], initial["accepted"], initial["action_id"]) == ("pending", True, None)
    settled = await factory().get_volume_action_status("grow", VOLUME_ID, marker=review["marker"])
    assert (settled["status"], settled["accepted"], settled["action_id"]) == ("observed_state", True, None)
    assert settled["observed_result"] == "expected_state"
    assert await service.list_pending_volume_actions() == []
    assert len(wire.writes) == 1


@pytest.mark.parametrize("accepted", [None, True])
async def test_create_acknowledgement_preserves_empty_inventory_as_uncertain(setup, accepted):
    factory, wire = setup
    original = factory()
    review = await original.prepare_volume_action("create", **CREATE)
    wire.reply("POST", "/volumes", b"unreadable" if accepted else Timeout("no reply"), 201)
    receipt = await original.apply_volume_action("create", expected=review, **CREATE)
    marker = receipt["marker"]
    with pytest.raises(ValueError, match="No eligible"):
        await factory("fixture-rotated").prepare_volume_acknowledgement("create", CREATE["name"], marker)
    ack = await original.prepare_volume_acknowledgement("create", CREATE["name"], marker)
    assert ack["proof_mode"] == "original_empty_marker_inventory"
    assert ack["overview"]["current_volume"] is None
    assert ack["overview"]["reviewed_pricing"] == review["pricing"]
    disposition = await original.acknowledge_volume_action(ack, ack["confirmation_target"], surface="cli")
    assert disposition["accepted"] is accepted and disposition["status"] == receipt["status"]
    assert disposition["operator_disposition"]["fence_active"] is False
    fresh = await factory("fixture-rotated").prepare_volume_action("create", **CREATE)
    assert fresh["pricing"] == review["pricing"] and "may already have taken effect" in fresh["recovery_warning"]
    assert len(wire.writes) == 1


@pytest.mark.parametrize("operation", ["create", "grow"])
async def test_volume_write_after_acknowledgement_needs_current_price_at_review_and_apply(setup, operation):
    factory, wire = setup
    service = factory()
    if operation == "create":
        args, target, path = CREATE, CREATE["name"], "/volumes"
    else:
        args, target = {"volume_id": VOLUME_ID, "size": 35}, str(VOLUME_ID)
        path = f"/volumes/{VOLUME_ID}/actions/resize"

    # The first-write policy permits an unavailable quote.
    wire.reply("GET", "/pricing", {})
    wire.reply("GET", "/pricing", {})
    first = await service.prepare_volume_action(operation, **args)
    assert first["pricing"]["estimated_monthly_total_gross"] is None
    wire.reply("POST", path, Timeout("no response"))
    result = await service.apply_volume_action(operation, expected=first, **args)
    assert result["status"] == "unknown"
    acknowledgement = await service.prepare_volume_acknowledgement(operation, target, first["marker"])
    await service.acknowledge_volume_action(acknowledgement, acknowledgement["confirmation_target"], surface="cli")

    wire.reply("GET", "/pricing", {})
    with pytest.raises(ValueError, match="current monthly volume pricing"):
        await factory().prepare_volume_action(operation, **args)
    quoted = await factory().prepare_volume_action(operation, **args)
    assert quoted["prior_disposition"] and quoted["pricing"]["currency"] == "USD"
    assert quoted["pricing"]["estimated_monthly_total_gross"] == ("1.25" if operation == "create" else "1.75")
    if operation == "grow":
        assert quoted["pricing"]["estimated_monthly_increase_gross"] == "0.50"

    wire.reply("GET", "/pricing", {})
    with pytest.raises(ValueError, match="current monthly volume pricing"):
        await factory().apply_volume_action(operation, expected=quoted, **args)
    assert len(wire.writes) == 1
    assert await factory().list_pending_volume_actions() == []
    fresh = await factory().prepare_volume_action(operation, **args)
    wire.reply("POST", path, Timeout("second request lost"))
    assert (await factory().apply_volume_action(operation, expected=fresh, **args))["status"] == "unknown"
    assert len(wire.writes) == 2


async def test_same_project_marker_match_is_only_an_observation(setup):
    factory, wire = setup
    service = factory()
    review = await service.prepare_volume_action("create", **CREATE)
    wire.reply("POST", "/volumes", Timeout("no write response"))
    await service.apply_volume_action("create", expected=review, **CREATE)
    matching = volume(id=56, name="renamed-storage", labels={VOLUME_MARKER_LABEL: review["marker"]})
    wire.reply("GET", "/volumes", pagination([matching], total=1))
    result = await factory().get_volume_action_status("create", CREATE["name"])
    assert (result["status"], result["accepted"], result["volume_id"], result["action_id"]) == (
        "unknown", None, None, None,
    )
    assert result["observed_volume"]["id"] == 56
    assert VOLUME_MARKER_LABEL not in result["observed_volume"]["labels"]
    with pytest.raises(HetznerError, match="unresolved"):
        await factory().prepare_volume_action("create", **CREATE)
    assert len(wire.writes) == 1


@pytest.mark.parametrize("rejected", [False, True])
async def test_rotated_credential_has_no_wire_probe_or_receipt_even_with_journal_grants(setup, tmp_path, rejected):
    factory, wire = setup
    original, rotated = factory(), factory("fixture-rotated")
    review = await original.prepare_volume_action("create", **CREATE)
    if rejected:
        wire.reply("POST", "/volumes", refusal("forbidden"), 403)
    else:
        wire.reply("POST", "/volumes", {"volume": volume(), "action": action("create_volume")}, 201)
    initial = await original.apply_volume_action("create", expected=review, **CREATE)
    assert initial["status"] == ("failed" if rejected else "success")

    # Volume receipts ignore legacy cohorts and image-specific receipt grants.
    db_path = tmp_path / "hetzner-volume-recovery" / "receipts.sqlite3"
    with sqlite3.connect(db_path) as db:
        origin, = db.execute("SELECT origin FROM receipts").fetchone()
        current = rotated._image_recovery_digest("project", "http://127.0.0.1:9090/v1")
        db.execute("CREATE TABLE IF NOT EXISTS verified_credentials (key TEXT PRIMARY KEY, cohort TEXT NOT NULL)")
        db.execute("INSERT INTO verified_credentials VALUES (?, ?)", (current, origin))
        db.execute("INSERT INTO receipt_credentials VALUES (?, ?)", (review["marker"], current))

    before = list(wire.calls)
    for marker in (None, review["marker"]):
        with pytest.raises(HetznerError, match="original project credential") as failure:
            await rotated.get_volume_action_status("create", CREATE["name"], marker=marker)
        assert review["marker"] not in str(failure.value)
    assert wire.calls == before


@pytest.mark.parametrize("direct", [volume(id=99), {"id": 99}, {"id": VOLUME_ID, "size": 10}])
async def test_create_rejects_conflicting_action_id_and_keeps_acknowledgment(setup, tmp_path, direct):
    factory, wire = setup
    service = factory()
    review = await service.prepare_volume_action("create", **CREATE)
    wire.reply("POST", "/volumes", {"volume": direct, "action": action("create_volume")}, 201)
    result = await service.apply_volume_action("create", expected=review, **CREATE)
    assert (result["status"], result["accepted"], result["volume_id"], result["action_id"]) == (
        "pending", True, None, None,
    )
    audit = (tmp_path / "audit.jsonl").read_text()
    assert CREATE["name"] not in audit and review["marker"] not in audit


async def test_direct_create_reply_preserves_volume_id_without_action_proof(setup):
    factory, wire = setup
    service = factory()
    review = await service.prepare_volume_action("create", **CREATE)
    reply = {"volume": volume(), "action": action("create_volume", resources=[])}
    wire.reply("POST", "/volumes", reply, 201)
    receipt = await service.apply_volume_action("create", expected=review, **CREATE)
    assert (receipt["status"], receipt["accepted"], receipt["volume_id"], receipt["action_id"]) == (
        "pending", True, VOLUME_ID, None,
    )
    recovery = await factory().prepare_volume_acknowledgement("create", CREATE["name"], review["marker"])
    assert recovery["proof_mode"] == "original_recorded_create_resource"
    assert recovery["overview"]["current_volume"]["id"] == VOLUME_ID
    wire.current_volume["name"] = "renamed-storage"
    read = await factory().get_volume_action_status("create", CREATE["name"], marker=review["marker"])
    assert (read["status"], read["volume"]["name"]) == ("pending", "renamed-storage")
    with pytest.raises(HetznerError, match="operation is unresolved"):
        await factory().prepare_volume_action("delete", volume_id=VOLUME_ID)
    assert len(wire.writes) == 1


async def test_cleanup_of_the_acknowledged_failed_volume_ignores_copied_marker(setup):
    factory, wire = setup
    service = factory()
    review = await service.prepare_volume_action("create", **CREATE)
    wire.reply("POST", "/volumes", {"volume": volume(), "action": action("create_volume", status="error")}, 201)
    initial = await service.apply_volume_action("create", expected=review, **CREATE)
    assert (initial["status"], initial["volume_id"], initial["requires_reconciliation"]) == ("failed", VOLUME_ID, True)

    wire.reply("GET", f"/volumes/{VOLUME_ID}", refusal("not_found"), 404)
    candidate = volume(id=56, name="other-storage", labels={VOLUME_MARKER_LABEL: review["marker"]})
    wire.reply("GET", "/volumes", pagination([candidate], total=1))
    request_count = len(wire.calls)
    checked = await factory().get_volume_action_status("create", CREATE["name"], marker=review["marker"])
    assert checked["status"] == "failed" and checked["volume_id"] == VOLUME_ID
    assert not checked["requires_reconciliation"] and checked.get("observed_volume") is None
    assert [path for _, path, *_ in wire.calls[request_count:]] == [f"/volumes/{VOLUME_ID}"]
    assert await factory().prepare_volume_action("create", **CREATE)
    assert len(wire.writes) == 1
