"""Network service tests exercise real SDK serialization with a fake transport."""
from __future__ import annotations

import json
from urllib.parse import urlsplit

import pytest
from requests import Response, Session
from requests.exceptions import Timeout

from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_service import HetznerService

pytest.importorskip("hcloud")
pytestmark = pytest.mark.asyncio

NETWORK_ID = 107
SERVER_ID = 20
ACTION_ID = 49
RANGE = "10.56.0.0/16"
SUBNET = "10.56.1.0/24"
ZONE = "eu-central"


def _subnet(ip_range=SUBNET, kind="server"):
    return {"type": kind, "ip_range": ip_range, "network_zone": ZONE, "gateway": "10.56.0.1"}


def _member(member_id=SERVER_ID, *, ip="10.56.1.2", kind="server", status="ok"):
    return {
        "id": member_id, "type": kind, "ip": ip, "status": status,
        "subnet": SUBNET, "alias_ips": [],
    }


class _Wire:
    """HTTP-shaped requests and replies from two explicitly selected projects."""

    def __init__(self):
        self.requests = []
        self.members = []
        self.action_status = "running"
        self.action_command = "attach_to_network"
        self.action_network = NETWORK_ID
        self.action_server = SERVER_ID
        self.network = {
            "id": NETWORK_ID, "name": "app-network", "ip_range": RANGE,
            "subnets": [_subnet()], "routes": [], "protection": {"delete": False},
            "servers": [], "load_balancers": [], "labels": {},
            "created": "2026-01-01T00:00:00Z", "expose_routes_to_vswitch": False,
        }
        self.server_location = {"network_zone": ZONE}
        self.server_networks = []
        self.second_range = "10.57.0.0/16"
        self.rejection = None
        self.drop_write = False
        self.write_status = None
        self.pagination_override = {}
        self.fail_read_after_write = False
        self.created = None
        self.deleted = False
        self.delete_remains = False
        self.network_read_error = False
        self.list_pages = []
        self.list_error = False

    @property
    def writes(self):
        return [(method, path, body) for method, path, body, _ in self.requests if method != "GET"]

    def request(self, _session, method, url, headers, timeout, allow_redirects, **kwargs):
        path = urlsplit(url).path
        project = headers["Authorization"]
        body = kwargs.get("json")
        self.requests.append((method, path, body, project))
        assert timeout > 0
        assert allow_redirects is False
        if method != "GET":
            return self.mutate(method, path, body)
        if path == "/v1/networks":
            if self.list_error:
                return _response({"error": _error("service_error")}, 503)
            if self.list_pages:
                page = kwargs["params"]["page"]
                next_page = page + 1 if page < len(self.list_pages) else None
                return _response({
                    "networks": self.list_pages[page - 1],
                    "meta": {"pagination": {"page": page, "per_page": 1, "next_page": next_page}},
                })
            return _response({"networks": [self.created] if self.created else []})
        if path == f"/v1/networks/{NETWORK_ID}":
            assert project == "Bearer fixture-secondary"
            if self.network_read_error:
                raise Timeout("fixture status request timeout")
            if self.deleted:
                return _response({"error": _error("not_found")}, 404)
            return _response({"network": self.network})
        if path == f"/v1/networks/{NETWORK_ID}/members":
            if self.fail_read_after_write and self.writes:
                return _response({"error": _error("forbidden")}, 403)
            page = kwargs["params"]["page"]
            next_page = page + 1 if page < len(self.members) else None
            return _response({
                "members": self.members[page - 1:page],
                "meta": {"pagination": {
                    "page": page, "next_page": next_page, "total_entries": len(self.members),
                    "last_page": max(1, len(self.members)), **self.pagination_override,
                }},
            })
        if path == "/v1/networks/500":
            return _response({"network": {**self.network, "id": 500, "ip_range": self.second_range}})
        if path == f"/v1/servers/{SERVER_ID}":
            return _response({"server": {
                "id": SERVER_ID, "name": "app-1", "location": self.server_location,
                "private_net": [{"network": item} for item in self.server_networks],
            }})
        if path == "/v1/locations":
            return _response({"locations": [{"id": 1, "name": "nbg1", "network_zone": ZONE}]})
        if path in (f"/v1/servers/actions/{ACTION_ID}", f"/v1/networks/actions/{ACTION_ID}"):
            return _response({"action": self.action()})
        raise AssertionError(f"Unexpected request: {method} {path}")

    def action(self):
        resources = [{"type": "network", "id": self.action_network}]
        if self.action_command in {"attach_to_network", "detach_from_network"}:
            resources.append({"type": "server", "id": self.action_server})
        return {
            "id": ACTION_ID, "command": self.action_command, "resources": resources,
            "status": self.action_status, "progress": 0, "error": None,
            "started": "2026-01-01T00:00:00Z", "finished": None,
        }

    def mutate(self, method, path, body):
        if self.rejection:
            return _response({"error": _error(self.rejection)}, self.write_status or 403)
        if self.drop_write:
            raise Timeout("fixture response lost after accepted write")
        if self.write_status:
            return _response({}, self.write_status)
        if method == "DELETE":
            self.deleted = not self.delete_remains
            return _response(None, 204)
        if path == "/v1/networks":
            self.created = {**self.network, "name": body["name"], "ip_range": body["ip_range"]}
            return _response({"network": self.created}, 201)
        self.action_command = path.rsplit("/", 1)[1]
        return _response({"action": self.action()}, 201)


def _response(payload, status=200):
    response = Response()
    response.status_code = status
    response._content = b"" if payload is None else json.dumps(payload).encode()
    return response


def _error(code):
    return {"code": code, "message": "Provider detail is redacted", "details": {}}


@pytest.fixture
def setup(tmp_path, monkeypatch):
    wire = _Wire()
    monkeypatch.setattr(Session, "request", lambda session, **kwargs: wire.request(session, **kwargs))
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", "http://127.0.0.1:9090/v1")
    monkeypatch.setenv("HCLOUD_TOKEN", "fixture-primary")
    config = HetznerConfig(
        api_token="fixture-secondary", label="secondary", audit_path=str(tmp_path / "audit.jsonl"),
        cache_path=str(tmp_path / "cache.json"),
    )
    return HetznerService(config, allow_ambient_token=False), wire


async def _apply(service, operation, **args):
    preview = await service.prepare_network_action(operation, **args)
    return await service.apply_network_action(operation, expected=preview, **args)


async def test_members_use_every_page_and_keep_legacy_subnets(setup):
    service, wire = setup
    wire.members = [_member(), _member(19, ip="10.56.1.3", kind="load_balancer")]
    wire.members[0]["alias_ips"] = ["10.56.1.8", "10.56.1.4"]
    detail = await service.get_network(NETWORK_ID)
    assert detail["subnets"][0]["type"] == "server"
    assert [member["type"] for member in detail["members"]] == ["load_balancer", "server"]
    assert detail["members"][1]["alias_ips"] == ["10.56.1.4", "10.56.1.8"]
    assert {request[3] for request in wire.requests} == {"Bearer fixture-secondary"}


async def test_list_reads_all_network_pages_and_surfaces_failures(setup):
    from hcloud import APIException

    service, wire = setup
    assert await service.list_networks() == []
    wire.list_pages = [[wire.network], [{**wire.network, "id": 500, "ip_range": wire.second_range}]]
    networks = await service.list_networks()
    assert [entry["id"] for entry in networks] == [NETWORK_ID, 500]
    assert [entry["ip_range"] for entry in networks] == [RANGE, wire.second_range]
    wire.list_error = True
    with pytest.raises(APIException) as failure:
        await service.list_networks()
    assert failure.value.code == "service_error"
    assert len(wire.requests) == 4


@pytest.mark.parametrize("metadata", [
    {"next_page": 1}, {"next_page": 3, "total_entries": None, "last_page": None},
    {"page": 2}, {"last_page": 3, "next_page": None}, {"last_page": -1},
])
async def test_malformed_member_pagination_cannot_approve_deletion(setup, metadata):
    service, wire = setup
    wire.pagination_override = metadata
    with pytest.raises(ValueError, match="pagination|member page"):
        await service.prepare_network_action("delete", network_id=NETWORK_ID)
    assert not wire.writes


async def test_network_create_checks_project_and_exact_cidr(setup):
    service, wire = setup
    receipt = await _apply(service, "create", name="new-network", ip_range=RANGE)
    assert receipt["status"] == "success"
    assert receipt["network_id"] == NETWORK_ID
    assert wire.writes == [("POST", "/v1/networks", {"name": "new-network", "ip_range": RANGE})]
    with pytest.raises(ValueError, match="already exists"):
        await service.prepare_network_action("create", name="new-network", ip_range=RANGE)
    with pytest.raises(ValueError, match="RFC 1918"):
        await service.prepare_network_action("create", name="other", ip_range="100.64.0.0/10")
    with pytest.raises(ValueError, match="/24"):
        await service.prepare_network_action("create", name="tiny", ip_range="10.57.0.0/25")


async def test_created_network_keeps_acknowledged_id_and_status_across_checks(setup):
    service, wire = setup
    receipt = await _apply(service, "create", name="app-network", ip_range=RANGE)
    assert receipt["status"] == "success"
    search_requests = len(wire.requests)
    wrapped = json.loads(json.dumps({**receipt, "account": "secondary", "next_step": "Check status"}))
    checked = await service.get_network_action_status(wrapped)
    assert checked["status"] == "success"
    assert checked["network_id"] == NETWORK_ID
    assert checked["observed_network_id"] == NETWORK_ID
    assert [request[1] for request in wire.requests[search_requests:]] == [f"/v1/networks/{NETWORK_ID}"]
    wire.deleted = True
    absent = await service.get_network_action_status(checked)
    assert absent["observed"] == "absent"
    assert "observed_network_id" not in absent
    assert absent["network_id"] == NETWORK_ID
    assert absent["status"] == "success"
    assert len(wire.writes) == 1


async def test_acknowledged_delete_remains_pending_until_absence_is_verified(setup):
    service, wire = setup
    wire.delete_remains = True
    receipt = await _apply(service, "delete", network_id=NETWORK_ID)
    assert receipt["status"] == "pending"
    visible = await service.get_network_action_status(receipt)
    assert visible["status"] == "pending"
    assert visible["observed"] == "network_present"
    wire.network_read_error = True
    unavailable = await service.get_network_action_status(visible)
    assert unavailable["status"] == "pending"
    assert "unavailable" in unavailable["error"]
    wire.network_read_error = False
    wire.deleted = True
    resolved = await service.get_network_action_status(unavailable)
    assert resolved["status"] == "success"
    assert resolved["observed"] == "absent"
    assert "error" not in resolved
    assert len(wire.writes) == 1


@pytest.mark.parametrize("changed", ["credential", "endpoint"])
async def test_same_label_repointed_connection_cannot_reconcile_a_delete(
    setup, changed, monkeypatch, tmp_path,
):
    service, wire = setup
    wire.drop_write = True
    receipt = await _apply(service, "delete", network_id=NETWORK_ID)
    assert receipt["status"] == "unknown"
    requests_before = len(wire.requests)
    if changed == "endpoint":
        monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", "http://127.0.0.1:9010/v1")
    rotated_service = HetznerService(HetznerConfig(
        api_token="fixture-other" if changed == "credential" else "fixture-secondary",
        label="secondary", cache_path=str(tmp_path / "rotated.json"),
    ))
    with pytest.raises(ValueError, match="Restore the original connection"):
        await rotated_service.get_network_action_status({**receipt, "account": "secondary"})
    assert len(wire.requests) == requests_before
    wire.deleted = True
    original = await service.get_network_action_status(receipt)
    assert original["status"] == "success"
    assert original["observed"] == "absent"
    assert len(wire.writes) == 1


@pytest.mark.parametrize("field, replacement", [
    ("status", "success"), ("operation", "create"), ("network_id", 900),
    ("arguments", {"network_id": 900}), ("action_id", 66), ("verification", None),
])
async def test_modified_receipt_is_refused_before_provider_reads(setup, field, replacement):
    service, wire = setup
    receipt = await _apply(service, "attach", network_id=NETWORK_ID, server_id=SERVER_ID)
    requests_before = len(wire.requests)
    with pytest.raises(ValueError, match="cannot be verified"):
        await service.get_network_action_status({**receipt, field: replacement})
    assert len(wire.requests) == requests_before


async def test_delete_rechecks_every_member_after_review(setup):
    service, wire = setup
    wire.members = [_member()]
    args = {"network_id": NETWORK_ID}
    preview = await service.prepare_network_action("delete", **args)
    assert preview["network"]["members"] == [_member()]
    wire.members.append(_member(3, ip="10.56.1.3", kind="load_balancer"))
    with pytest.raises(ValueError, match="affected members changed"):
        await service.apply_network_action("delete", expected=preview, **args)
    assert not wire.writes
    fresh = await service.prepare_network_action("delete", **args)
    receipt = await service.apply_network_action("delete", expected=fresh, **args)
    assert receipt["status"] == "success"
    assert wire.writes == [("DELETE", f"/v1/networks/{NETWORK_ID}", None)]


async def test_protected_delete_and_occupied_subnet_are_refused(setup):
    service, wire = setup
    wire.network["protection"]["delete"] = True
    with pytest.raises(ValueError, match="protected"):
        await service.prepare_network_action("delete", network_id=NETWORK_ID)
    member = _member()
    member.update(ip="10.56.2.8", subnet="10.56.2.0/24", alias_ips=["10.56.1.4"])
    wire.members = [member]
    with pytest.raises(ValueError, match="occupies"):
        await service.prepare_network_action("delete_subnet", network_id=NETWORK_ID, ip_range=SUBNET)
    assert not wire.writes


async def test_subnet_add_checks_overlap_and_submits_cloud_type(setup):
    service, wire = setup
    args = {"network_id": NETWORK_ID, "network_zone": ZONE}
    with pytest.raises(ValueError, match="overlaps"):
        await service.prepare_network_action("add_subnet", ip_range="10.56.1.0/25", **args)
    with pytest.raises(ValueError, match="inside"):
        await service.prepare_network_action("add_subnet", ip_range="10.57.1.0/24", **args)
    with pytest.raises(ValueError, match="/30"):
        await service.prepare_network_action("add_subnet", ip_range="10.56.3.0/31", **args)
    new_range = "10.56.2.0/24"
    receipt = await _apply(service, "add_subnet", ip_range=new_range, **args)
    assert receipt["status"] == "pending"
    assert wire.writes == [(
        "POST", f"/v1/networks/{NETWORK_ID}/actions/add_subnet",
        {"ip_range": new_range, "type": "cloud", "network_zone": ZONE},
    )]
    wire.action_status = "success"
    wire.network["subnets"].append(_subnet(new_range, "cloud"))
    assert (await service.get_network_action_status(receipt))["status"] == "success"


async def test_subnet_and_route_deletion_send_exact_inputs(setup):
    service, wire = setup
    gateway = "10.56.1.2"
    route = {"destination": "192.168.50.0/24", "gateway": gateway}
    wire.members = [_member()]
    await _apply(service, "add_route", network_id=NETWORK_ID, **route)
    wire.network["routes"] = [route]
    await _apply(service, "delete_route", network_id=NETWORK_ID, **route)
    wire.members = []
    await _apply(service, "delete_subnet", network_id=NETWORK_ID, ip_range=SUBNET)
    assert wire.writes == [
        ("POST", f"/v1/networks/{NETWORK_ID}/actions/add_route", route),
        ("POST", f"/v1/networks/{NETWORK_ID}/actions/delete_route", route),
        ("POST", f"/v1/networks/{NETWORK_ID}/actions/delete_subnet", {"ip_range": SUBNET}),
    ]


@pytest.mark.parametrize("requested_ip", [None, "10.56.1.2"])
async def test_attach_waits_for_both_action_and_membership_readiness(setup, requested_ip):
    service, wire = setup
    receipt = await _apply(service, "attach", network_id=NETWORK_ID, server_id=SERVER_ID, ip=requested_ip)
    expected = {"network": NETWORK_ID}
    if requested_ip:
        expected["ip"] = requested_ip
    assert wire.writes == [("POST", f"/v1/servers/{SERVER_ID}/actions/attach_to_network", expected)]
    assert receipt["status"] == "pending"
    wire.members = [_member(status="attaching")]
    wire.action_status = "success"
    receipt = await service.get_network_action_status(receipt)
    assert receipt["status"] == "pending"
    assert receipt["member"]["status"] == "attaching"
    wire.members[0]["status"] = "ok"
    receipt = await service.get_network_action_status(receipt)
    assert receipt["status"] == "success"
    assert receipt["member"]["ip"] == "10.56.1.2"
    assert len(wire.writes) == 1


async def test_attachment_refuses_occupied_and_overlapping_ranges(setup):
    service, wire = setup
    wire.members = [_member(21)]
    args = {"network_id": NETWORK_ID, "server_id": SERVER_ID}
    with pytest.raises(ValueError, match="already assigned"):
        await service.prepare_network_action("attach", ip="10.56.1.2", **args)
    with pytest.raises(ValueError, match="reserved"):
        await service.prepare_network_action("attach", ip="10.56.1.255", **args)
    wire.server_networks = [500]
    wire.second_range = "10.56.0.0/24"
    with pytest.raises(ValueError, match="overlaps"):
        await service.prepare_network_action("attach", **args)
    assert not wire.writes


@pytest.mark.parametrize("matching", [True, False])
async def test_automatic_attach_checks_selected_subnet_on_the_wire_and_readback(setup, matching):
    service, wire = setup
    chosen_subnet = "10.56.2.0/24"
    wire.network["subnets"].append(_subnet(chosen_subnet, "cloud"))
    args = {"network_id": NETWORK_ID, "server_id": SERVER_ID, "ip_range": chosen_subnet}
    receipt = await _apply(service, "attach", **args)
    assert receipt["status"] == "pending"
    assert wire.writes == [(
        "POST", f"/v1/servers/{SERVER_ID}/actions/attach_to_network",
        {"network": NETWORK_ID, "ip_range": chosen_subnet},
    )]
    wire.action_status = "success"
    wire.members = [
        {**_member(ip="10.56.2.2"), "subnet": chosen_subnet} if matching else _member(),
    ]
    checked = await service.get_network_action_status(receipt)
    assert checked["status"] == ("success" if matching else "failed")
    assert len(wire.writes) == 1


async def test_attach_rejects_incompatible_subnet_selection_before_write(setup):
    service, wire = setup
    foreign_zone = {**_subnet("10.56.2.0/24", "cloud"), "network_zone": "us-east"}
    wire.network["subnets"].append(foreign_zone)
    args = {"network_id": NETWORK_ID, "server_id": SERVER_ID}
    with pytest.raises(ValueError, match="or enter a private IP"):
        await service.prepare_network_action("attach", ip="10.56.1.2", ip_range=SUBNET, **args)
    with pytest.raises(ValueError, match="server's network zone"):
        await service.prepare_network_action("attach", ip_range=foreign_zone["ip_range"], **args)
    assert not wire.writes


async def test_accepted_attach_reports_member_failure_without_repeating_write(setup):
    service, wire = setup
    args = {"network_id": NETWORK_ID, "server_id": SERVER_ID, "ip": "10.56.1.2"}
    receipt = await _apply(service, "attach", **args)
    wire.action_status = "success"
    wire.members = [_member(ip="10.56.1.3")]
    assert (await service.get_network_action_status(receipt))["status"] == "pending"
    wire.members[0]["status"] = "error"
    checked = await service.get_network_action_status(receipt)
    assert checked["status"] == "failed"
    assert checked["member"]["status"] == "error"
    assert len(wire.writes) == 1


async def test_detach_refuses_an_action_for_another_network(setup):
    service, wire = setup
    wire.members = [_member()]
    receipt = await _apply(service, "detach", network_id=NETWORK_ID, server_id=SERVER_ID)
    wire.action_network = 500
    with pytest.raises(ValueError, match="does not belong"):
        await service.get_network_action_status(receipt)
    wire.action_network = NETWORK_ID
    wire.action_status = "success"
    assert (await service.get_network_action_status(receipt))["status"] == "pending"
    wire.members = []
    assert (await service.get_network_action_status(receipt))["status"] == "success"
    assert wire.writes == [(
        "POST", f"/v1/servers/{SERVER_ID}/actions/detach_from_network", {"network": NETWORK_ID},
    )]


async def test_detach_reports_provider_membership_error_as_failed(setup):
    service, wire = setup
    wire.members = [_member()]
    receipt = await _apply(service, "detach", network_id=NETWORK_ID, server_id=SERVER_ID)
    wire.action_status = "success"
    wire.members[0]["status"] = "error"
    checked = await service.get_network_action_status(receipt)
    assert checked["status"] == "failed"
    assert checked["member"]["status"] == "error"
    assert len(wire.writes) == 1


@pytest.mark.parametrize("write_status", [None, 307, 503])
async def test_unknown_creation_never_repeats_or_claims_matching_network(setup, write_status):
    service, wire = setup
    wire.drop_write = write_status is None
    wire.write_status = write_status
    receipt = await _apply(service, "create", name="app-network", ip_range=RANGE)
    assert receipt["status"] == "unknown"
    wire.created = wire.network
    checked = await service.get_network_action_status(receipt)
    assert checked["status"] == "unknown"
    assert checked["observed_network_id"] == NETWORK_ID
    assert len(wire.writes) == 1


async def test_rate_limit_is_rejected_without_an_sdk_retry(setup):
    service, wire = setup
    wire.rejection = "rate_limit_exceeded"
    wire.write_status = 429
    receipt = await _apply(service, "create", name="app-network", ip_range=RANGE)
    assert receipt["status"] == "failed"
    assert len(wire.writes) == 1


@pytest.mark.parametrize("code, status, result", [
    ("token_readonly", 403, "failed"), ("resource_in_use", 422, "failed"),
    ("resource_in_use", 503, "unknown"),
])
async def test_definite_rejections_require_authoritative_http_status(setup, code, status, result):
    service, wire = setup
    wire.rejection = code
    wire.write_status = status
    receipt = await _apply(service, "delete_subnet", network_id=NETWORK_ID, ip_range=SUBNET)
    assert receipt["status"] == result
    assert len(wire.writes) == 1
    if result == "failed":
        assert code in receipt["error"]
        assert await service.get_network_action_status(receipt) == receipt


async def test_review_fingerprint_pins_credential_and_endpoint(setup, monkeypatch, tmp_path):
    service, _ = setup
    preview = await service.prepare_network_action("delete", network_id=NETWORK_ID)
    signature = service.network_review_fingerprint(preview)
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", "http://127.0.0.1:9010/v1")
    assert service.network_review_fingerprint(preview) == signature
    same_credential = HetznerService(HetznerConfig(
        api_token="fixture-secondary", cache_path=str(tmp_path / "same.json"),
    ))
    assert same_credential.network_review_fingerprint(preview) != signature
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", "http://127.0.0.1:9090/v1")
    other_credential = HetznerService(HetznerConfig(
        api_token="fixture-other", cache_path=str(tmp_path / "other.json"),
    ))
    assert other_credential.network_review_fingerprint(preview) != signature


async def test_accepted_mutation_survives_follow_up_read_failure(setup):
    service, wire = setup
    wire.fail_read_after_write = True
    receipt = await _apply(service, "attach", network_id=NETWORK_ID, server_id=SERVER_ID)
    assert receipt["status"] == "pending"
    assert receipt["action_id"] == ACTION_ID
    assert "receipt" in receipt["error"]
    assert len(wire.writes) == 1


async def test_network_audit_contains_only_resource_ids_and_disposition(setup, tmp_path):
    service, wire = setup
    create = await _apply(service, "create", name="audit-name-sentinel", ip_range=RANGE)
    wire.members = [_member()]
    wire.rejection = "audit-provider-error-sentinel"
    wire.write_status = 422
    route = await _apply(
        service, "add_route", network_id=NETWORK_ID, destination="192.168.50.0/24",
        gateway=wire.members[0]["ip"],
    )
    assert route["status"] == "failed"
    raw = (tmp_path / "audit.jsonl").read_text()
    for private_value in (
        "audit-name-sentinel", "audit-provider-error-sentinel", RANGE,
        "192.168.50.0/24", wire.members[0]["ip"], create["verification"], route["verification"],
    ):
        assert private_value not in raw
    rows = [json.loads(line) for line in raw.splitlines()]
    assert len(rows) == 4
    assert set(rows[-1]) == {
        "timestamp", "action", "target", "success", "status", "network_id",
        "server_id", "action_id", "account",
    }
    assert [row["target"] for row in rows] == ["", str(NETWORK_ID), str(NETWORK_ID), str(NETWORK_ID)]
    assert [row["status"] for row in rows] == ["submitting", "success", "submitting", "failed"]
