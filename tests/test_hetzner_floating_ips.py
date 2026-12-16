"""Floating IP capabilities are decided from the original reply and live project reads."""
from __future__ import annotations

import asyncio
import json
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from threading import Event
from typing import Any

import pytest

from servonaut.config import manager
from servonaut.config.schema import HetznerConfig
from servonaut.mcp.tool_schemas import chat_tool_names, mcp_tool_list
from servonaut.services.hetzner_floating_ip_actions import initial_receipt
from servonaut.services.hetzner_floating_ip_api import FLOATING_IP_MARKER, FloatingIPConnection, FloatingIPRequestError
from servonaut.services.hetzner_floating_ip_receipts import FloatingIPReceipts
from servonaut.services.hetzner_floating_ips import FloatingIPReviewChanged
from servonaut.services.hetzner_service import HetznerService
from servonaut.utils.hetzner_floating_ip_actions import floating_ip_receipt, floating_ip_review

_LOCATION = {"id": 1, "name": "fsn1", "network_zone": "eu-central"}
_ALLOCATE = {"name": "route-1", "family": "ipv6", "home_location": "fsn1"}
_TRANSFER = {"floating_ip_id": 20, "server_id": 31}


def _ip(ip_id: int = 20, **fields: Any) -> dict:
    return {
        "id": ip_id, "name": "failover", "type": "ipv6", "ip": "2001:db8:123::/64",
        "home_location": _LOCATION, "server": 30, "blocked": False,
        "protection": {"delete": False}, "labels": {},
        **fields,
    }


def _server(server_id: int) -> dict:
    return {
        "id": server_id, "name": f"web-{server_id}", "location": _LOCATION,
        "public_net": {"ipv4": None, "ipv6": {"id": server_id + 100, "ip": "2001:db8:124::/64"}},
    }


def _action(action_id: int, command: str, status: str, ip_id: int = 20) -> dict:
    return {"id": action_id, "command": command, "status": status,
            "resources": [{"type": "floating_ip", "id": ip_id}]}


class FakeCloud:
    def __init__(self, scope: str = "test-primary") -> None:
        self.scope = scope
        self.token = f"fixture-{scope}"
        self.origin = "https://floating-ip-fixture.invalid:443/v1"
        self.is_ambient = False
        self.addresses = {20: _ip()}
        self.servers = {server_id: deepcopy(_server(server_id)) for server_id in (30, 31)}
        self.actions: dict[int, dict] = {}
        self.calls: list[tuple[str, str, dict]] = []
        self.lost_allocate = False
        self.allocate_action_only = False
        self.unassign_status = "success"
        self.reject_assign = False
        self.jump_page = False
        self.pricing_unavailable = False
        self.pricing = {"currency": "EUR", "floating_ips": [{"type": "ipv6", "prices": [
            {"location": "fsn1", "price_monthly": {"net": "1.00", "gross": "1.19"}},
        ]}]}

    @property
    def writes(self) -> list[tuple[str, str, dict]]:
        return [call for call in self.calls if call[0] != "GET"]

    def request(self, method: str, path: str, **arguments: Any) -> dict:
        self.calls.append((method, path, arguments))
        if method == "GET":
            return deepcopy(self._read(path, arguments.get("params", {})))
        data = arguments.get("json", {})
        if path == "/floating_ips":
            address = _ip(21, name=data["name"], type=data["type"], labels=data["labels"], server=None)
            self.addresses[21] = address
            if self.lost_allocate:
                raise FloatingIPRequestError(None)
            if self.allocate_action_only:
                self.actions[93] = _action(93, "create_floating_ip", "running", 21)
                return {"action": {"id": 93}}
            return {"floating_ip": address, "action": None}
        if method == "DELETE":
            del self.addresses[int(path.rsplit("/", 1)[-1])]
            return {}
        if path.endswith("/unassign"):
            if self.unassign_status == "success":
                self.addresses[20]["server"] = None
            self.actions[90] = _action(90, "unassign_floating_ip", self.unassign_status)
            return {"action": deepcopy(self.actions[90])}
        if path.endswith("/assign"):
            if self.reject_assign:
                raise FloatingIPRequestError(422)
            self.addresses[20]["server"] = data["server"]
            return {"action": _action(91, "assign_floating_ip", "success")}
        if path.endswith("/change_protection"):
            self.addresses[20]["protection"]["delete"] = data["delete"]
            return {"action": _action(92, "change_protection", "success")}
        raise AssertionError(path)

    def _read(self, path: str, params: dict) -> dict:
        if path in {"/floating_ips", "/locations", "/servers"}:
            key = path[1:]
            listings = {"floating_ips": list(self.addresses.values()), "locations": [_LOCATION],
                        "servers": list(self.servers.values())}
            rows = listings[key]
            if "name" in params:
                rows = [row for row in rows if row["name"] == params["name"]]
            if "label_selector" in params:
                label, value = params["label_selector"].split("=", 1)
                rows = [row for row in rows if row.get("labels", {}).get(label) == value]
            page = params.get("page", 1)
            next_page = 3 if self.jump_page and path == "/floating_ips" else None
            return {key: rows, "meta": {"pagination": {"page": page, "next_page": next_page}}}
        if path == "/pricing":
            if self.pricing_unavailable:
                raise FloatingIPRequestError(503)
            return {"pricing": self.pricing}
        if path.endswith("/actions"):
            target = None if path == "/floating_ips/actions" else int(path.split("/")[2])
            actions = [
                row for row in self.actions.values() if row["status"] == params["status"]
                and (target is None or {"type": "floating_ip", "id": target} in row["resources"])
            ]
            return {"actions": actions, "meta": {"pagination": {"page": params["page"], "next_page": None}}}
        target = int(path.rsplit("/", 1)[-1])
        if path.startswith("/servers/"):
            return {"server": self.servers[target]}
        if "/actions/" in path:
            return {"action": self.actions[target]}
        if target not in self.addresses:
            raise FloatingIPRequestError(404, code="not_found")
        return {"floating_ip": self.addresses[target]}


def _service(monkeypatch: pytest.MonkeyPatch, fake: FakeCloud, label: str = "staging") -> HetznerService:
    service = HetznerService(HetznerConfig(label=label))
    monkeypatch.setattr(service, "_floating_ip_connection", lambda: fake)
    monkeypatch.setattr(service, "_audit", lambda *args, **kwargs: None)
    return service


@pytest.fixture
def cloud(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[HetznerService, FakeCloud]:
    monkeypatch.setattr(manager, "CONFIG_DIR", tmp_path / "config")
    fake = FakeCloud()
    return _service(monkeypatch, fake), fake


def _submit(service: HetznerService, operation: str, args: dict) -> dict:
    review = asyncio.run(service.prepare_floating_ip_action(operation, **args))
    return asyncio.run(service.apply_floating_ip_action(operation, expected=review, **args))


def test_lost_assignment_reconciles_only_exact_current_address(cloud, monkeypatch):
    service, fake = cloud
    fake.addresses[20]["server"] = None
    request = fake.request

    def lose_reply(method, path, **arguments):
        result = request(method, path, **arguments)
        if method == "POST":
            fake.addresses[20]["ip"] = "2001:db8:555::/64"
            raise FloatingIPRequestError(502)
        return result

    monkeypatch.setattr(fake, "request", lose_reply)
    receipt = _submit(service, "assign", _TRANSFER)
    assert receipt["status"] == "unknown"
    assert receipt["accepted"] is None
    fake.addresses[20]["ip"] = _ip()["ip"]
    checked = asyncio.run(service.get_floating_ip_action_status("assign", 20, marker=receipt["marker"]))
    assert checked["status"] == "reconciled"
    assert checked["resolution"] == "provider_state"
    assert checked["accepted"] is None
    assert checked["provider_http_status"] == 502
    assert checked["actions"] == []
    assert checked["current_server_id"] == 31
    assert len(fake.writes) == 1
    assert asyncio.run(service.prepare_floating_ip_action("unassign", floating_ip_id=20))["before"]["server_id"] == 31


def test_local_acknowledgement_requires_live_original_ip_after_rotation(cloud, monkeypatch, tmp_path):
    service, fake = cloud
    project_id = "a" * 32
    service._config.recovery_project_id = project_id
    fake.addresses[20]["server"] = None
    original = fake.request

    def refuse_assignment(method, path, **arguments):
        if method == "POST":
            fake.calls.append((method, path, arguments))
            raise FloatingIPRequestError(502)
        return original(method, path, **arguments)

    monkeypatch.setattr(fake, "request", refuse_assignment)
    receipt = _submit(service, "assign", _TRANSFER)
    rotated = FakeCloud("rotated")
    rotated.addresses[20]["ip"] = "2001:db8:999::/64"
    changed = _service(monkeypatch, rotated)
    changed._config.recovery_project_id = project_id
    changed._config.audit_path = str(tmp_path / "records" / "audit.jsonl")
    marker = receipt["marker"]
    with pytest.raises(ValueError, match="No matching"):
        asyncio.run(changed.prepare_floating_ip_acknowledgement("assign", 20, marker))
    assert asyncio.run(changed.list_pending_floating_ip_actions()) == []
    rotated.addresses = deepcopy(fake.addresses)
    assert asyncio.run(changed.list_pending_floating_ip_actions()) == [receipt]
    assert asyncio.run(changed.get_floating_ip_action_status("assign", 20, marker=marker)) == receipt
    review = asyncio.run(changed.prepare_floating_ip_acknowledgement("assign", 20, marker))
    assert review["proof_mode"] == "verified_resource"
    assert review["overview"]["Current Floating IP"]["server_id"] is None
    with pytest.raises(ValueError, match="did not match"):
        asyncio.run(changed.acknowledge_floating_ip_action(review, "incorrect", surface="cli"))
    with pytest.raises(ValueError, match="may still be unresolved"):
        asyncio.run(changed.prepare_floating_ip_action("assign", **_TRANSFER))
    result = asyncio.run(changed.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="cli"))
    assert result["status"] == "unknown"
    assert result["operator_disposition"]["fence_active"] is False
    with pytest.raises(ValueError, match="No matching"):
        asyncio.run(changed.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="cli"))
    saved = asyncio.run(service.get_floating_ip_action_status("assign", 20, marker=marker))
    assert {key: value for key, value in saved.items() if key != "operator_disposition"} == receipt
    assert asyncio.run(changed.prepare_floating_ip_action("assign", **_TRANSFER))["marker"] != marker
    refused, event, replay = map(json.loads, Path(changed._config.audit_path).read_text().splitlines())
    assert refused["action"] == replay["action"] == "hetzner_acknowledgement_refused"
    assert set(refused) == {"action", "timestamp", "family", "operation", "surface", "success"}
    assert refused["family"] == "floating-ips" and refused["operation"] == "assign"
    assert refused["surface"] == "cli" and refused["success"] is False
    assert event["marker"] == marker and event["provider_accepted"] is None
    assert event["action"] == "hetzner_acknowledgement_requested"
    assert len(fake.writes) == 1 and not rotated.writes


def test_unknown_allocation_can_be_acknowledged_after_complete_original_search(cloud, monkeypatch, tmp_path):
    service, fake = cloud
    service._config.recovery_project_id = "a" * 32
    service._config.audit_path = str(tmp_path / "audit.jsonl")
    request = fake.request

    def missing_reply(method: str, path: str, **kwargs: Any) -> dict:
        if method == "POST":
            fake.calls.append((method, path, kwargs))
            raise FloatingIPRequestError(503)
        return request(method, path, **kwargs)

    monkeypatch.setattr(fake, "request", missing_reply)
    renamed_request = {**_ALLOCATE, "name": "route-2"}
    original_preview = asyncio.run(service.prepare_floating_ip_action("allocate", **_ALLOCATE))
    fake.pricing_unavailable = True
    stale = asyncio.run(service.prepare_floating_ip_action("allocate", **renamed_request))
    assert stale["pricing"]["monthly_gross"] is None
    fake.pricing_unavailable = False
    receipt = asyncio.run(service.apply_floating_ip_action("allocate", expected=original_preview, **_ALLOCATE))
    marker = receipt["marker"]
    assert receipt["status"] == "unknown" and receipt["floating_ip_id"] is None
    rotated_cloud = FakeCloud("rotated")
    rotated = _service(monkeypatch, rotated_cloud)
    rotated._config.recovery_project_id = service._config.recovery_project_id
    with pytest.raises(ValueError, match="No matching") as error:
        asyncio.run(rotated.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
    assert marker not in str(error.value)
    assert asyncio.run(rotated.list_pending_floating_ip_actions()) == []
    for connection in (service, rotated):
        with pytest.raises(ValueError, match="allocation may still be unresolved") as refusal:
            asyncio.run(connection.prepare_floating_ip_action("allocate", **renamed_request))
        assert marker not in str(refusal.value) and _ALLOCATE["name"] not in str(refusal.value)
    fake.pricing_unavailable = True
    with pytest.raises(ValueError, match="allocation may still be unresolved"):
        asyncio.run(service.apply_floating_ip_action("allocate", expected=stale, **renamed_request))
    fake.pricing_unavailable = False
    fake.jump_page = True
    with pytest.raises(ValueError, match="could not be verified"):
        asyncio.run(service.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
    fake.jump_page = False
    fake.actions[95] = _action(95, "create_floating_ip", "running", ip_id=23)
    with pytest.raises(ValueError, match="still running"):
        asyncio.run(service.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
    fake.actions[95]["status"] = "error"
    review = asyncio.run(service.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
    assert "second charge" in review["overview"]["Billing impact"]
    fake.actions[95]["status"] = "running"
    with pytest.raises(ValueError, match="still running"):
        asyncio.run(service.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="cli"))
    assert asyncio.run(service.list_pending_floating_ip_actions()) == [receipt]
    fake.actions[95]["status"] = "error"
    result = asyncio.run(service.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="cli"))
    assert result["status"] == "unknown" and result["operator_disposition"]["provider_ids"] == []
    checked = asyncio.run(service.get_floating_ip_action_status("allocate", _ALLOCATE["name"], marker=marker))
    assert checked.pop("operator_disposition") == result["operator_disposition"]
    assert checked == receipt and len(fake.writes) == 1
    fake.pricing_unavailable = True
    with pytest.raises(ValueError, match="expired"):
        asyncio.run(service.apply_floating_ip_action("allocate", expected=stale, **renamed_request))
    with pytest.raises(ValueError, match="current monthly price"):
        asyncio.run(service.prepare_floating_ip_action("allocate", **renamed_request))
    fake.pricing_unavailable = False
    new_name_review = asyncio.run(service.prepare_floating_ip_action("allocate", **renamed_request))
    assert new_name_review["earlier_allocation_uncertain"]
    fake.pricing_unavailable = True
    with pytest.raises(FloatingIPReviewChanged, match="current monthly price"):
        asyncio.run(service.apply_floating_ip_action("allocate", expected=new_name_review, **renamed_request))
    fake.pricing_unavailable = False
    fake.actions[95]["status"] = "running"
    with pytest.raises(ValueError, match="still running"):
        asyncio.run(service.prepare_floating_ip_action("allocate", **_ALLOCATE))
    fake.actions[95]["status"] = "error"
    next_review = asyncio.run(service.prepare_floating_ip_action("allocate", **_ALLOCATE))
    assert next_review["earlier_allocation_uncertain"] and next_review["pricing"]
    fake.actions[95]["status"] = "running"
    with pytest.raises(FloatingIPReviewChanged, match="still running"):
        asyncio.run(service.apply_floating_ip_action("allocate", expected=next_review, **_ALLOCATE))
    rotated_cloud.actions = deepcopy(fake.actions)
    with pytest.raises(ValueError, match="still running"):
        asyncio.run(rotated.prepare_floating_ip_action("allocate", **renamed_request))
    rotated_cloud.actions[95]["status"] = "error"
    rotated_cloud.pricing_unavailable = True
    with pytest.raises(ValueError, match="current monthly price"):
        asyncio.run(rotated.prepare_floating_ip_action("allocate", **renamed_request))
    rotated_cloud.pricing_unavailable = False
    rotated_review = asyncio.run(rotated.prepare_floating_ip_action("allocate", **renamed_request))
    assert "earlier_allocation_uncertain" not in rotated_review
    exposed_review = json.dumps(floating_ip_review("staging", rotated_review))
    assert "second address can add a recurring charge" in exposed_review
    assert marker not in exposed_review and _ALLOCATE["name"] not in exposed_review
    rotated_cloud.pricing_unavailable = True
    with pytest.raises(FloatingIPReviewChanged, match="current monthly price"):
        asyncio.run(rotated.apply_floating_ip_action("allocate", expected=rotated_review, **renamed_request))
    assert len(fake.writes) == 1 and not rotated_cloud.writes

    foreign_cloud = FakeCloud("unrelated")
    foreign_cloud.pricing_unavailable = True
    foreign = _service(monkeypatch, foreign_cloud, "unrelated")
    foreign._config.recovery_project_id = "b" * 32
    foreign_review = asyncio.run(foreign.prepare_floating_ip_action("allocate", **renamed_request))
    assert foreign_review["pricing"]["monthly_gross"] is None
    assert "earlier_allocation_uncertain" not in foreign_review

    rotated_cloud.pricing_unavailable = False
    repeated = asyncio.run(rotated.apply_floating_ip_action("allocate", expected=rotated_review, **renamed_request))
    assert repeated["status"] == "success"
    assert len(fake.writes) == len(rotated_cloud.writes) == 1


@pytest.mark.parametrize(("problem", "value"), [
    pytest.param("family", "1.19", id="duplicate-family"),
    pytest.param("family", "99.99", id="conflicting-family"),
    pytest.param("region", "1.19", id="duplicate-region"),
    pytest.param("region", "99.99", id="conflicting-region"),
    pytest.param("currency", " ", id="blank-currency"),
    pytest.param("currency", "eur", id="lowercase-currency"),
    pytest.param("currency", "EURO", id="long-currency"),
    pytest.param("gross", "not-a-price", id="malformed-amount"),
    pytest.param("gross", "NaN", id="not-a-number"),
    pytest.param("gross", "Infinity", id="nonfinite-amount"),
    pytest.param("gross", "-1.19", id="negative-amount"),
    pytest.param("net", None, id="missing-net-amount"),
])
def test_invalid_regional_quote_blocks_paid_repeat_but_allows_initial_allocation(cloud, tmp_path, problem, value):
    service, fake = cloud
    service._config.audit_path = str(tmp_path / "audit.jsonl")
    valid = fake.pricing
    invalid = deepcopy(valid)
    family = invalid["floating_ips"][0]
    rate = family["prices"][0]
    if problem == "family":
        duplicate = deepcopy(family)
        duplicate["prices"][0]["price_monthly"]["gross"] = value
        invalid["floating_ips"].append(duplicate)
    elif problem == "region":
        duplicate = deepcopy(rate)
        duplicate["price_monthly"]["gross"] = value
        family["prices"].append(duplicate)
    elif problem == "currency":
        invalid["currency"] = value
    else:
        rate["price_monthly"][problem] = value

    fake.pricing = invalid
    fake.lost_allocate = True
    receipt = _submit(service, "allocate", _ALLOCATE)
    assert receipt["status"] == "unknown" and len(fake.writes) == 1
    acknowledgement = asyncio.run(service.prepare_floating_ip_acknowledgement(
        "allocate", _ALLOCATE["name"], receipt["marker"],
    ))
    assert acknowledgement["overview"]["Original billing estimate"]["monthly_gross"] is None
    result = asyncio.run(service.acknowledge_floating_ip_action(
        acknowledgement, acknowledgement["confirmation_target"], surface="cli",
    ))
    assert result["status"] == "unknown"

    new_args = {**_ALLOCATE, "name": "second-address"}
    with pytest.raises(ValueError, match="current monthly price"):
        asyncio.run(service.prepare_floating_ip_action("allocate", **new_args))
    fake.pricing = valid
    repeat = asyncio.run(service.prepare_floating_ip_action("allocate", **new_args))
    assert repeat["pricing"]["monthly_gross"] == "1.19" and repeat["pricing"]["currency"] == "EUR"
    fake.pricing = invalid
    with pytest.raises(FloatingIPReviewChanged, match="current monthly price"):
        asyncio.run(service.apply_floating_ip_action("allocate", expected=repeat, **new_args))
    assert len(fake.writes) == 1

    fake.pricing = valid
    fake.lost_allocate = False
    repeated = asyncio.run(service.apply_floating_ip_action("allocate", expected=repeat, **new_args))
    assert repeated["status"] == "success" and len(fake.writes) == 2


def test_allocation_claim_rejects_a_cross_name_disposition_after_preflight(cloud, monkeypatch, tmp_path):
    service, fake = cloud
    service._config.audit_path = str(tmp_path / "audit.jsonl")
    new_args = {**_ALLOCATE, "name": "other-allocation"}
    staged = asyncio.run(service.prepare_floating_ip_action("allocate", **new_args))
    fake.lost_allocate = True
    receipt = _submit(service, "allocate", _ALLOCATE)
    marker = receipt["marker"]
    acknowledgement = asyncio.run(service.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
    send = service._send_floating_ip_action

    def acknowledge_before_claim(api, journal, row, saved):
        result = service._floating_ip_acknowledgement(
            "allocate", _ALLOCATE["name"], marker, expected=acknowledgement,
            confirmation=acknowledgement["confirmation_target"], surface="cli",
        )
        assert result["operator_disposition"]["fence_active"] is False
        return send(api, journal, row, saved)

    monkeypatch.setattr(service, "_send_floating_ip_action", acknowledge_before_claim)
    with pytest.raises(ValueError, match="expired"):
        asyncio.run(service.apply_floating_ip_action("allocate", expected=staged, **new_args))
    assert len(fake.writes) == 1
    row = service._floating_ip_journal(fake).read("allocate", new_args["name"], staged["marker"])
    assert row["receipt"] is None


@pytest.mark.parametrize("rotated", [False, True], ids=["same-token", "rotated-token"])
def test_concurrent_differently_named_allocations_share_the_project_fence(cloud, monkeypatch, rotated):
    service, fake = cloud
    service._config.recovery_project_id = "a" * 32
    other = _service(monkeypatch, FakeCloud("rotated"), label="renamed") if rotated else service
    other._config.recovery_project_id = service._config.recovery_project_id
    original = fake.request
    entered, finish = Event(), Event()
    other_args = {**_ALLOCATE, "name": "other-address"}

    def hold_first_post(method: str, path: str, **options: Any) -> dict:
        if method == "POST" and options["json"]["name"] == _ALLOCATE["name"]:
            entered.set()
            assert finish.wait(5), "Test did not release the first allocation"
        return original(method, path, **options)

    monkeypatch.setattr(fake, "request", hold_first_post)

    async def scenario() -> None:
        first = await service.prepare_floating_ip_action("allocate", **_ALLOCATE)
        second = await other.prepare_floating_ip_action("allocate", **other_args)
        in_flight = asyncio.create_task(service.apply_floating_ip_action("allocate", expected=first, **_ALLOCATE))
        try:
            assert await asyncio.to_thread(entered.wait, 5)
            with pytest.raises(ValueError, match="allocation may still be unresolved") as claimed:
                await other.apply_floating_ip_action("allocate", expected=second, **other_args)
            with pytest.raises(ValueError, match="allocation may still be unresolved") as preview:
                await other.prepare_floating_ip_action("allocate", **other_args)
            assert str(claimed.value) == str(preview.value)
            assert first["marker"] not in str(claimed.value) and _ALLOCATE["name"] not in str(claimed.value)
            row = other._floating_ip_journal(other._floating_ip_connection()).read(
                "allocate", other_args["name"], second["marker"],
            )
            assert row["receipt"] is None
        finally:
            finish.set()
            result = await in_flight
        assert result["status"] == "success"
        assert len(fake.writes) == 1
        fresh = await other.prepare_floating_ip_action("allocate", **other_args)
        assert (await other.apply_floating_ip_action("allocate", expected=fresh, **other_args))["status"] == "success"

    asyncio.run(scenario())


@pytest.mark.parametrize("status", [None, 422], ids=["not-sent", "definite-rejection"])
def test_definitely_failed_allocation_allows_a_new_name(cloud, monkeypatch, status):
    service, fake = cloud
    original = fake.request

    def refuse_original(method: str, path: str, **options: Any) -> dict:
        if method == "POST" and options["json"]["name"] == _ALLOCATE["name"]:
            raise FloatingIPRequestError(status, request_not_sent=status is None)
        return original(method, path, **options)

    monkeypatch.setattr(fake, "request", refuse_original)
    receipt = _submit(service, "allocate", _ALLOCATE)
    assert receipt["status"] == "failed" and receipt["accepted"] is False
    assert asyncio.run(service.list_pending_floating_ip_actions()) == []
    assert _submit(service, "allocate", {**_ALLOCATE, "name": "another-address"})["status"] == "success"


def test_unverified_configured_project_cannot_issue_or_claim_an_allocation(cloud):
    service, fake = cloud
    service._config.enabled = True
    service._config.recovery_project_id = "a" * 32
    prior = asyncio.run(service.prepare_floating_ip_action("allocate", **_ALLOCATE))
    service._config.recovery_project_id = None
    with pytest.raises(ValueError, match="project identity could not be verified"):
        asyncio.run(service.prepare_floating_ip_action("allocate", **{**_ALLOCATE, "name": "other-address"}))
    with pytest.raises(ValueError, match="project identity could not be verified"):
        asyncio.run(service.apply_floating_ip_action("allocate", expected=prior, **_ALLOCATE))
    assert not fake.writes
    service._config.recovery_project_id = "a" * 32
    assert _submit(service, "allocate", _ALLOCATE)["status"] == "success"


def test_ambient_connection_without_project_identity_uses_the_credential_fence(cloud):
    service, fake = cloud
    service._config.recovery_project_id = None
    fake.lost_allocate = True
    receipt = _submit(service, "allocate", _ALLOCATE)
    assert receipt["status"] == "unknown"
    with pytest.raises(ValueError, match="allocation may still be unresolved"):
        asyncio.run(service.prepare_floating_ip_action("allocate", **{**_ALLOCATE, "name": "other-address"}))
    assert len(fake.writes) == 1


def test_ambient_credentials_do_not_share_the_project_anchor_for_holds_or_debt(tmp_path, monkeypatch):
    config_path = tmp_path / "config.json"
    first_project = FakeCloud("ambient-first")
    other = FakeCloud("ambient-second")
    wire = {state.token: state for state in (first_project, other)}
    monkeypatch.setattr(manager, "CONFIG_DIR", tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HCLOUD_TOKEN", first_project.token)

    def fake_request(connection: FloatingIPConnection, method: str, path: str, **options: Any) -> dict:
        return wire[connection.token].request(method, path, **options)

    monkeypatch.setattr(FloatingIPConnection, "request", fake_request)
    first_config = manager.ConfigManager(config_path=config_path).get().hetzner
    assert first_config.recovery_scope_id and not first_config.api_token and not first_config.enabled
    first_config.audit_path = str(tmp_path / "audit.jsonl")
    first = HetznerService(first_config)
    first_project.lost_allocate = True
    receipt = _submit(first, "allocate", _ALLOCATE)
    assert receipt["status"] == "unknown"
    marker = receipt["marker"]
    other_args = {**_ALLOCATE, "name": "other-address"}
    with pytest.raises(ValueError, match="allocation may still be unresolved"):
        asyncio.run(first.prepare_floating_ip_action("allocate", **other_args))

    monkeypatch.setenv("HCLOUD_TOKEN", other.token)
    second_config = manager.ConfigManager(config_path=config_path).get().hetzner
    assert second_config.recovery_scope_id == first_config.recovery_scope_id
    second = HetznerService(replace(second_config, enabled=True))
    other.pricing_unavailable = True
    independent = asyncio.run(second.prepare_floating_ip_action("allocate", **other_args))
    assert independent["pricing"]["monthly_gross"] is None
    assert "earlier_allocation_uncertain" not in independent and not config_path.exists()
    assert asyncio.run(second.list_pending_floating_ip_actions()) == []

    monkeypatch.setenv("HCLOUD_TOKEN", first_project.token)
    review = asyncio.run(first.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
    acknowledged = asyncio.run(first.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="cli"))
    assert acknowledged["status"] == "unknown"
    assert len(first_project.writes) == 1

    monkeypatch.setenv("HCLOUD_TOKEN", other.token)
    new_preview = asyncio.run(second.prepare_floating_ip_action("allocate", **other_args))
    assert new_preview["pricing"]["monthly_gross"] is None
    assert "earlier_allocation_uncertain" not in new_preview
    assert marker not in json.dumps(new_preview)
    assert asyncio.run(second.apply_floating_ip_action("allocate", expected=independent, **other_args))["status"] == "success"


def test_old_overlapping_allocation_receipts_must_both_settle_before_a_fresh_preview(cloud, tmp_path):
    service, fake = cloud
    service._config.audit_path = str(tmp_path / "audit.jsonl")
    second_args = {**_ALLOCATE, "name": "old-second-address"}
    prior = asyncio.run(service.prepare_floating_ip_action("allocate", **second_args))
    fake.lost_allocate = True
    first = _submit(service, "allocate", _ALLOCATE)

    # Reproduce the two claims an older version could leave after both replies were lost.
    second = initial_receipt(prior)
    journal = service._floating_ip_journal(fake)
    with closing(journal._open()) as database, database:
        database.execute(
            "UPDATE requests SET receipt=?, claimed_at=issued_at, unresolved=1, blocks_address=1 WHERE marker=?",
            (json.dumps(second), prior["marker"]),
        )

    def acknowledge(receipt: dict) -> dict:
        review = asyncio.run(service.prepare_floating_ip_acknowledgement(
            "allocate", receipt["target"], receipt["marker"],
        ))
        return asyncio.run(service.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="cli"))

    assert acknowledge(first)["status"] == "unknown"
    fresh_args = {**_ALLOCATE, "name": "new-address"}
    with pytest.raises(ValueError, match="allocation may still be unresolved"):
        asyncio.run(service.prepare_floating_ip_action("allocate", **fresh_args))
    assert acknowledge(second)["status"] == "unknown"
    fresh = asyncio.run(service.prepare_floating_ip_action("allocate", **fresh_args))
    assert fresh["earlier_allocation_uncertain"] and fresh["pricing"]["monthly_gross"] == "1.19"
    assert len(fake.writes) == 1


@pytest.mark.parametrize("changed", ["renamed", "deleted"])
def test_accepted_allocation_can_acknowledge_after_console_changes(cloud, monkeypatch, tmp_path, changed):
    service, fake = cloud
    service._config.recovery_project_id = "a" * 32
    service._config.audit_path = str(tmp_path / "audit.jsonl")
    original = fake.request
    read_error = FloatingIPRequestError(503)

    def intermittent_read(method: str, path: str, **options: Any) -> dict:
        if method == "GET" and path == "/floating_ips/21" and read_error is not None:
            raise read_error
        return original(method, path, **options)

    monkeypatch.setattr(fake, "request", intermittent_read)
    receipt = _submit(service, "allocate", _ALLOCATE)
    marker = receipt["marker"]
    assert (receipt["status"], receipt["floating_ip_id"], receipt["accepted"]) == ("pending", 21, True)
    assert receipt["actions"] == []
    new_args = {**_ALLOCATE, "name": "second-address"}
    with pytest.raises(ValueError, match="allocation may still be unresolved"):
        asyncio.run(service.prepare_floating_ip_action("allocate", **new_args))
    with pytest.raises(ValueError, match="could not be verified"):
        asyncio.run(service.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))

    if changed == "renamed":
        fake.addresses[21].update(name="renamed-address", labels={})
    else:
        del fake.addresses[21]
        read_error = FloatingIPRequestError(404, code="unrelated")
        with pytest.raises(ValueError, match="could not be verified"):
            asyncio.run(service.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
    read_error = None

    other = FakeCloud("rotated")
    other.addresses = deepcopy(fake.addresses)
    rotated = _service(monkeypatch, other)
    rotated._config.recovery_project_id = service._config.recovery_project_id
    with pytest.raises(ValueError, match="No matching") as refused:
        asyncio.run(rotated.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
    assert marker not in str(refused.value) and asyncio.run(rotated.list_pending_floating_ip_actions()) == []

    fake.actions[94] = _action(94, "create_floating_ip", "running", ip_id=21)
    with pytest.raises(ValueError, match="still running"):
        asyncio.run(service.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
    fake.actions[94]["status"] = "success"
    review = asyncio.run(service.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
    assert review["provider_status"] == "pending"
    if changed == "renamed":
        assert review["proof_mode"] == "original_recorded_address"
        assert review["overview"]["Current Floating IP"]["name"] == "renamed-address"
        assert review["confirmation_target"].endswith("/observed-21/renamed-address")
        fake.addresses[21]["name"] = "renamed-again"
        with pytest.raises(ValueError, match="changed or did not match"):
            asyncio.run(service.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="cli"))
        review = asyncio.run(service.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
        assert review["confirmation_target"].endswith("/observed-21/renamed-again")
    else:
        assert review["proof_mode"] == "original_recorded_address_absent"
        assert review["overview"]["Recorded Floating IP ID"] == 21
        assert review["confirmation_target"].endswith("/recorded-21")

    result = asyncio.run(service.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="cli"))
    assert result["status"] == "pending" and result["operator_disposition"]["provider_ids"] == [21]
    saved = asyncio.run(service.get_floating_ip_action_status("allocate", _ALLOCATE["name"], marker=marker))
    assert saved.pop("operator_disposition") == result["operator_disposition"]
    assert saved == receipt and len(fake.writes) == 1
    other.pricing_unavailable = True
    with pytest.raises(ValueError, match="current monthly price"):
        asyncio.run(rotated.prepare_floating_ip_action("allocate", **new_args))


def test_acknowledged_allocation_keeps_the_observed_address_id(cloud, tmp_path):
    service, fake = cloud
    service._config.audit_path = str(tmp_path / "audit.jsonl")
    fake.lost_allocate = True
    receipt = _submit(service, "allocate", _ALLOCATE)
    marker = receipt["marker"]
    assert receipt["status"] == "unknown" and receipt["floating_ip_id"] is None
    review = asyncio.run(service.prepare_floating_ip_acknowledgement("allocate", _ALLOCATE["name"], marker))
    assert review["overview"]["Current Floating IP"]["id"] == 21
    result = asyncio.run(service.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="cli"))
    assert result["status"] == "unknown" and result["operator_disposition"]["provider_ids"] == [21]
    row = service._floating_ip_journal(fake).read("allocate", _ALLOCATE["name"], marker)
    assert row["address_id"] == 21 and json.loads(row["receipt"]) == receipt
    assert len(fake.writes) == 1


def test_acknowledgement_checks_running_actions_without_a_recorded_id(cloud, monkeypatch):
    service, fake = cloud
    request = fake.request

    def lost_reply(method: str, path: str, **kwargs: Any) -> dict:
        if method == "POST":
            raise FloatingIPRequestError(503)
        return request(method, path, **kwargs)

    monkeypatch.setattr(fake, "request", lost_reply)
    receipt = _submit(service, "protect", {"floating_ip_id": 20, "delete": True})
    assert receipt["actions"] == []
    fake.actions[92] = _action(92, "change_protection", "running")
    with pytest.raises(ValueError, match="still running"):
        asyncio.run(service.prepare_floating_ip_acknowledgement("protect", 20, receipt["marker"]))
    fake.actions[92]["status"] = "error"
    review = asyncio.run(service.prepare_floating_ip_acknowledgement("protect", 20, receipt["marker"]))
    assert review["overview"]["Current Floating IP"]["server_id"] == 30
    fake.actions[92]["status"] = "running"
    with pytest.raises(ValueError, match="still running"):
        asyncio.run(service.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="cli"))
    assert asyncio.run(service.list_pending_floating_ip_actions()) == [receipt]


def test_acknowledgement_refuses_running_action_and_live_local_submission(cloud, monkeypatch):
    service, fake = cloud
    fake.unassign_status = "running"
    original = fake.request
    entered, finish = Event(), Event()
    arguments = {"floating_ip_id": 20}

    def hold_submit(method, path, **options):
        if method == "POST":
            entered.set()
            if not finish.wait(timeout=5):
                raise AssertionError("Test did not release the provider submission.")
        return original(method, path, **options)

    monkeypatch.setattr(fake, "request", hold_submit)

    async def scenario():
        preview = await service.prepare_floating_ip_action("unassign", **arguments)
        submit = asyncio.create_task(service.apply_floating_ip_action("unassign", expected=preview, **arguments))
        try:
            assert await asyncio.to_thread(entered.wait, 5)
            with pytest.raises(ValueError, match="still in progress"):
                await service.prepare_floating_ip_acknowledgement("unassign", 20, preview["marker"])
        finally:
            finish.set()
            result = await submit
        assert result["status"] == "pending"
        with pytest.raises(ValueError, match="action once its provider status is confirmed"):
            await service.prepare_floating_ip_acknowledgement("unassign", 20, preview["marker"])

    asyncio.run(scenario())
    assert len(fake.writes) == 1


def test_allocation_uses_original_returned_id_and_replay_can_only_read(cloud: tuple) -> None:
    service, fake = cloud
    review = asyncio.run(service.prepare_floating_ip_action("allocate", **_ALLOCATE))
    assert review["pricing"]["monthly_gross"] == "1.19"
    summary = floating_ip_review("staging", review)
    assert "including while it is unassigned" in summary["billing"]
    assert not fake.writes
    result = asyncio.run(service.apply_floating_ip_action("allocate", expected=review, **_ALLOCATE))
    assert (result["status"], result["floating_ip_id"], result["accepted"]) == ("success", 21, True)
    replay = asyncio.run(service.apply_floating_ip_action("allocate", expected=review, **_ALLOCATE))
    assert replay["floating_ip_id"] == 21
    assert fake.writes == [("POST", "/floating_ips", {"json": {
        "name": "route-1", "type": "ipv6", "home_location": "fsn1",
        "labels": {FLOATING_IP_MARKER: review["marker"]},
    }})]


def test_ambiguous_allocation_fences_retries_without_disclosing_foreign_marker(
    cloud: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, fake = cloud
    fake.lost_allocate = True
    original = _submit(service, "allocate", _ALLOCATE)
    assert (original["status"], original["floating_ip_id"], original["accepted"]) == ("unknown", None, None)
    # A copied marker is intentionally attached to a different name.
    fake.addresses[21]["labels"].clear()
    fake.addresses[21]["name"] = "renamed"
    fake.addresses[22] = _ip(22, name="relabelled", labels={FLOATING_IP_MARKER: original["marker"]})
    observed = asyncio.run(service.get_floating_ip_action_status("allocate", "route-1"))
    assert observed["observed_floating_ip"]["id"] == 22
    assert observed["status"] == "unknown" and observed["floating_ip_id"] is None

    new_connection = FakeCloud("rotated-credentials")
    new_connection.addresses = deepcopy(fake.addresses)
    for label in ("staging", "renamed-project"):
        rebound = _service(monkeypatch, new_connection, label)
        # An ID on an unsaved config object has no verification evidence.
        rebound._config.recovery_project_id = "23df8ebddda84efa84094f0afb1209b2"
        rebound._config._recovery_identity_unverified = True
        with pytest.raises(ValueError, match="may still be unresolved") as exc:
            asyncio.run(rebound.prepare_floating_ip_action("allocate", **_ALLOCATE))
        assert original["marker"] not in str(exc.value)
        with pytest.raises(ValueError, match="No matching"):
            asyncio.run(rebound.get_floating_ip_action_status("allocate", "route-1", marker=original["marker"]))
        assert not asyncio.run(rebound.list_pending_floating_ip_actions())
    assert len(fake.writes) == 1
    assert not new_connection.writes


def test_allocation_can_reconcile_an_action_id_from_the_original_reply(cloud: tuple) -> None:
    service, fake = cloud
    fake.allocate_action_only = True
    pending = _submit(service, "allocate", _ALLOCATE)
    assert pending["status"] == "pending" and pending["accepted"] is True
    assert [row["id"] for row in pending["actions"]] == [93]
    assert pending["floating_ip_id"] == 21
    fake.actions[93]["status"] = "success"
    # The original action number cannot authorize an unrelated resource.
    fake.actions[93]["resources"] = [{"type": "floating_ip", "id": 20}]
    ambiguous = asyncio.run(service.get_floating_ip_action_status("allocate", "route-1"))
    assert ambiguous["status"] == "pending" and ambiguous["floating_ip_id"] == 21
    fake.actions[93]["resources"] = [{"type": "floating_ip", "id": 21}]
    verified = asyncio.run(service.get_floating_ip_action_status("allocate", "route-1"))
    assert verified["status"] == "success" and verified["floating_ip_id"] == 21
    assert len(fake.writes) == 1


@pytest.mark.parametrize(("operation", "arguments", "extra_link"), [
    ("assign", _TRANSFER, {"type": "volume", "id": 31}),
    ("unassign", {"floating_ip_id": 20}, {"type": "image", "id": 20}),
    ("protect", {"floating_ip_id": 20, "delete": True}, {"type": "server", "id": 30}),
    ("allocate", _ALLOCATE, {"type": "server", "id": 31}),
    ("assign", _TRANSFER, {"type": "floating_ip", "id": 20}),
])
def test_original_action_rejects_unreviewed_or_duplicate_resources(
    cloud: tuple, monkeypatch: pytest.MonkeyPatch, operation: str, arguments: dict, extra_link: dict,
) -> None:
    service, fake = cloud
    if operation == "assign":
        fake.addresses[20]["server"] = None
    original = fake.request

    def request(method: str, path: str, **kwargs: Any) -> dict:
        result = original(method, path, **kwargs)
        if method == "POST":
            if operation == "allocate":
                result["action"] = _action(93, "create_floating_ip", "success", 21)
            result["action"]["resources"].append(extra_link)
        return result

    monkeypatch.setattr(fake, "request", request)
    receipt = _submit(service, operation, arguments)
    assert (receipt["status"], receipt["accepted"]) == ("unknown", True)
    checked = asyncio.run(service.get_floating_ip_action_status(operation, receipt["target"], marker=receipt["marker"]))
    assert checked["status"] == "unknown"
    assert len(fake.writes) == 1


def test_unused_review_expiry_does_not_limit_receipt_replay(
    cloud: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, fake = cloud
    now = 123.0
    monkeypatch.setenv("SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS", "12")
    monkeypatch.setattr("servonaut.services.hetzner_floating_ip_receipts.time.time", lambda: now)
    unspent = asyncio.run(service.prepare_floating_ip_action("allocate", **_ALLOCATE))
    fake.lost_allocate = True
    spent_arguments = {**_ALLOCATE, "name": "other-address"}
    spent = asyncio.run(service.prepare_floating_ip_action("allocate", **spent_arguments))
    asyncio.run(service.apply_floating_ip_action("allocate", expected=spent, **spent_arguments))
    now += 12
    with pytest.raises(ValueError, match="expired"):
        asyncio.run(service.apply_floating_ip_action("allocate", expected=unspent, **_ALLOCATE))
    asyncio.run(service.prepare_floating_ip_action("protect", floating_ip_id=20, delete=True))
    with pytest.raises(ValueError, match="No matching"):
        asyncio.run(service.apply_floating_ip_action("allocate", expected=unspent, **_ALLOCATE))
    result = asyncio.run(service.apply_floating_ip_action("allocate", expected=spent, **spent_arguments))
    assert result["status"] == "unknown" and result["floating_ip_id"] is None
    assert len(fake.writes) == 1


def test_distinct_local_slots_cannot_bypass_unresolved_same_name(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(manager, "CONFIG_DIR", tmp_path)
    first = FloatingIPReceipts("credential-one", "project-one")
    second = FloatingIPReceipts("credential-two", "project-two")
    renamed = FloatingIPReceipts("credential-one", "renamed")
    review = first.issue({"operation": "allocate", "target": "route"}, "allocate/route")
    row = first.read("allocate", "route", review["marker"])
    assert first.claim(row, {"status": "unknown"})
    with pytest.raises(ValueError, match="may still be unresolved"):
        second.issue({"operation": "allocate", "target": "route"}, "allocate/route")
    other_review = {"operation": "allocate", "target": "other"}
    with pytest.raises(ValueError, match="allocation may still be unresolved"):
        renamed.issue(other_review, "allocate/other")
    assert second.issue(other_review, "allocate/other")["target"] == "other"


def test_older_review_cannot_submit_after_another_action_finishes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(manager, "CONFIG_DIR", tmp_path)
    journal = FloatingIPReceipts("scope", "slot")
    review = {"operation": "assign", "target": "20"}
    first = journal.issue(review, "address/20")
    second = journal.issue(review, "address/20")
    assert journal.claim(journal.read("assign", "20", first["marker"]), {"status": "unknown"})
    journal.update({**first, "status": "success"})
    with pytest.raises(ValueError, match="Another Floating IP action"):
        journal.claim(journal.read("assign", "20", second["marker"]), {"status": "unknown"})


def test_move_requires_positive_completion_then_fresh_assignment_and_retry(cloud: tuple) -> None:
    service, fake = cloud
    fake.unassign_status = "running"
    review = asyncio.run(service.prepare_floating_ip_action("move", **_TRANSFER))
    assert review["current_server"]["id"] == 30 and review["target_server"]["id"] == 31
    assert "separately confirm" in floating_ip_review("staging", review)["effect"]
    first = asyncio.run(service.apply_floating_ip_action("move", expected=review, **_TRANSFER))
    assert first["status"] == "pending"
    assert [path for _, path, _ in fake.writes] == ["/floating_ips/20/actions/unassign"]

    # State appearing unassigned before the causal action has settled is insufficient.
    fake.addresses[20]["server"] = None
    with pytest.raises(ValueError, match="earlier Floating IP submission"):
        asyncio.run(service.prepare_floating_ip_action("assign", **_TRANSFER))
    fake.actions[90]["status"] = "success"
    partial = asyncio.run(service.get_floating_ip_action_status("move", "20", marker=review["marker"]))
    assert (partial["status"], partial["phase"], partial["current_server_id"]) == ("partial", "unassigned", None)
    assert len(fake.writes) == 1
    assert asyncio.run(service.list_pending_floating_ip_actions()) == [partial]

    fake.reject_assign = True
    failed = _submit(service, "assign", _TRANSFER)
    assert failed["status"] == "failed" and failed["current_server_id"] is None
    assert "fresh assignment" in floating_ip_receipt("staging", failed)["next_step"]
    fake.reject_assign = False
    assigned = _submit(service, "assign", _TRANSFER)
    assert assigned["status"] == "success" and assigned["current_server_id"] == 31
    assert [path for _, path, _ in fake.writes] == [
        "/floating_ips/20/actions/unassign", "/floating_ips/20/actions/assign", "/floating_ips/20/actions/assign",
    ]
    assert not asyncio.run(service.list_pending_floating_ip_actions())


@pytest.mark.parametrize(("operation", "extra"), [
    ("release", {}), ("assign", {"server_id": 31}), ("protect", {"delete": True}),
])
def test_pending_allocation_fences_its_causal_address(cloud: tuple, operation: str, extra: dict) -> None:
    service, fake = cloud
    fake.allocate_action_only = True
    receipt = _submit(service, "allocate", _ALLOCATE)
    assert receipt["status"] == "pending" and receipt["floating_ip_id"] == 21
    with pytest.raises(ValueError, match="earlier Floating IP submission"):
        asyncio.run(service.prepare_floating_ip_action(operation, floating_ip_id=21, **extra))
    assert len(fake.writes) == 1


def test_pending_allocation_fences_an_address_review_already_issued(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(manager, "CONFIG_DIR", tmp_path)
    journal = FloatingIPReceipts("scope", "slot")
    release = journal.issue({"operation": "release", "target": "21"}, "address/21")
    allocate = journal.issue({"operation": "allocate", "target": "route"}, "allocate/route")
    initial = {**allocate, "status": "unknown", "floating_ip_id": None}
    assert journal.claim(journal.read("allocate", "route", allocate["marker"]), initial)
    journal.update({**initial, "status": "pending", "floating_ip_id": 21})
    with pytest.raises(ValueError, match="earlier Floating IP submission"):
        journal.claim(journal.read("release", "21", release["marker"]), {"status": "unknown"})


def test_original_running_action_cannot_be_repointed_to_another_ip(cloud: tuple, monkeypatch) -> None:
    service, fake = cloud
    original = fake.request

    def request(method: str, path: str, **kwargs: Any) -> dict:
        if method == "POST" and path == "/floating_ips":
            original(method, path, **kwargs)
            fake.actions[93] = _action(93, "create_floating_ip", "success", 21)
            return {"action": _action(93, "create_floating_ip", "running", 20)}
        return original(method, path, **kwargs)

    monkeypatch.setattr(fake, "request", request)
    result = _submit(service, "allocate", _ALLOCATE)
    assert result["status"] != "success"
    assert result["floating_ip_id"] == 20
    assert result["floating_ip"]["id"] == 20
    assert all(path != "/floating_ips/21" for _, path, _ in fake.calls)


def test_scope_replacement_cannot_bypass_pending_move_and_wrong_source_proof(cloud: tuple, monkeypatch) -> None:
    service, fake = cloud
    fake.unassign_status = "running"
    receipt = _submit(service, "move", _TRANSFER)
    assert receipt["status"] == "pending"
    fake.addresses[20]["server"] = None
    fake.actions[90]["status"] = "success"
    fake.actions[90]["resources"].append({"type": "server", "id": 99})
    checked = asyncio.run(service.get_floating_ip_action_status("move", "20", marker=receipt["marker"]))
    assert checked["status"] != "partial"
    fake.scope = "rotated"
    second = _service(monkeypatch, fake, label="renamed-project")
    with pytest.raises(ValueError, match="may still be unresolved") as exc:
        asyncio.run(second.prepare_floating_ip_action("assign", **_TRANSFER))
    assert receipt["marker"] not in str(exc.value)
    assert len(fake.writes) == 1


def test_failed_allocation_with_surviving_cost_stays_fenced_until_verified_cleanup(cloud: tuple, monkeypatch) -> None:
    service, fake = cloud
    original = fake.request

    def request(method: str, path: str, **kwargs: Any) -> dict:
        result = original(method, path, **kwargs)
        if method == "POST" and path == "/floating_ips":
            result["action"] = _action(93, "create_floating_ip", "error", 21)
        return result

    monkeypatch.setattr(fake, "request", request)
    failed = _submit(service, "allocate", _ALLOCATE)
    assert failed["status"] == "failed" and failed["floating_ip_id"] == 21
    fake.addresses[21]["name"] = "renamed-address"
    with pytest.raises(ValueError, match="earlier Floating IP submission"):
        asyncio.run(service.prepare_floating_ip_action("allocate", **_ALLOCATE))
    new_args = {**_ALLOCATE, "name": "other-allocation"}
    with pytest.raises(ValueError, match="allocation may still be unresolved"):
        asyncio.run(service.prepare_floating_ip_action("allocate", **new_args))
    assert _submit(service, "release", {"floating_ip_id": 21})["status"] == "success"
    asyncio.run(service.get_floating_ip_action_status("allocate", _ALLOCATE["name"], marker=failed["marker"]))
    assert asyncio.run(service.prepare_floating_ip_action("allocate", **new_args))


def test_non_provider_not_found_does_not_prove_release(cloud: tuple, monkeypatch) -> None:
    service, fake = cloud
    fake.addresses[20]["server"] = None
    original = fake.request

    def request(method: str, path: str, **kwargs: Any) -> dict:
        if method == "GET" and path == "/floating_ips/20" and 20 not in fake.addresses:
            raise FloatingIPRequestError(404)
        return original(method, path, **kwargs)

    monkeypatch.setattr(fake, "request", request)
    pending = _submit(service, "release", {"floating_ip_id": 20})
    assert pending["status"] == "pending"
    monkeypatch.setattr(fake, "request", original)
    assert asyncio.run(service.get_floating_ip_action_status("release", "20"))["status"] == "success"


def test_clock_rollback_invalidates_unspent_floating_ip_consent(cloud: tuple, monkeypatch) -> None:
    service, fake = cloud
    now = 123.0
    monkeypatch.setattr("servonaut.services.hetzner_floating_ip_receipts.time.time", lambda: now)
    review = asyncio.run(service.prepare_floating_ip_action("allocate", **_ALLOCATE))
    now = 122.0
    with pytest.raises(ValueError, match="expired"):
        asyncio.run(service.apply_floating_ip_action("allocate", expected=review, **_ALLOCATE))
    assert not fake.writes


def test_drift_and_family_mismatch_refuse_mutation(cloud: tuple) -> None:
    service, fake = cloud
    reviewed = asyncio.run(service.prepare_floating_ip_action("move", **_TRANSFER))
    fake.servers[31]["public_net"]["ipv6"] = None
    with pytest.raises(FloatingIPReviewChanged, match="same address family"):
        asyncio.run(service.apply_floating_ip_action("move", expected=reviewed, **_TRANSFER))
    fake.servers[31]["public_net"]["ipv6"] = {"id": 131, "ip": "2001:db8:124::/64"}
    fake.servers[31]["location"] = {"name": "ash", "network_zone": "us-east"}
    with pytest.raises(ValueError, match="same network zone"):
        asyncio.run(service.prepare_floating_ip_action("move", **_TRANSFER))
    assert not fake.writes


def test_release_requires_unassigned_and_unprotected(cloud: tuple) -> None:
    service, fake = cloud
    args = {"floating_ip_id": 20}
    with pytest.raises(ValueError, match="Unassign"):
        asyncio.run(service.prepare_floating_ip_action("release", **args))
    fake.addresses[20]["server"] = None
    fake.addresses[20]["protection"]["delete"] = True
    with pytest.raises(ValueError, match="protection"):
        asyncio.run(service.prepare_floating_ip_action("release", **args))
    assert not fake.writes
    assert _submit(service, "protect", {**args, "delete": False})["status"] == "success"
    assert _submit(service, "release", args)["status"] == "success"


def test_paginated_inventory_rejects_gaps_before_paid_prepare(cloud: tuple) -> None:
    service, fake = cloud
    fake.jump_page = True
    with pytest.raises(ValueError, match="pagination"):
        asyncio.run(service.prepare_floating_ip_action("allocate", **_ALLOCATE))
    assert not fake.writes


def test_floating_ip_tools_remain_local_and_provider_gated() -> None:
    available = {tool.name for tool in mcp_tool_list() if "floating_ip" in tool.name}
    assert len(available) == 10
    assert available.isdisjoint(chat_tool_names())
    assert available.isdisjoint({tool.name for tool in mcp_tool_list(have_hetzner=False)})
