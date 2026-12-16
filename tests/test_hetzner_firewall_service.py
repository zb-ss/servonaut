"""Firewall service validation with the installed hcloud transport and fake HTTP."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from requests import Response, Session
from requests.exceptions import Timeout

from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_service import HetznerService

pytest.importorskip("hcloud")
pytestmark = pytest.mark.asyncio

FIREWALL_ID = 12
SERVER_ID = 42
SELECTED_ID = 43
OTHER_ID = 44
SELECTOR = "role=fixture"


def _rule(port="22", *, source=("192.0.2.0/24",), direction="in"):
    return {
        "direction": direction, "protocol": "tcp", "port": port,
        "source_ips": list(source) if direction == "in" else [],
        "destination_ips": list(source) if direction == "out" else [],
        "description": None,
    }


def _server(server_id: int) -> dict:
    return {"id": server_id, "name": f"server-{server_id}"}


def _direct(server_id: int) -> dict:
    return {"type": "server", "server": {"id": server_id}}


def _selector(expression: str, members=()) -> dict:
    return {
        "type": "label_selector", "label_selector": {"selector": expression},
        "applied_to_resources": [_direct(server_id) for server_id in members],
    }


def _firewall(firewall_id=FIREWALL_ID, name="test-firewall", *, rules=(), applied=()) -> dict:
    return {"id": firewall_id, "name": name, "rules": list(rules), "applied_to": list(applied)}


def _action(action_id, command, status, server_id=None, firewall_id=FIREWALL_ID):
    return {
        "id": action_id, "command": command, "status": status,
        "resources": [
            {"type": "firewall", "id": firewall_id},
            *([{"type": "server", "id": server_id}] if server_id is not None else []),
        ],
    }


def _response(value, status=200):
    response = Response()
    response.status_code = status
    response._content = b"" if value is None else json.dumps(value).encode("utf-8")
    return response


def _error(status, code):
    return _response({"error": {"code": code, "message": "Fixture refusal", "details": {}}}, status)


def _page(kind, rows, page=1, per_page=20):
    total = len(rows)
    last = max(1, (total + per_page - 1)//per_page)
    return {
        kind: rows[(page-1)*per_page:page*per_page],
        "meta": {"pagination": {
            "page": page, "per_page": per_page, "last_page": last, "total_entries": total,
            "next_page": page + 1 if page < last else None,
        }},
    }


class _Wire:
    def __init__(self):
        self.firewalls = {
            FIREWALL_ID: _firewall(
                rules=[_rule()], applied=[_direct(SERVER_ID), _selector(SELECTOR, [SELECTED_ID])],
            ),
            13: _firewall(13, "unused"),
        }
        self.servers = {server_id: _server(server_id) for server_id in (SERVER_ID, SELECTED_ID, OTHER_ID)}
        self.selectors = {SELECTOR: [SELECTED_ID], "role=overlap": [SELECTED_ID, OTHER_ID], "role=empty": []}
        self.requests = []
        self.action_replies = []
        self.action_reads = {}
        self.rejection = None
        self.drop_reply = False
        self.lag_rules = False
        self.fail_read_after_post = False
        self.fail_listing = False
        self.broken_pagination = False
        self.on_server_inventory = None

    @property
    def writes(self):
        return [entry for entry in self.requests if entry[0] != "GET"]

    def request(self, _session, method, url, headers, timeout, allow_redirects, **kwargs):
        assert timeout > 0 and allow_redirects is False
        path = urlsplit(url).path.removeprefix("/v1")
        body = kwargs.get("json")
        self.requests.append((method, path, body, headers["Authorization"]))
        if method == "GET":
            return self.read(path, kwargs.get("params") or {})
        return self.mutate(method, path, body)

    def read(self, path, params):
        if path == "/firewalls":
            if self.fail_listing:
                return _error(503, "service_error")
            name = params.get("name")
            rows = [row for row in self.firewalls.values() if name is None or name == row["name"]]
            response = _page("firewalls", rows, params["page"], 1)
            if self.broken_pagination:
                response["meta"]["pagination"].pop("next_page")
            return _response(response)
        if path == "/servers":
            label = params.get("label_selector")
            if self.on_server_inventory:
                self.on_server_inventory()
            ids = self.servers if label is None else self.selectors[label]
            rows = [self.servers[server_id] for server_id in ids]
            return _response(_page("servers", rows, params["page"], 1))
        if path.startswith("/servers/"):
            row = self.servers.get(int(path.rsplit("/", 1)[-1]))
            return _response({"server": row}) if row else _error(404, "not_found")
        if path.startswith("/firewalls/actions/"):
            action = self.action_reads.get(int(path.rsplit("/", 1)[-1]))
            if action is None:
                return _error(404, "not_found")
            return _response({"action": action})
        if path.endswith("/actions"):
            firewall_id = int(path.split("/")[2])
            assert params["status"] == ["running"]
            actions = [row for row in self.action_reads.values() if row["status"] == "running"
                       and {"type": "firewall", "id": firewall_id} in row["resources"]]
            return _response(_page("actions", actions, params["page"]))
        if path.startswith("/firewalls/"):
            if self.fail_read_after_post and self.writes:
                raise Timeout("Mock readback timed out")
            firewall_id = int(path.rsplit("/", 1)[-1])
            row = self.firewalls.get(firewall_id)
            return _response({"firewall": row}) if row else _error(404, "not_found")
        raise AssertionError(f"Unexpected fixture read {path}")

    def mutate(self, method, path, body):
        if self.rejection is not None:
            return _error(*self.rejection)
        if path == "/firewalls":
            created = _firewall(90, body["name"], rules=body["rules"])
            self.firewalls[90] = created
            return self._answer({"firewall": created, "actions": self.action_replies})
        wall = self.firewalls[int(path.split("/")[2])]
        if method == "DELETE":
            assert not wall["applied_to"]
            self.firewalls.pop(wall["id"])
            return _response(None, 204)
        if path.endswith("/set_rules"):
            if not self.lag_rules:
                wall["rules"] = body["rules"]
        elif path.endswith("/apply_to_resources"):
            assignment = deepcopy(body["apply_to"][0])
            if assignment["type"] == "label_selector":
                label = assignment["label_selector"]["selector"]
                assignment["applied_to_resources"] = [_direct(server_id) for server_id in self.selectors[label]]
            wall["applied_to"].append(assignment)
        elif path.endswith("/remove_from_resources"):
            resource = body["remove_from"][0]
            wall["applied_to"] = [
                assignment for assignment in wall["applied_to"]
                if {key: value for key, value in assignment.items() if key != "applied_to_resources"} != resource
            ]
        else:
            raise AssertionError(f"Unexpected fixture mutation {path}")
        return self._answer({"actions": self.action_replies})

    def _answer(self, result):
        if self.drop_reply:
            raise Timeout("Mock acceptance reply lost")
        return _response(result, 201)


@pytest.fixture
def firewall(tmp_path, monkeypatch):
    wire = _Wire()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", "https://firewall-fixture.invalid/v1")
    monkeypatch.setattr(Session, "request", lambda session, **options: wire.request(session, **options))
    config = HetznerConfig(
        api_token="fixture-firewall-a", audit_path=str(tmp_path / "audit.jsonl"),
        cache_path=str(tmp_path / "cache.json"),
    )
    return HetznerService(config, allow_ambient_token=False), wire


async def _apply(service, operation, **args):
    expected = await service.prepare_firewall_action(operation, **args)
    return await service.apply_firewall_action(operation, expected=expected, **args)


async def test_paginated_inventory_distinguishes_direct_and_effective_selector_members(firewall):
    service, wire = firewall
    groups = await service.list_firewalls()
    assert [group["id"] for group in groups] == [FIREWALL_ID, 13]
    wall = await service.get_firewall(FIREWALL_ID)
    assert wall["effective_servers"] == [_server(SERVER_ID), _server(SELECTED_ID)]
    assert wall["assignments"] == [
        {"type": "label_selector", "selector": SELECTOR, "effective_server_ids": [SELECTED_ID]},
        {"type": "server", "server_id": SERVER_ID, "effective_server_ids": [SERVER_ID]},
    ]
    assert len([item for item in wire.requests if item[1] == "/firewalls"]) == 2


async def test_empty_failed_and_incomplete_inventory_are_distinct(firewall):
    from hcloud import APIException

    service, wire = firewall
    wire.firewalls.clear()
    assert await service.list_firewalls() == []
    wire.fail_listing = True
    with pytest.raises(APIException):
        await service.list_firewalls()
    wire.fail_listing = False
    wire.broken_pagination = True
    with pytest.raises(ValueError, match="incomplete pagination"):
        await service.list_firewalls()


@pytest.mark.parametrize("rules", [
    [_rule(source=("192.0.2.7/24",))], [_rule(source=("not-a-network",))],
    [_rule(port="1024-80")], [_rule(port="65536")],
    [{**_rule(), "protocol": "icmp", "port": "80"}],
    [{**_rule(), "destination_ips": ["192.0.2.0/24"]}],
])
async def test_invalid_rules_are_refused_before_any_provider_request(firewall, rules):
    service, wire = firewall
    with pytest.raises(ValueError):
        await service.prepare_firewall_action("set_rules", firewall_id=FIREWALL_ID, rules=rules)
    assert wire.requests == []


async def test_create_validates_provider_identity_and_handles_zero_actions(firewall):
    service, wire = firewall
    result = await _apply(service, "create", name="New firewall", rules=[])
    assert result["firewall_id"] == 90
    assert result["status"] == "success" and result["actions"] == []
    assert result["observed"]["no_inbound_rules"]
    assert wire.writes == [("POST", "/firewalls", {"name": "New firewall", "rules": []}, "Bearer fixture-firewall-a")]


async def test_unchanged_rules_are_a_no_op_even_when_provider_reorders_them(firewall):
    service, wire = firewall
    rules = [_rule(), _rule("443")]
    wire.firewalls[FIREWALL_ID]["rules"] = list(reversed(rules))
    preview = await service.prepare_firewall_action("set_rules", firewall_id=FIREWALL_ID, rules=rules)
    wire.firewalls[FIREWALL_ID]["rules"] = rules
    result = await service.apply_firewall_action(
        "set_rules", firewall_id=FIREWALL_ID, rules=rules, expected=preview,
    )
    assert preview["changes"] == {"added": [], "removed": []}
    assert result["status"] == "unchanged"
    assert wire.writes == []


async def test_unchanged_rules_report_unsettled_selector_members(firewall):
    service, wire = firewall
    wire.selectors[SELECTOR] = [SELECTED_ID, OTHER_ID]
    receipt = await _apply(service, "set_rules", firewall_id=FIREWALL_ID, rules=[_rule()])
    assert receipt["status"] == "unchanged" and receipt["matches_review"] is False
    assert receipt["observed"]["effective_server_ids"] == [SERVER_ID, SELECTED_ID]
    assert receipt["expected"]["effective_server_ids"] == [SERVER_ID, SELECTED_ID, OTHER_ID]
    assert wire.writes == []


async def test_clearing_rules_reviews_the_inbound_impact_and_verifies_readback(firewall):
    service, wire = firewall
    args = {"firewall_id": FIREWALL_ID, "rules": []}
    preview = await service.prepare_firewall_action("set_rules", **args)
    assert preview["changes"] == {"removed": [_rule()], "added": []}
    assert preview["no_inbound_rules"] and preview["before"]["no_inbound_rules"] is False
    assert preview["affected_servers"] == [_server(SERVER_ID), _server(SELECTED_ID)]
    receipt = await service.apply_firewall_action("set_rules", expected=preview, **args)
    assert receipt["status"] == "success" and receipt["observed"]["rules"] == []
    assert wire.writes[0][2] == {"rules": []}


async def test_provider_change_while_refreshing_affected_servers_requires_a_fresh_review(firewall):
    service, wire = firewall
    args = {"firewall_id": FIREWALL_ID, "rules": [_rule("443")]}
    preview = await service.prepare_firewall_action("set_rules", **args)

    def change_rules():
        wire.firewalls[FIREWALL_ID]["rules"] = [_rule("80")]

    wire.on_server_inventory = change_rules
    with pytest.raises(ValueError, match="changed"):
        await service.apply_firewall_action("set_rules", expected=preview, **args)
    assert wire.writes == []


async def test_selector_membership_drift_is_part_of_the_review(firewall):
    service, wire = firewall
    args = {"firewall_id": FIREWALL_ID, "rules": [_rule("443")]}
    preview = await service.prepare_firewall_action("set_rules", **args)
    wire.selectors[SELECTOR] = [SELECTED_ID, OTHER_ID]
    with pytest.raises(ValueError, match="affected servers changed"):
        await service.apply_firewall_action("set_rules", expected=preview, **args)
    assert wire.writes == []


async def test_swapped_selector_members_do_not_verify_the_rule_change(firewall, monkeypatch):
    service, wire = firewall
    other_selector = "role=other"
    wire.selectors[other_selector] = [OTHER_ID]
    original_assignments = [_selector(SELECTOR, [SELECTED_ID]), _selector(other_selector, [OTHER_ID])]
    wire.firewalls[FIREWALL_ID]["applied_to"] = original_assignments
    send = wire.mutate

    def replace_with_swapped_effect(method, path, body):
        reply = send(method, path, body)
        wire.firewalls[FIREWALL_ID]["applied_to"] = [
            _selector(SELECTOR, [OTHER_ID]), _selector(other_selector, [SELECTED_ID]),
        ]
        return reply

    monkeypatch.setattr(wire, "mutate", replace_with_swapped_effect)
    receipt = await _apply(service, "set_rules", firewall_id=FIREWALL_ID, rules=[])
    assert receipt["observed"]["effective_server_ids"] == receipt["expected"]["effective_server_ids"]
    assert receipt["status"] == "pending" and receipt["matches_review"] is False
    wire.firewalls[FIREWALL_ID]["applied_to"] = original_assignments
    resolved = await service.get_firewall_action_status(receipt)
    assert resolved["status"] == "success" and resolved["matches_review"] is True
    assert len(wire.writes) == 1


@pytest.mark.parametrize("status, code", [(503, "not_found"), (404, "service_error")])
async def test_delete_requires_both_http_not_found_and_matching_error_code(firewall, monkeypatch, status, code):
    service, wire = firewall
    read = wire.read
    misleading_error = True

    def read_deletion(path, params):
        if path == "/firewalls/13" and wire.writes and misleading_error:
            return _error(status, code)
        return read(path, params)

    monkeypatch.setattr(wire, "read", read_deletion)
    receipt = await _apply(service, "delete", firewall_id=13)
    assert receipt["acknowledged"] is True and receipt["status"] == "pending"
    assert "observed" not in receipt and "read-back is unavailable" in receipt["error"]
    checked = await service.get_firewall_action_status(receipt)
    assert checked["status"] == "pending"
    misleading_error = False
    resolved = await service.get_firewall_action_status(checked)
    assert resolved["status"] == "success" and resolved["observed"] is None
    assert len(wire.writes) == 1


async def test_delete_acknowledgement_preserves_unknown_and_requires_durable_audit(firewall, monkeypatch):
    service, wire = firewall
    service._config.recovery_project_id = "a" * 32
    wire.firewalls[13]["created"] = "2026-01-01T00:00:00Z"
    wire.rejection = (503, "service_error")
    receipt = await _apply(service, "delete", firewall_id=13)
    marker = receipt["delete_claim"]
    assert (await service.get_firewall_delete_status(13))["provider_http_status"] == 503
    rotated = HetznerService(replace(service._config, api_token="fixture-firewall-b"))
    wire.firewalls[13]["created"] = "2026-01-02T00:00:00Z"
    with pytest.raises(ValueError, match="could not be verified"):
        await rotated.prepare_firewall_acknowledgement(13, marker)
    with pytest.raises(ValueError, match="No pending") as error:
        await rotated.get_firewall_delete_status(13)
    assert marker not in str(error.value)
    wire.firewalls[13]["created"] = "2026-01-01T00:00:00Z"
    pending = await rotated.get_firewall_delete_status(13)
    assert pending["delete_claim"] == marker
    assert await rotated.get_firewall_action_status(pending) == pending
    wire.action_reads[21] = _action(21, "set_firewall_rules", "running", firewall_id=13)
    with pytest.raises(ValueError, match="still running"):
        await service.prepare_firewall_acknowledgement(13, marker)
    wire.action_reads[21]["status"] = "error"
    preview = await rotated.prepare_firewall_acknowledgement(13, marker)
    assert preview["proof_mode"] == "verified_resource"
    assert preview["overview"]["Current firewall"]["rules"] == []
    wire.action_reads[21]["status"] = "running"
    with pytest.raises(ValueError, match="still running"):
        await rotated.acknowledge_firewall_action(preview, preview["confirmation_target"], surface="tui")
    wire.action_reads[21]["status"] = "error"

    def failed_audit(*_args):
        raise ValueError("The test audit is unavailable.")

    with monkeypatch.context() as patch:
        patch.setattr("servonaut.services.hetzner_firewalls.append_disposition_audit", failed_audit)
        with pytest.raises(ValueError, match="test audit"):
            await rotated.acknowledge_firewall_action(preview, preview["confirmation_target"], surface="tui")
    with pytest.raises(ValueError, match="unresolved"):
        await rotated.prepare_firewall_action("delete", firewall_id=13)
    result = await rotated.acknowledge_firewall_action(preview, preview["confirmation_target"], surface="tui")
    assert result["status"] == "unknown"
    assert result["operator_disposition"]["fence_active"] is False
    original = await service.get_firewall_delete_status(13, marker=marker)
    assert original["status"] == "unknown" and original["acknowledged"] is False
    assert original["operator_disposition"] == result["operator_disposition"]
    assert (await rotated.get_firewall_delete_status(13, marker=marker)) == original
    assert (await rotated.prepare_firewall_action("delete", firewall_id=13))["before"]["id"] == 13
    audit_rows = map(json.loads, Path(service._config.audit_path).read_text().splitlines())
    refusals = [row for row in audit_rows if row.get("action") == "hetzner_acknowledgement_refused"]
    assert len(refusals) == 2
    for refusal in refusals:
        assert set(refusal) == {"action", "timestamp", "family", "operation", "surface", "success"}
        assert refusal["family"] == "firewalls" and refusal["operation"] == "delete"
        assert refusal["surface"] == "tui" and refusal["success"] is False
    assert len(wire.writes) == 1


async def test_unexpected_delete_action_envelope_does_not_claim_acknowledgement(firewall, monkeypatch):
    service, wire = firewall
    send = wire.mutate

    def mutate(method, path, body):
        send(method, path, body)
        return _response({"actions": [_action(8080, "delete_network", "success", firewall_id=13)]})

    monkeypatch.setattr(wire, "mutate", mutate)
    receipt = await _apply(service, "delete", firewall_id=13)
    assert receipt["status"] == "unknown" and receipt["terminal"] is True
    assert receipt["acknowledged"] is False and receipt["observed"] is None
    assert receipt["actions"] == [] and len(wire.writes) == 1


async def test_legacy_delete_claim_stays_held_and_accepts_an_original_saved_receipt(firewall, tmp_path):
    service, wire = firewall
    marker = "fixture-legacy-claim"
    database_path = tmp_path / ".servonaut" / "hetzner-firewall-deletes.sqlite3"
    database_path.parent.mkdir()
    database_path.touch(mode=0o600)
    with closing(sqlite3.connect(database_path)) as database, database:
        database.execute("CREATE TABLE deletions (endpoint TEXT, firewall_id INTEGER, marker TEXT, PRIMARY KEY(endpoint, firewall_id))")
        database.execute("INSERT INTO deletions VALUES (?, ?, ?)", (service._delete_endpoint(), 13, marker))

    with pytest.raises(ValueError, match="No pending firewall deletion receipt"):
        await service.get_firewall_delete_status(13)
    assert wire.requests == []
    with pytest.raises(ValueError, match="unresolved"):
        await service.prepare_firewall_action("delete", firewall_id=13)
    assert wire.writes == []

    original = service._seal_firewall_receipt({
        "operation": "delete", "arguments": {"firewall_id": 13}, "firewall_id": 13, "delete_claim": marker,
        "actions": [], "status": "unknown", "acknowledged": False, "complete_actions": False, "terminal": False,
        "expected": None, "affected_server_ids": [],
    })
    wire.firewalls.pop(13)
    resolved = await service.get_firewall_action_status(original)
    assert resolved["status"] == "unknown" and resolved["terminal"] is True and resolved["observed"] is None
    with closing(sqlite3.connect(database_path)) as database:
        assert database.execute("SELECT count(*) FROM deletions").fetchone() == (0,)
    assert wire.writes == []


async def test_direct_removal_cannot_remove_an_implicit_selector_member(firewall):
    service, wire = firewall
    with pytest.raises(ValueError, match="assigned by a label selector"):
        await service.prepare_firewall_action(
            "remove", firewall_id=FIREWALL_ID, resource={"type": "server", "server_id": SELECTED_ID},
        )
    assert wire.writes == []


async def test_remove_review_names_only_servers_losing_the_firewall(firewall):
    from servonaut.utils.hetzner_firewall_actions import firewall_review

    service, wire = firewall
    wire.selectors[SELECTOR] = [SELECTED_ID, SERVER_ID]
    wire.firewalls[FIREWALL_ID]["applied_to"] = [_direct(SERVER_ID), _selector(SELECTOR, [SELECTED_ID, SERVER_ID])]
    preview = await service.prepare_firewall_action(
        "remove", firewall_id=FIREWALL_ID, resource={"type": "label_selector", "selector": SELECTOR},
    )
    result = firewall_review("staging", preview)
    assert "expose new ports" in result["exposure_warning"]
    assert [row["id"] for row in result["servers_losing_firewall"]] == [SELECTED_ID]
    assert result["servers_losing_firewall"][0]["name"] == wire.servers[SELECTED_ID]["name"]
    assert wire.writes == []


async def test_direct_and_selector_changes_use_distinct_provider_requests(firewall):
    service, wire = firewall
    direct = {"type": "server", "server_id": OTHER_ID}
    selector = {"type": "label_selector", "selector": "role=overlap"}
    wire.action_replies = [_action(31, "apply_firewall", "success", OTHER_ID)]
    result = await _apply(service, "apply", firewall_id=FIREWALL_ID, resource=direct)
    assert result["status"] == "success" and result["actions"][0]["id"] == 31

    wire.action_replies = [_action(32, "apply_firewall", "success", SELECTED_ID)]
    result = await _apply(service, "apply", firewall_id=FIREWALL_ID, resource=selector)
    assert result["status"] == "success"

    wire.action_replies = []
    result = await _apply(service, "remove", firewall_id=FIREWALL_ID, resource=selector)
    assert result["status"] == "success" and OTHER_ID in result["observed"]["effective_server_ids"]
    assert [request[2] for request in wire.writes] == [
        {"apply_to": [_direct(OTHER_ID)]},
        {"apply_to": [{"type": "label_selector", "label_selector": {"selector": "role=overlap"}}]},
        {"remove_from": [{"type": "label_selector", "label_selector": {"selector": "role=overlap"}}]},
    ]


async def test_delete_refuses_any_assignment_even_when_selector_matches_no_servers(firewall):
    service, wire = firewall
    wire.firewalls[FIREWALL_ID]["applied_to"] = [_selector("role=empty")]
    with pytest.raises(ValueError, match="Remove every direct and label-selector assignment"):
        await service.prepare_firewall_action("delete", firewall_id=FIREWALL_ID)
    assert not wire.writes
    receipt = await _apply(service, "delete", firewall_id=13)
    assert receipt["status"] == "success" and receipt["observed"] is None
    assert wire.writes == [("DELETE", "/firewalls/13", None, "Bearer fixture-firewall-a")]


async def test_multiple_action_outcomes_and_partial_readback_are_preserved(firewall):
    service, wire = firewall
    wire.action_replies = [
        _action(31, "set_firewall_rules", "success"),
        _action(32, "apply_firewall", "running", SERVER_ID),
        _action(33, "apply_firewall", "error", SELECTED_ID),
    ]
    receipt = await _apply(service, "set_rules", firewall_id=FIREWALL_ID, rules=[_rule("443")])
    assert receipt["status"] == "partial" and receipt["matches_review"] is True
    wire.action_reads[32] = _action(32, "apply_firewall", "success", SERVER_ID)
    receipt = await service.get_firewall_action_status(receipt)
    assert receipt["status"] == "partial"
    assert [action["status"] for action in receipt["actions"]] == ["success", "success", "error"]
    assert receipt["observed"]["rules"] == [_rule("443")]
    assert len(wire.writes) == 1


async def test_successful_action_waits_for_rules_to_be_observed(firewall):
    service, wire = firewall
    wire.lag_rules = True
    wire.action_replies = [_action(31, "set_firewall_rules", "running")]
    receipt = await _apply(service, "set_rules", firewall_id=FIREWALL_ID, rules=[_rule("443")])
    wire.action_reads[31] = _action(31, "set_firewall_rules", "success")
    wire.fail_read_after_post = True
    receipt = await service.get_firewall_action_status(receipt)
    assert receipt["status"] == "pending" and receipt.get("terminal") is False
    wire.fail_read_after_post = False
    wire.firewalls[FIREWALL_ID]["rules"] = [_rule("443")]
    receipt = await service.get_firewall_action_status(receipt)
    assert receipt["status"] == "success"
    assert len(wire.writes) == 1


async def test_terminal_actions_with_verified_divergence_keep_their_effects(firewall):
    service, wire = firewall
    wire.lag_rules = True
    wire.action_replies = [_action(31, "set_firewall_rules", "success")]
    receipt = await _apply(service, "set_rules", firewall_id=FIREWALL_ID, rules=[])
    assert receipt["status"] == "partial" and receipt.get("terminal") is True
    assert receipt["observed"]["rules"] == [_rule()]
    assert [action["id"] for action in receipt["actions"]] == [31]
    wire.fail_read_after_post = True
    checked = await service.get_firewall_action_status(receipt)
    assert checked["status"] == "partial" and checked["terminal"] is True
    assert checked["observed"] == receipt["observed"]
    assert len(wire.writes) == 1


@pytest.mark.parametrize("operation", ["create", "set_rules", "apply", "remove"])
async def test_foreign_resource_types_never_enter_receipts(firewall, operation):
    service, wire = firewall
    args = {
        "create": {"name": "Fixture", "rules": []},
        "set_rules": {"firewall_id": FIREWALL_ID, "rules": []},
        "apply": {"firewall_id": FIREWALL_ID, "resource": {"type": "server", "server_id": OTHER_ID}},
        "remove": {"firewall_id": FIREWALL_ID, "resource": {"type": "server", "server_id": SERVER_ID}},
    }[operation]
    command = {
        "create": "create_firewall", "set_rules": "set_firewall_rules",
        "apply": "apply_firewall", "remove": "remove_firewall",
    }[operation]
    good_server = {"apply": OTHER_ID, "remove": SERVER_ID}.get(operation)
    action = _action(31, command, "success", good_server, firewall_id=90 if operation == "create" else FIREWALL_ID)
    action["resources"].append({"type": "volume", "id": 8080})
    wire.action_replies = [action]
    receipt = await _apply(service, operation, **args)
    assert receipt["status"] == "unknown" and receipt.get("terminal") is False
    assert receipt["actions"] == [] and receipt["complete_actions"] is False
    assert len(wire.writes) == 1


async def test_foreign_resource_type_on_poll_cannot_complete_a_valid_action(firewall):
    service, wire = firewall
    original = _action(31, "set_firewall_rules", "running")
    wire.action_replies = [original]
    receipt = await _apply(service, "set_rules", firewall_id=FIREWALL_ID, rules=[])
    reply = {**original, "status": "success", "resources": [*original["resources"], {"type": "image", "id": 91}]}
    wire.action_reads[31] = reply
    checked = await service.get_firewall_action_status(receipt)
    assert checked["status"] == "pending" and checked.get("terminal") is False
    assert checked["actions"][0]["status"] == "running"
    assert len(wire.writes) == 1


async def test_malformed_action_preserves_known_sibling_ids_without_claiming_success(firewall):
    service, wire = firewall
    wire.action_replies = [
        _action(31, "set_firewall_rules", "success"),
        _action(32, "apply_firewall", "success", OTHER_ID),
        {"command": "set_firewall_rules", "status": "running"},
    ]
    receipt = await _apply(service, "set_rules", firewall_id=FIREWALL_ID, rules=[])
    assert receipt["status"] == "partial"
    assert [action["id"] for action in receipt["actions"]] == [31]


async def test_failed_action_with_unverified_sibling_is_only_partial(firewall):
    service, wire = firewall
    wire.lag_rules = True
    wire.action_replies = [
        _action(31, "set_firewall_rules", "error"),
        {"command": "apply_firewall", "status": "running"},
    ]
    receipt = await _apply(service, "set_rules", firewall_id=FIREWALL_ID, rules=[])
    assert receipt["status"] == "partial" and receipt["matches_review"] is False
    assert [action["id"] for action in receipt["actions"]] == [31]


async def test_action_for_different_explicit_selector_is_not_accepted(firewall):
    service, wire = firewall
    action = _action(31, "apply_firewall", "success", SELECTED_ID)
    action["resources"].append({"type": "label_selector", "label_selector": {"selector": "role=other"}})
    wire.action_replies = [action]
    receipt = await _apply(
        service, "apply", firewall_id=FIREWALL_ID,
        resource={"type": "label_selector", "selector": "role=overlap"},
    )
    assert receipt["status"] == "unknown" and receipt["actions"] == []


async def test_polling_preserves_original_selector_even_when_two_selectors_overlap(firewall):
    service, wire = firewall
    overlapping = "role=other"
    wire.selectors[overlapping] = [SELECTED_ID]
    wire.firewalls[FIREWALL_ID]["applied_to"] = [
        _selector(SELECTOR, [SELECTED_ID]), _selector(overlapping, [SELECTED_ID]),
    ]
    original = _action(31, "apply_firewall", "running", SELECTED_ID)
    original["resources"].append({"type": "label_selector", "id": 901, "selector": SELECTOR})
    wire.action_replies = [original]
    receipt = await _apply(service, "set_rules", firewall_id=FIREWALL_ID, rules=[])
    assert receipt["status"] == "pending"
    alternative = deepcopy(original)
    alternative["status"] = "success"
    alternative["resources"][-1] = {"type": "label_selector", "id": 902, "selector": overlapping}
    wire.action_reads[31] = alternative
    checked = await service.get_firewall_action_status(receipt)
    assert checked["status"] == "pending"
    assert checked["actions"][0]["status"] == "running"
    wire.action_reads[31] = {**original, "status": "success"}
    assert (await service.get_firewall_action_status(checked))["status"] == "success"
    assert len(wire.writes) == 1


async def test_readback_timeout_preserves_receipt_for_later_status_check(firewall):
    service, wire = firewall
    wire.fail_read_after_post = True
    wire.action_replies = [_action(31, "set_firewall_rules", "running")]
    receipt = await _apply(service, "set_rules", firewall_id=FIREWALL_ID, rules=[])
    assert receipt["status"] == "pending" and receipt["actions"][0]["id"] == 31
    assert "unavailable" in receipt["error"]

    wire.fail_read_after_post = False
    wire.action_reads[31] = _action(31, "set_firewall_rules", "success")
    refreshed = await service.get_firewall_action_status(receipt)
    assert refreshed["status"] == "success" and len(wire.writes) == 1


@pytest.mark.parametrize("changed", ["credential", "endpoint", "receipt"])
async def test_receipt_cannot_send_action_ids_outside_its_project(firewall, monkeypatch, changed):
    service, wire = firewall
    wire.action_replies = [_action(31, "set_firewall_rules", "running")]
    args = {"firewall_id": FIREWALL_ID, "rules": []}
    reviewed = await service.prepare_firewall_action("set_rules", **args)
    receipt = await service.apply_firewall_action("set_rules", expected=reviewed, **args)
    different = service
    if changed == "credential":
        different = HetznerService(replace(service._config, api_token="fixture-firewall-b"))
    elif changed == "endpoint":
        monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", "https://other-firewall-fixture.invalid/v1")
        different = HetznerService(service._config)
    else:
        reviewed["target"] = "firewall/other"
        receipt["actions"][0]["id"] = 99
    count = len(wire.requests)
    with pytest.raises(ValueError, match="current project connection"):
        await different.apply_firewall_action("set_rules", expected=reviewed, **args)
    with pytest.raises(ValueError, match="current project connection"):
        await different.get_firewall_action_status(receipt)
    assert len(wire.requests) == count


@pytest.mark.parametrize("rejection", [(403, "token_readonly"), (429, "rate_limit_exceeded"), (503, "service_error")])
async def test_http_rejection_or_uncertainty_never_reissues_the_request(firewall, rejection):
    service, wire = firewall
    wire.rejection = rejection
    receipt = await _apply(service, "set_rules", firewall_id=FIREWALL_ID, rules=[])
    assert receipt["status"] == ("unknown" if rejection[0] == 503 else "failed")
    await service.get_firewall_action_status(receipt)
    assert len(wire.writes) == 1


async def test_lost_create_reply_reports_observed_candidate_without_authorizing_its_id(firewall):
    service, wire = firewall
    wire.drop_reply = True
    receipt = await _apply(service, "create", name="Possible firewall", rules=[])
    assert receipt["status"] == "unknown" and receipt["firewall_id"] is None
    assert receipt["observed"]["id"] == 90
    refreshed = await service.get_firewall_action_status(receipt)
    assert refreshed["status"] == "unknown" and refreshed["firewall_id"] is None
    assert len(wire.writes) == 1
