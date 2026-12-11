"""Exercise placement-group requests and receipts through the installed SDK."""
from __future__ import annotations

import asyncio
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest
from requests import Response, Session
from requests.exceptions import Timeout

from servonaut.config import manager as config_manager
from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_grouped_launch_recovery import GROUPED_LAUNCH_LABEL
from servonaut.services.hetzner_service import (
    HetznerCreateDeclined,
    HetznerError,
    HetznerPlacementCreateIncomplete,
    HetznerService,
)

pytest.importorskip("hcloud")
pytestmark = pytest.mark.asyncio

GROUP_ID = 17
SERVER_ID = 29
ACTION_ID = 53
ROOT_PASSWORD_FIXTURE = "root-password-test-fixture"


def _group(group_id=GROUP_ID, name="spread-fixture", members=()):
    return {
        "id": group_id, "name": name, "type": "spread", "labels": {},
        "created": "2026-01-01T00:00:00Z", "servers": list(members),
    }


def _response(payload, status=200):
    response = Response()
    response.status_code = status
    response._content = b"" if payload is None else json.dumps(payload).encode("utf-8")
    return response


def _rejected(code, status):
    return _response({"error": {"code": code, "message": "Fixture refusal", "details": {}}}, status)


class _Wire:
    def __init__(self):
        self.requests = []
        self.group = _group()
        self.server = {"id": SERVER_ID, "name": "fixture-server", "status": "off", "placement_group": None}
        self.action_status = "running"
        self.action_command = "add_to_placement_group"
        self.action_resources = [{"type": "server", "id": SERVER_ID}]
        self.action_id = ACTION_ID
        self.drop_reply = False
        self.fail_reads = False
        self.definite_rejection = None
        self.deletion_lags = False
        self.pages = []
        self.server_pages = []
        self.created_placement = GROUP_ID
        self.ignore_group_name_filter = False
        self.drop_before_server_acceptance = False
        self.omit_sdk_response_field = False
        self.server_type = {"id": 1, "name": "cx23", "architecture": "x86"}
        self.image = {"id": 2, "name": "ubuntu-22.04", "architecture": "x86"}
        self.location = {"id": 3, "name": "fsn1"}

    @property
    def writes(self):
        return [request for request in self.requests if request[0] != "GET"]

    def action(self):
        return {
            "id": self.action_id, "command": self.action_command, "status": self.action_status,
            "resources": self.action_resources, "progress": 0, "error": None,
            "started": "2026-01-01T00:00:00Z", "finished": None,
        }

    def request(self, _session, method, url, headers, timeout, allow_redirects, **kwargs):
        assert timeout > 0 and allow_redirects is False
        path = urlsplit(url).path.removeprefix("/v1")
        self.requests.append((method, path, kwargs.get("json"), headers["Authorization"]))
        if method != "GET":
            return self.mutate(method, path, kwargs.get("json"))
        if self.fail_reads:
            raise Timeout("Read temporarily unavailable")
        return self.read(path, kwargs.get("params") or {})

    def read(self, path, params):
        if path == "/pricing":
            return _response({"pricing": {"currency": "USD", "server_types": [{
                "name": "cx23", "prices": [{"location": "fsn1", "price_monthly": {"gross": "4.25"}}],
            }]}})
        for endpoint, row in (
            ("server_types", self.server_type), ("images", self.image), ("locations", self.location),
        ):
            if path == f"/{endpoint}":
                return _response({
                    endpoint: [row],
                    "meta": {"pagination": {
                        "page": 1, "per_page": 1, "next_page": None, "last_page": 1, "total_entries": 1,
                    }},
                })
        if path == "/placement_groups":
            if self.pages and not params.get("name"):
                page = params["page"]
                next_page = page + 1 if page < len(self.pages) else None
                return _response({
                    "placement_groups": self.pages[page - 1],
                    "meta": {"pagination": {"page": page, "per_page": 1, "next_page": next_page}},
                })
            matches = self.group and (
                self.ignore_group_name_filter or params.get("name") in (None, self.group["name"])
            )
            groups = [self.group] if matches else []
            return _response({"placement_groups": groups})
        if path == f"/placement_groups/{GROUP_ID}":
            if self.group is None:
                return _rejected("not_found", 404)
            return _response({"placement_group": self.group})
        if path == f"/servers/{self.server['id']}":
            return _response({"server": self.server})
        if path == "/servers":
            if self.server_pages:
                return _response(self.server_pages[params["page"] - 1])
            name = params.get("name")
            rows = [self.server] if name in (None, self.server["name"]) else []
            return _response({
                "servers": rows,
                "meta": {"pagination": {"page": 1, "next_page": None, "last_page": 1, "total_entries": len(rows)}},
            })
        if path == f"/servers/actions/{ACTION_ID}":
            return _response({"action": self.action()})
        raise AssertionError(f"Unexpected fixture read {path}")

    def mutate(self, method, path, body):
        if self.definite_rejection:
            code, status = self.definite_rejection
            return _rejected(code, status)
        if method == "DELETE":
            if not self.deletion_lags:
                self.group = None
            return _response(None, 204)
        if path == "/placement_groups":
            self.group = _group(name=body["name"])
            self.group["labels"] = body.get("labels", {})
            if self.drop_reply:
                raise Timeout("Create reply lost")
            return _response({"placement_group": self.group, "action": None}, 201)
        if path == "/servers":
            return self.create_server(body)
        if self.drop_reply:
            raise Timeout("Member change reply lost")
        self.action_command = path.rsplit("/", 1)[1]
        return _response({"action": self.action()}, 201)

    def create_server(self, body):
        assert body["placement_group"] == GROUP_ID and type(body["placement_group"]) is int
        assert (body["image"], body["server_type"], body["location"]) == (2, 1, 3)
        if self.drop_before_server_acceptance:
            raise Timeout("Reply not received and fixture did not create a server")
        self.server.update(
            name=body["name"], status="running",
            public_net={"ipv4": None, "ipv6": None, "floating_ips": [], "firewalls": []},
            server_type={"id": 1, "name": "cx23"},
            created="2026-01-01T00:00:00Z", labels=body["labels"],
            datacenter={
                "id": 1, "name": "fsn1-dc1", "description": "",
                "location": {"id": 1, "name": "fsn1"},
                "server_types": {"supported": [], "available": [], "available_for_migration": []},
            },
        )
        if self.created_placement == GROUP_ID:
            self.assign()
        elif self.created_placement is not None:
            self.server["placement_group"] = _group(self.created_placement, "other")
        if self.drop_reply:
            raise Timeout("Server accepted and reply lost")
        self.action_command = "create_server"
        response = {
            "server": self.server, "action": self.action(), "next_actions": [],
            "root_password": ROOT_PASSWORD_FIXTURE,
        }
        if self.omit_sdk_response_field:
            response.pop("next_actions")
        return _response(response, 201)

    def assign(self):
        self.group["servers"] = [SERVER_ID]
        self.server["placement_group"] = self.group


@pytest.fixture
def placement(tmp_path, monkeypatch):
    wire = _Wire()
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", "https://fixture.invalid/v1")
    monkeypatch.setattr(Session, "request", lambda session, **kwargs: wire.request(session, **kwargs))
    monkeypatch.setattr(config_manager, "CONFIG_DIR", tmp_path)
    return HetznerService(HetznerConfig(
        api_token="fixture-placement", audit_path=str(tmp_path / "audit.jsonl"),
        cache_path=str(tmp_path / "cache.json"), require_ssh_keys_on_create=False,
        recovery_project_id="1" * 32,
    )), wire


async def _apply(service, operation, **args):
    reviewed = await service.prepare_placement_group_action(operation, **args)
    return await service.apply_placement_group_action(operation, expected=reviewed, **args)


async def test_lists_every_group_page_and_reads_member_details(placement):
    service, wire = placement
    wire.pages = [[wire.group], [_group(18, "second")]]
    wire.assign()

    assert [item["id"] for item in await service.list_placement_groups()] == [GROUP_ID, 18]
    detail = await service.get_placement_group(GROUP_ID)
    assert detail["members"] == [{
        "id": SERVER_ID, "name": "fixture-server", "status": "off",
        "placement_group_id": GROUP_ID, "placement_group_name": "spread-fixture",
    }]
    assert await service.get_placement_group_server("fixture-server") == detail["members"][0]


async def test_incomplete_candidate_pages_and_contradictory_membership_fail(placement):
    service, wire = placement
    wire.server_pages = [{
        "servers": [wire.server],
        "meta": {"pagination": {"page": 1, "total_entries": 2, "next_page": None}},
    }]
    with pytest.raises(ValueError, match="incomplete pagination"):
        await service.list_placement_group_candidates(GROUP_ID)
    wire.group["servers"] = [SERVER_ID]
    with pytest.raises(ValueError, match="membership changed"):
        await service.get_placement_group(GROUP_ID)


@pytest.mark.parametrize(
    "change,operation,message",
    [
        ("running", "add_server", "Power off"),
        ("assigned", "add_server", "already a member"),
        ("another", "add_server", "current placement group"),
        ("absent", "remove_server", "not a member"),
        ("assigned", "delete", "Remove every server"),
    ],
)
async def test_unsafe_operations_are_refused_before_submission(placement, change, operation, message):
    service, wire = placement
    if change == "running":
        wire.server["status"] = change
    elif change == "assigned":
        wire.assign()
    elif change == "another":
        wire.server["placement_group"] = _group(18, "other")
    args = {"group_id": GROUP_ID}
    if operation != "delete":
        args["server_id"] = SERVER_ID
    with pytest.raises(ValueError, match=message):
        await service.prepare_placement_group_action(operation, **args)
    assert wire.writes == []


async def test_stale_review_does_not_move_or_stop_a_server(placement):
    service, wire = placement
    args = {"group_id": GROUP_ID, "server_id": SERVER_ID}
    reviewed = await service.prepare_placement_group_action("add_server", **args)
    wire.server["status"] = "running"
    with pytest.raises(ValueError, match="Power off"):
        await service.apply_placement_group_action("add_server", expected=reviewed, **args)
    assert wire.writes == []


async def test_membership_action_requires_provider_action_and_observed_assignment(placement):
    service, wire = placement
    args = {"group_id": GROUP_ID, "server_id": SERVER_ID}
    receipt = await _apply(service, "add_server", **args)
    assert wire.writes == [
        ("POST", f"/servers/{SERVER_ID}/actions/add_to_placement_group",
         {"placement_group": GROUP_ID}, "Bearer fixture-placement"),
    ]
    assert receipt["status"] == "pending"
    wire.action_status = "success"
    receipt = await service.get_placement_group_action_status(receipt)
    assert receipt["status"] == "pending" and receipt["action_status"] == "success"

    wire.assign()
    receipt = await service.get_placement_group_action_status(receipt)
    assert receipt["status"] == "success" and receipt["observed"] == "member_present"
    assert len(wire.writes) == 1


async def test_detach_result_remains_visible_if_a_separately_reviewed_add_is_refused(placement):
    service, wire = placement
    wire.assign()
    wire.action_status = "success"
    args = {"group_id": GROUP_ID, "server_id": SERVER_ID}
    detached = await _apply(service, "remove_server", **args)
    assert wire.writes[0][2] is None
    wire.group["servers"] = []
    wire.server["placement_group"] = None
    detached = await service.get_placement_group_action_status(detached)
    assert detached["status"] == "success"

    wire.server["status"] = "running"
    with pytest.raises(ValueError, match="Power off"):
        await service.prepare_placement_group_action("add_server", **args)
    assert detached["observed"] == "member_absent"
    assert len(wire.writes) == 1


@pytest.mark.parametrize("change", ["credential", "endpoint", "body"])
async def test_review_and_receipt_are_verifiably_scoped(placement, tmp_path, monkeypatch, change):
    service, wire = placement
    args = {"group_id": GROUP_ID, "server_id": SERVER_ID}
    reviewed = await service.prepare_placement_group_action("add_server", **args)
    receipt = await service.apply_placement_group_action("add_server", expected=reviewed, **args)
    project = service
    if change == "body":
        reviewed["target"] = "an unreviewed target"
        receipt["group_id"] = GROUP_ID + 1
    else:
        if change == "endpoint":
            monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", "https://other.invalid/v1")
        project = HetznerService(HetznerConfig(
            api_token="different-fixture" if change == "credential" else "fixture-placement",
            audit_path=str(tmp_path / "other-audit.jsonl"), cache_path=str(tmp_path / "other.json"),
        ))
    count = len(wire.requests)
    with pytest.raises(ValueError, match="current project"):
        await project.apply_placement_group_action("add_server", expected=reviewed, **args)
    with pytest.raises(ValueError, match="current project"):
        await project.get_placement_group_action_status(receipt)
    assert len(wire.requests) == count


async def test_unknown_group_create_observes_the_name_without_claiming_success(placement):
    service, wire = placement
    wire.group = None
    wire.drop_reply = True
    receipt = await _apply(service, "create", name="fixture-new")
    assert receipt["status"] == "unknown"
    assert wire.writes[0][2] == {
        "name": "fixture-new", "type": "spread",
        "labels": {"servonaut-placement-group-request": receipt["marker"]},
    }
    wire.group["labels"] = {}
    receipt = await service.get_placement_group_action_status(receipt)
    assert receipt["status"] == "unknown"
    assert receipt["observed_group_id"] == GROUP_ID
    wire.ignore_group_name_filter = True
    wire.group["name"] = "different-fixture-group"
    receipt = await service.get_placement_group_action_status(receipt)
    assert receipt["observed"] == "group_changed" and "observed_group_id" not in receipt
    wire.group = None
    receipt = await service.get_placement_group_action_status(receipt)
    assert receipt["observed"] == "absent" and "observed_group_id" not in receipt
    assert len(wire.writes) == 1


async def test_lost_placement_create_reply_reconciles_only_a_matching_marker(placement):
    service, wire = placement
    wire.group = None
    wire.drop_reply = True
    receipt = await _apply(service, "create", name="fixture-new")
    result = await service.get_placement_group_action_status(receipt)
    assert result["status"] == "reconciled" and result["resolution"] == "provider_state"
    assert result["group_id"] is None and result["observed_group_id"] == GROUP_ID
    assert len(wire.writes) == 1


async def test_lost_membership_reply_requires_matching_server_and_group_reads(placement):
    service, wire = placement
    wire.drop_reply = True
    receipt = await _apply(service, "add_server", group_id=GROUP_ID, server_id=SERVER_ID)
    wire.group["servers"] = [SERVER_ID]
    assert (await service.get_placement_group_action_status(receipt))["status"] == "unknown"
    wire.assign()
    status = await service.get_placement_group_action_status(receipt)
    assert status["status"] == "reconciled" and status["observed"] == "member_present"
    assert status["action_id"] is None
    assert len(wire.writes) == 1


async def test_delete_waits_for_absence_and_status_reads_never_resubmit(placement):
    service, wire = placement
    wire.deletion_lags = True
    receipt = await _apply(service, "delete", group_id=GROUP_ID)
    assert receipt["status"] == "pending"
    assert receipt["observed"] == "group_present"
    wire.group = None
    receipt = await service.get_placement_group_action_status(receipt)
    assert receipt["status"] == "success"
    assert receipt["observed"] == "absent"
    assert len(wire.writes) == 1


@pytest.mark.parametrize("response", [("not_found", 404), ("rate_limit_exceeded", 429), ("service_error", 503)])
async def test_http_rejection_or_unknown_never_retries(placement, response):
    service, wire = placement
    wire.definite_rejection = response
    receipt = await _apply(service, "add_server", group_id=GROUP_ID, server_id=SERVER_ID)
    assert receipt["status"] == ("unknown" if response[1] == 503 else "failed")
    assert len(wire.writes) == 1


async def test_action_with_mismatched_resource_id_cannot_confirm_membership(placement):
    service, wire = placement
    wire.action_resources[0]["id"] = SERVER_ID + 1
    receipt = await _apply(service, "add_server", group_id=GROUP_ID, server_id=SERVER_ID)
    assert receipt["status"] == "unknown" and receipt["action_id"] is None
    wire.assign()
    check = await service.get_placement_group_action_status(receipt)
    assert check["status"] == "unknown" and check["observed"] == "member_present"


async def test_regular_create_passes_selected_group_to_sdk_and_confirms_project_quote(placement):
    service, wire = placement
    confirm = Mock(return_value=True)
    result = await service.create_server(
        "fixture-new", placement_group_id=GROUP_ID, confirm=confirm, wait_until_running=False,
    )
    assert result["id"] == str(SERVER_ID)
    summary = confirm.call_args.args[0]
    assert summary["placement_group"] == result["placement_group"] == {"id": GROUP_ID, "name": "spread-fixture"}
    assert (summary["monthly_price_gross"], summary["currency"]) == ("4.25", "USD")
    assert (summary["image_id"], summary["server_type_id"], summary["location_id"]) == (2, 1, 3)
    assert len(wire.writes) == 1 and wire.writes[0][2]["placement_group"] == GROUP_ID
    assert wire.writes[0][2]["labels"][GROUPED_LAUNCH_LABEL] == summary["marker"] == result["marker"]
    assert ROOT_PASSWORD_FIXTURE not in json.dumps(result)
    assert ROOT_PASSWORD_FIXTURE not in Path(service._config.audit_path).read_text()


async def test_grouped_creation_requires_confirmation_before_provider_access(placement):
    service, wire = placement
    with pytest.raises(HetznerError, match="Review and confirm"):
        await service.create_server("fixture-new", placement_group_id=GROUP_ID)
    assert not wire.requests


@pytest.mark.parametrize("actual_group,drop_reply", [(None, False), (99, False), (GROUP_ID, True)])
async def test_regular_create_preserves_paid_result_without_reissuing(placement, actual_group, drop_reply):
    service, wire = placement
    wire.created_placement = actual_group
    wire.drop_reply = drop_reply
    with pytest.raises(HetznerPlacementCreateIncomplete) as outcome:
        await service.create_server(
            "fixture-new", placement_group_id=GROUP_ID,
            confirm=lambda _: True, wait_until_running=False,
        )
    error = outcome.value
    assert error.status == ("unknown" if drop_reply else "partial")
    assert (error.server_id, error.action_id) == ((None, None) if drop_reply else (SERVER_ID, ACTION_ID))
    assert error.group_id == GROUP_ID and "before retrying" in str(error)
    assert len(wire.writes) == 1
    assert ROOT_PASSWORD_FIXTURE not in str(error)


async def test_regular_create_does_not_report_an_unrelated_action_in_partial_result(placement):
    service, wire = placement
    wire.created_placement = None
    wire.action_resources = [{"type": "server", "id": SERVER_ID + 1}]
    with pytest.raises(HetznerPlacementCreateIncomplete) as outcome:
        await service.create_server(
            "fixture-new", placement_group_id=GROUP_ID,
            confirm=lambda _: True, wait_until_running=False,
        )
    assert outcome.value.server_id == SERVER_ID
    assert outcome.value.action_id is None
    assert len(wire.writes) == 1


async def _launch_fixture_server(
    service: HetznerService, confirm=lambda _: True, *, name: str = "fixture-new",
) -> dict:
    return await service.create_server(
        name, placement_group_id=GROUP_ID, confirm=confirm, wait_until_running=False,
    )


async def test_lost_reply_and_provider_rename_keep_grouped_and_classic_launches_fenced(placement):
    service, wire = placement
    wire.drop_reply = True
    with pytest.raises(HetznerPlacementCreateIncomplete) as first:
        await _launch_fixture_server(service)
    original_marker = first.value.marker
    wire.server["name"] = "renamed-by-provider"
    restarted = HetznerService(replace(service._config))

    with pytest.raises(HetznerError, match="placement-groups launch-status"):
        await _launch_fixture_server(restarted)
    with pytest.raises(HetznerError, match="placement-groups launch-status"):
        await restarted.create_server("fixture-new", wait_until_running=False)
    assert len(wire.writes) == 1

    found = await restarted.get_grouped_server_create_status("fixture-new", marker=original_marker)
    assert found["status"] == "unknown" and found["server_id"] is None and found["action_id"] is None
    assert found["observed_server_id"] == SERVER_ID
    assert found["name"] == "fixture-new" and found["observed_name"] == "renamed-by-provider"
    assert found["marker"] == original_marker
    with pytest.raises(HetznerError, match="placement-groups launch-status"):
        await _launch_fixture_server(restarted)
    assert len(wire.writes) == 1


@pytest.mark.parametrize(('identity', 'stale_alias'), [
    (None, False), ('', False), ('invalid-id', False), (12, False), ('2' * 32, True), ('3' * 32, False),
], ids=[
    'unverified', 'unsaved', 'malformed', 'wrong-type', 'stale-alias', 'fresh-id',
])
async def test_rotated_project_without_verified_identity_cannot_retry_a_grouped_launch(placement, identity, stale_alias):
    service, wire = placement
    wire.drop_reply = True
    with pytest.raises(HetznerPlacementCreateIncomplete) as first:
        await _launch_fixture_server(service)
    wire.server['name'] = 'renamed-by-provider'
    config = replace(
        service._config, recovery_project_id=identity, api_token='fixture-rotated',
    )
    if stale_alias:
        config.observe_recovery_aliases((service._config.recovery_project_id,), 'fixture-placement')
    rotated = HetznerService(config)
    original_requests = list(wire.requests)

    for launch in (
        lambda: rotated.create_server('fixture-new', wait_until_running=False),
        lambda: _launch_fixture_server(rotated),
    ):
        with pytest.raises(HetznerError, match='placement-groups launch-status') as refused:
            await launch()
        assert first.value.marker not in str(refused.value)
        assert 'renamed-by-provider' not in str(refused.value)

    assert wire.requests == original_requests
    assert [request[:2] for request in wire.writes] == [('POST', '/servers')]


async def test_binding_established_after_the_unresolved_launch_cannot_unlock_it(placement):
    service, wire = placement
    wire.drop_reply = True
    with pytest.raises(HetznerPlacementCreateIncomplete):
        await _launch_fixture_server(service)
    wire.server['name'] = 'renamed-by-provider'

    late = HetznerService(replace(
        service._config, recovery_project_id='4' * 32, api_token='fixture-rotation',
    ))
    wire.drop_reply = False
    assert (await _launch_fixture_server(late, name='different-target'))['name'] == 'different-target'
    with pytest.raises(HetznerError, match='placement-groups launch-status'):
        await late.create_server('fixture-new', wait_until_running=False)
    with pytest.raises(HetznerError, match='placement-groups launch-status'):
        await _launch_fixture_server(late)
    assert [request[2]['name'] for request in wire.writes] == ['fixture-new', 'different-target']


@pytest.mark.parametrize('submitted', [True, False])
async def test_classic_and_grouped_launch_share_the_submitted_clone_fence(placement, submitted):
    service, wire = placement
    journal = service._grouped_launch_journal()
    historical = journal.prepare('clone', 'Fixture-New', marker=None, server_id=None, image_id=51, name='Fixture-New')
    if submitted:
        assert journal.claim(historical, 'reviewed-fixture')
        with pytest.raises(HetznerError, match='launch-status') as refused:
            await service.create_server('fixture-new', wait_until_running=False)
        assert historical['marker'] not in str(refused.value)
        with pytest.raises(HetznerError, match='launch-status'):
            await _launch_fixture_server(service)
        assert wire.requests == []
    else:
        assert (await _launch_fixture_server(service))['name'] == 'fixture-new'
        assert [request[:2] for request in wire.writes] == [('POST', '/servers')]


async def test_prepared_marker_is_reused_but_only_one_worker_can_submit(placement):
    service, wire = placement
    prepared = []
    for _ in range(2):
        with pytest.raises(HetznerCreateDeclined):
            await _launch_fixture_server(service, lambda review: prepared.append(review) and False)
    assert prepared[0] == prepared[1]
    assert wire.writes == []
    wire.drop_before_server_acceptance = True
    restarted = HetznerService(replace(service._config))

    outcomes = await asyncio.gather(
        _launch_fixture_server(service), _launch_fixture_server(restarted), return_exceptions=True,
    )
    assert sum(isinstance(outcome, HetznerPlacementCreateIncomplete) for outcome in outcomes) == 1
    assert all(isinstance(outcome, HetznerError) for outcome in outcomes)
    assert wire.writes[0][2]["labels"][GROUPED_LAUNCH_LABEL] == prepared[0]["marker"]
    assert len(wire.writes) == 1

    status = await restarted.get_grouped_server_create_status("fixture-new")
    assert status["status"] == "unknown" and status["server_id"] is None
    with pytest.raises(HetznerError, match="placement-groups launch-status"):
        await _launch_fixture_server(restarted)


async def test_unused_alias_after_rename_and_rotation_cannot_escape_paid_claim(placement):
    service, wire = placement
    other = HetznerService(replace(
        service._config, recovery_project_id="3" * 32, api_token="fixture-other-project",
    ))
    assert (await _launch_fixture_server(other, name="fixture-established"))["id"] == str(SERVER_ID)
    alias_id = "2" * 32
    service._config.observe_recovery_aliases((alias_id,), "fixture-placement")
    wire.drop_before_server_acceptance = True
    with pytest.raises(HetznerPlacementCreateIncomplete):
        await _launch_fixture_server(service)

    alias = HetznerService(replace(
        service._config, label="renamed-alias", recovery_project_id=alias_id, api_token="fixture-rotated",
    ))
    with pytest.raises(HetznerError, match="placement-groups launch-status"):
        await _launch_fixture_server(alias)
    with pytest.raises(HetznerError, match="placement-groups launch-status"):
        await alias.create_server("fixture-new", wait_until_running=False)
    assert len(wire.writes) == 2
    wire.drop_before_server_acceptance = False
    with pytest.raises(HetznerError, match="placement-groups launch-status"):
        await _launch_fixture_server(other)
    assert (await _launch_fixture_server(other, name="fixture-separate"))["id"] == str(SERVER_ID)
    assert [request[3] for request in wire.writes] == [
        "Bearer fixture-other-project", "Bearer fixture-placement", "Bearer fixture-other-project",
    ]


async def test_replacement_credential_needs_known_id_marker_and_two_way_membership(placement):
    service, wire = placement
    wire.created_placement = None
    with pytest.raises(HetznerPlacementCreateIncomplete) as first:
        await _launch_fixture_server(service)
    marker = first.value.marker
    rotated = HetznerService(replace(service._config, api_token="fixture-rotated"))
    wire.server["id"] = SERVER_ID + 1
    wire.assign()
    with pytest.raises(HetznerError, match="original project connection") as blocked:
        await rotated.get_grouped_server_create_status("fixture-new")
    assert marker not in str(blocked.value) and str(SERVER_ID) not in str(blocked.value)
    assert not any(
        request[1] == f"/servers/{SERVER_ID}" and request[3] == "Bearer fixture-rotated"
        for request in wire.requests
    )
    wire.server["id"] = SERVER_ID
    wire.group["servers"] = []
    with pytest.raises(HetznerError, match="original project connection"):
        await rotated.get_grouped_server_create_status("fixture-new")

    wire.assign()
    status = await rotated.get_grouped_server_create_status("fixture-new")
    assert status["status"] == "success" and status["marker"] == marker
    assert len(wire.writes) == 1


async def test_transferred_server_verifies_only_its_specific_receipt(placement):
    service, wire = placement
    wire.created_placement = None
    with pytest.raises(HetznerPlacementCreateIncomplete):
        await _launch_fixture_server(service, name="transferred-fixture")
    transferred = deepcopy(wire.server)
    wire.server["id"] = SERVER_ID + 1
    with pytest.raises(HetznerPlacementCreateIncomplete) as original_only:
        await _launch_fixture_server(service, name="original-only-fixture")

    # A configured slot now points at a new project to which only the first
    # server was transferred. Even identical numeric group IDs are possible
    # in the fixture, so prove that one receipt without granting scope access.
    destination = HetznerService(replace(service._config, api_token="fixture-transfer-destination"))
    wire.server = transferred
    wire.assign()
    known = await destination.get_grouped_server_create_status("transferred-fixture")
    assert known["status"] == "success" and known["server_id"] == SERVER_ID

    with pytest.raises(HetznerError, match="original project connection") as refused:
        await destination.get_grouped_server_create_status("original-only-fixture")
    assert original_only.value.marker not in str(refused.value)
    assert str(SERVER_ID + 1) not in str(refused.value)
    with pytest.raises(HetznerError, match="placement-groups launch-status"):
        await _launch_fixture_server(destination, name="original-only-fixture")
    assert len(wire.writes) == 2


async def test_copied_same_name_marker_cannot_settle_unacknowledged_launch(placement):
    service, wire = placement
    wire.drop_before_server_acceptance = True
    with pytest.raises(HetznerPlacementCreateIncomplete) as first:
        await _launch_fixture_server(service)
    marker = first.value.marker
    wire.server.update(name="fixture-new", labels={GROUPED_LAUNCH_LABEL: marker})
    wire.assign()

    original = await service.get_grouped_server_create_status("fixture-new")
    assert original["status"] == "unknown"
    assert original["server_id"] is None and original["action_id"] is None
    assert original["observed_server_id"] == SERVER_ID

    replacement = HetznerService(replace(service._config, api_token="fixture-rotated"))
    call_count = len(wire.requests)
    with pytest.raises(HetznerError, match="original project connection") as refused:
        await replacement.get_grouped_server_create_status("fixture-new")
    assert marker not in str(refused.value) and str(SERVER_ID) not in str(refused.value)
    assert len(wire.requests) == call_count
    for candidate in (service, replacement):
        with pytest.raises(HetznerError, match="placement-groups launch-status"):
            await _launch_fixture_server(candidate)
        with pytest.raises(HetznerError, match="placement-groups launch-status"):
            await candidate.create_server("fixture-new", wait_until_running=False)
    assert len(wire.writes) == 1


async def test_original_http_acceptance_survives_sdk_deserialization_failure(placement):
    service, wire = placement
    wire.omit_sdk_response_field = True
    with pytest.raises(HetznerPlacementCreateIncomplete) as first:
        await _launch_fixture_server(service)
    assert (first.value.server_id, first.value.action_id) == (SERVER_ID, ACTION_ID)
    assert ROOT_PASSWORD_FIXTURE not in str(first.value)
    restarted = HetznerService(replace(service._config))

    with pytest.raises(HetznerError, match="placement-groups launch-status"):
        await _launch_fixture_server(restarted)
    status = await restarted.get_grouped_server_create_status("fixture-new")
    assert status["accepted"] is True and status["status"] == "success"
    assert (status["server_id"], status["action_id"]) == (SERVER_ID, ACTION_ID)
    assert len(wire.writes) == 1
    journal = config_manager.CONFIG_DIR / "hetzner-image-recovery" / "receipts.sqlite3"
    assert ROOT_PASSWORD_FIXTURE.encode() not in journal.read_bytes()


async def test_name_collision_discovered_after_confirmation_sends_no_paid_request(placement):
    service, wire = placement

    def confirm(_review):
        wire.server["name"] = "fixture-new"
        return True

    with pytest.raises(HetznerError, match="already exists"):
        await _launch_fixture_server(service, confirm)
    assert wire.writes == []


async def test_definite_rejection_releases_claim_and_status_preserves_outcome(placement):
    service, wire = placement
    wire.definite_rejection = ("token_readonly", 403)
    with pytest.raises(HetznerError, match="HTTP 403"):
        await _launch_fixture_server(service)
    status = await service.get_grouped_server_create_status("fixture-new")
    assert status["status"] == "failed" and status["server_id"] is None
    wire.definite_rejection = None
    assert (await _launch_fixture_server(service))["id"] == str(SERVER_ID)
    assert len(wire.writes) == 2


@pytest.mark.parametrize("declined", [False, True])
async def test_regular_create_never_submits_when_declined_or_group_changed(placement, declined):
    service, wire = placement

    def confirm(_summary):
        wire.group["name"] = "renamed"
        return not declined

    error = HetznerCreateDeclined if declined else HetznerError
    message = "cancelled" if declined else "Review server creation again"
    with pytest.raises(error, match=message):
        await service.create_server("fixture-new", placement_group_id=GROUP_ID, confirm=confirm)
    assert wire.writes == []
