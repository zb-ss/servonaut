"""Exercise real SDK HTTP on both the minimum and current hcloud versions."""

from __future__ import annotations

import pytest
from hcloud import APIException, Client
from hcloud.firewalls import FirewallResource, FirewallResourceLabelSelector, FirewallRule

from e2e.harness import fleet, hetzner_firewalls as fixtures
from e2e.harness.fake_providers.hetzner import token_for
from e2e.journeys.hetzner_firewalls import seed_projects
from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_service import HetznerService

pytestmark = pytest.mark.e2e_pr


def _client(providers, project: str) -> Client:
    return Client(token=token_for(project), api_endpoint=providers.hetzner_url)


def _staging_service(state_dir) -> HetznerService:
    return HetznerService(HetznerConfig(
        enabled=True, api_token=token_for(fixtures.STAGING), audit_path=str(state_dir / "audit.jsonl"),
    ), allow_ambient_token=False)


def _selector(expression: str) -> dict:
    return {"type": "label_selector", "label_selector": {"selector": expression}}


def test_sdk_authenticates_and_reads_effective_firewall_assignments(seed, providers):
    seed_projects(seed, providers)
    with pytest.raises(APIException, match="authenticate"):
        _client(providers, "unknown-project").firewalls.get_all()
    primary = _client(providers, fixtures.PRIMARY)
    staged = _client(providers, fixtures.STAGING)
    assert [policy.id for policy in primary.firewalls.get_all()] == [fixtures.SHARED_FIREWALL_ID]
    assert [policy.id for policy in staged.firewalls.get_all()] == [fixtures.SHARED_FIREWALL_ID, fixtures.UNUSED_FIREWALL_ID]
    assert primary.firewalls.get_by_id(fixtures.SHARED_FIREWALL_ID).rules[0].port == "22"
    firewall = staged.firewalls.get_by_id(fixtures.SHARED_FIREWALL_ID)
    assert firewall.rules[0].port == "443"
    direct, selector = firewall.applied_to
    assert direct.server.id == fixtures.STAGING_DIRECT_SERVER_ID
    assert selector.label_selector.selector == fixtures.FIREWALL_SELECTOR
    assert [member.server.id for member in selector.applied_to_resources] == [
        fixtures.STAGING_DIRECT_SERVER_ID, fixtures.STAGING_SELECTED_SERVER_ID,
    ]
    assert [server.id for server in primary.servers.get_all(label_selector=fixtures.FIREWALL_SELECTOR)] == [fleet.HZ_WEB_1.server_id]
    filtered = staged.servers.get_all(label_selector="role in (app,edge),!retired")
    assert [server.id for server in filtered] == [
        fixtures.STAGING_DIRECT_SERVER_ID, fixtures.STAGING_SELECTED_SERVER_ID, fixtures.STAGING_FREE_SERVER_ID,
    ]
    assert providers.mutations("hetzner") == []


def test_sdk_firewall_request_and_reply_shape_for_zero_one_and_several_actions(seed, providers):
    seed_projects(seed, providers)
    client = _client(providers, fixtures.STAGING)
    state = providers.hetzner_projects.get(fixtures.STAGING)
    created = client.firewalls.create(name="example-rules", rules=[])
    assert created.firewall.name == "example-rules" and created.actions == []
    selector = FirewallResource(
        type="label_selector", label_selector=FirewallResourceLabelSelector(selector=fixtures.FIREWALL_SELECTOR),
    )
    (attached,) = created.firewall.apply_to_resources([selector])
    assert attached.command == "apply_firewall" and attached.status == "success"
    state.firewalls.script_next_action(("success", "running", "error"))
    replies = created.firewall.set_rules([FirewallRule(direction="in", protocol="tcp", port="443", source_ips=["192.0.2.0/24"])])
    assert [action.status for action in replies] == ["success", "running", "error"]
    state.firewalls.finish_action(replies[1].id)
    assert client.firewalls.actions.get_by_id(replies[1].id).status == "success"
    assert client.firewalls.actions.get_by_id(replies[2].id).status == "error"
    with pytest.raises(APIException, match="not found"):
        _client(providers, fixtures.PRIMARY).firewalls.actions.get_by_id(replies[1].id)
    assert client.firewalls.get_by_id(created.firewall.id).rules[0].port == "443"
    (removed,) = created.firewall.remove_from_resources([selector])
    assert removed.command == "remove_firewall"
    assert created.firewall.delete()


@pytest.mark.asyncio
async def test_installed_sdk_round_trip_observes_partial_firewall_rule_replacement(seed, providers, journey):
    seed_projects(seed, providers)
    state = providers.hetzner_projects.get(fixtures.STAGING)
    state.firewalls.script_next_action(("success", "running", "error"))
    service = _staging_service(journey.staging)
    arguments = {"firewall_id": fixtures.SHARED_FIREWALL_ID, "rules": []}
    reviewed = await service.prepare_firewall_action("set_rules", **arguments)
    assert reviewed["after"]["rules"] == []
    assert [row["id"] for row in reviewed["affected_servers"]] == [fixtures.STAGING_DIRECT_SERVER_ID, fixtures.STAGING_SELECTED_SERVER_ID]
    initial = await service.apply_firewall_action("set_rules", expected=reviewed, **arguments)
    assert initial["status"] == "partial" and len(initial["actions"]) == 3
    assert {action["status"] for action in initial["actions"]} == {"success", "running", "error"}
    state.firewalls.finish_action(initial["actions"][1]["id"])
    checked = await service.get_firewall_action_status(initial)
    assert checked["status"] == "partial" and checked["observed"]["rules"] == []
    assert [action["status"] for action in checked["actions"]] == ["success", "success", "error"]
    (mutation,) = providers.mutations("hetzner")
    assert (mutation["account"], mutation["body"]) == (fixtures.STAGING, {"rules": []})


def test_single_project_fixtures_only_enable_the_primary_firewall_inventory(seed, providers):
    seed_projects(seed, providers, multi=False)
    primary = _client(providers, fixtures.PRIMARY)
    (firewall,) = primary.firewalls.get_all()
    assert firewall.name == fixtures.SHARED_FIREWALL_NAME and firewall.applied_to == []
    with pytest.raises(APIException, match="authenticate"):
        _client(providers, fixtures.STAGING).firewalls.get_all()


@pytest.mark.asyncio
async def test_firewall_receipt_refuses_members_swapped_between_selectors(seed, providers, journey):
    seed_projects(seed, providers)
    state = providers.hetzner_projects.get(fixtures.STAGING)
    firewall_id = fixtures.SHARED_FIREWALL_ID
    edge, app = fixtures.FIREWALL_SELECTOR, "role=app"
    state.firewalls.seed(firewall_id, "edge-policy", rules=[fixtures.inbound_rule("443")],
                         assignments=[_selector(edge), _selector(app)])
    service = _staging_service(journey.staging)
    arguments = {"firewall_id": firewall_id, "rules": []}
    reviewed = await service.prepare_firewall_action("set_rules", **arguments)
    edge_servers = (fixtures.STAGING_DIRECT_SERVER_ID, fixtures.STAGING_SELECTED_SERVER_ID)
    state.firewalls.script_next_action(
        ("success",), rule_readback_members={edge: (fixtures.STAGING_FREE_SERVER_ID,), app: edge_servers},
    )
    receipt = await service.apply_firewall_action("set_rules", expected=reviewed, **arguments)
    assert receipt["status"] == "partial" and receipt["matches_review"] is False and receipt.get("terminal") is True
    assert receipt["observed"]["effective_server_ids"] == receipt["expected"]["effective_server_ids"]
    assert receipt["observed"]["assignments"] != receipt["expected"]["assignments"]
    assert receipt["actions"][0]["status"] == "success"
    checked = await service.get_firewall_action_status(receipt)
    assert checked["status"] == "partial" and checked["terminal"] is True
    (written,) = providers.mutations("hetzner")
    assert (written["account"], written["api_path"], written["body"]) == (
        fixtures.STAGING, f"/firewalls/{firewall_id}/actions/set_rules", {"rules": []},
    )


@pytest.mark.asyncio
async def test_firewall_reports_same_matching_server_under_both_selectors(seed, providers, journey):
    seed_projects(seed, providers)
    state = providers.hetzner_projects.get(fixtures.STAGING)
    firewall_id = fixtures.SHARED_FIREWALL_ID
    selectors = (fixtures.FIREWALL_SELECTOR, "role in (edge)")
    state.firewalls.seed(firewall_id, "edge-policy", rules=[fixtures.inbound_rule("443")],
                         assignments=[_selector(selector) for selector in selectors])
    client = _client(providers, fixtures.STAGING)
    match_ids = [fixtures.STAGING_DIRECT_SERVER_ID, fixtures.STAGING_SELECTED_SERVER_ID]
    for firewall in (*client.firewalls.get_all(name="edge-policy"), client.firewalls.get_by_id(firewall_id)):
        assert {
            item.label_selector.selector: [member.server.id for member in item.applied_to_resources]
            for item in firewall.applied_to
        } == {selector: match_ids for selector in selectors}
    service = _staging_service(journey.staging)
    arguments = {"firewall_id": firewall_id, "rules": []}
    reviewed = await service.prepare_firewall_action("set_rules", **arguments)
    receipt = await service.apply_firewall_action("set_rules", expected=reviewed, **arguments)
    assert receipt["status"] == "success" and receipt["matches_review"] is True
    assert receipt["observed"]["effective_server_ids"] == match_ids
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("status, code", [(503, "not_found"), (404, "service_error")])
async def test_firewall_delete_waits_for_verified_not_found(seed, providers, journey, status, code):
    seed_projects(seed, providers)
    state = providers.hetzner_projects.get(fixtures.STAGING)
    firewall_id = fixtures.UNUSED_FIREWALL_ID
    state.firewalls.script_deleted_readback(firewall_id, status, code)
    service = _staging_service(journey.staging)
    reviewed = await service.prepare_firewall_action("delete", firewall_id=firewall_id)
    receipt = await service.apply_firewall_action("delete", expected=reviewed, firewall_id=firewall_id)
    assert receipt["status"] == "pending" and receipt["acknowledged"] is True
    assert "observed" not in receipt
    resolved = await service.get_firewall_action_status(receipt)
    assert resolved["status"] == "success" and resolved["observed"] is None
    (written,) = providers.mutations("hetzner")
    assert (written["account"], written["method"], written["api_path"]) == (
        fixtures.STAGING, "DELETE", f"/firewalls/{firewall_id}",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("reported_selector", [None, "role=unreviewed"])
async def test_firewall_selector_action_keeps_only_reviewed_provenance(seed, providers, journey, reported_selector):
    seed_projects(seed, providers)
    state = providers.hetzner_projects.get(fixtures.STAGING)
    state.firewalls.script_next_action(("success",), reported_selector=reported_selector)
    service = _staging_service(journey.staging)
    arguments = {
        "firewall_id": fixtures.UNUSED_FIREWALL_ID,
        "resource": {"type": "label_selector", "selector": fixtures.FIREWALL_SELECTOR},
    }
    reviewed = await service.prepare_firewall_action("apply", **arguments)
    receipt = await service.apply_firewall_action("apply", expected=reviewed, **arguments)
    (raw_action,) = state.actions.values()
    resource = _selector(reported_selector or fixtures.FIREWALL_SELECTOR)
    assert resource in raw_action["resources"]
    assert receipt["matches_review"] is True
    if reported_selector is None:
        assert receipt["status"] == "success" and receipt["actions"][0]["id"] == raw_action["id"]
    else:
        assert receipt["status"] == "unknown" and receipt["actions"] == []
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.asyncio
async def test_unknown_action_resource_remains_unresolved_even_when_rules_match(seed, providers, journey):
    seed_projects(seed, providers)
    state = providers.hetzner_projects.get(fixtures.STAGING)
    state.firewalls.script_next_action(("success",), extra_action_resource={"type": "volume", "id": 123})
    service = _staging_service(journey.staging)
    arguments = {"firewall_id": fixtures.SHARED_FIREWALL_ID, "rules": []}
    expected = await service.prepare_firewall_action("set_rules", **arguments)
    receipt = await service.apply_firewall_action("set_rules", expected=expected, **arguments)
    assert receipt["observed"]["rules"] == [] and receipt["matches_review"] is True
    assert receipt["status"] == "unknown" and receipt.get("terminal") is False
    assert receipt["actions"] == [] and receipt["complete_actions"] is False
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.asyncio
async def test_unresolved_delete_blocks_fresh_alias_reviews_until_verified_absence(seed, providers, journey):
    seed_projects(seed, providers)
    project = providers.hetzner_projects.get(fixtures.STAGING)
    firewall_id = fixtures.UNUSED_FIREWALL_ID
    other = providers.hetzner_projects.get(fixtures.PRIMARY)
    other.firewalls.seed(firewall_id, "unrelated-policy", rules=[])
    service = _staging_service(journey.staging)
    foreign = HetznerService(HetznerConfig(api_token=token_for(fixtures.PRIMARY)), allow_ambient_token=False)
    reviewed = await service.prepare_firewall_action("delete", firewall_id=firewall_id)
    previously_reviewed_elsewhere = await foreign.prepare_firewall_action("delete", firewall_id=firewall_id)
    project.firewalls.script_lost_delete_reply(firewall_id, removed=False)
    receipt = await service.apply_firewall_action("delete", expected=reviewed, firewall_id=firewall_id)
    assert receipt["status"] == "unknown" and receipt.get("terminal") is False
    restarted = _staging_service(journey.staging)
    with pytest.raises(ValueError, match="unresolved"):
        await restarted.prepare_firewall_action("delete", firewall_id=firewall_id)
    with pytest.raises(ValueError, match="unresolved"):
        await foreign.apply_firewall_action("delete", expected=previously_reviewed_elsewhere, firewall_id=firewall_id)
    wrong_scope_reads = providers.requests("hetzner", method="GET", account=fixtures.PRIMARY)
    with pytest.raises(ValueError, match="No pending firewall deletion receipt for this project connection") as foreign_receipt:
        await foreign.get_firewall_action_status(receipt)
    assert receipt["delete_claim"] not in str(foreign_receipt.value)
    for candidate in (firewall_id, firewall_id + 1):
        with pytest.raises(ValueError) as foreign_lookup:
            await foreign.get_firewall_delete_status(candidate)
        assert str(foreign_lookup.value) == str(foreign_receipt.value)
    assert providers.requests("hetzner", method="GET", account=fixtures.PRIMARY) == wrong_scope_reads

    unresolved = await restarted.get_firewall_delete_status(firewall_id)
    assert unresolved["status"] == "unknown" and unresolved["terminal"] is False
    assert unresolved["observed"]["id"] == firewall_id
    assert len(providers.mutations("hetzner")) == 1
    project.firewalls.remove_for_readback(firewall_id)
    resolved = await restarted.get_firewall_delete_status(firewall_id)
    assert resolved["observed"] is None and resolved["terminal"] is True
    assert resolved["status"] == "unknown" and resolved["acknowledged"] is False
    # The unrelated view can be reviewed after the original connection proves absence.
    assert (await foreign.prepare_firewall_action("delete", firewall_id=firewall_id))["before"]["name"] == "unrelated-policy"
    assert len(providers.mutations("hetzner")) == 1
