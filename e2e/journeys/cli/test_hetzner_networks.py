"""Private network journeys through the CLI and the real Hetzner SDK."""

from __future__ import annotations

import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv4Network

import pytest

from e2e.harness import fleet as servers
from e2e.harness import network_fleet as fleet
from e2e.harness.fake_providers.hetzner import token_for
from e2e.harness.fake_providers.hetzner_networks import SeedNetworkMember
from e2e.harness.processes import CliResult
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr]


@pytest.fixture
def networks(cli, journey) -> Callable[..., CliResult]:
    sandbox = journey.new_sandbox()
    fleet.configure_projects(HomeSeeder(sandbox.home))

    def command(*args: str, account: str = fleet.PRIMARY, stdin: str | None = None) -> CliResult:
        return cli(sandbox, "hetzner", "networks", *args, "--account", account, "--json", stdin=stdin)

    return command


def _json(result: CliResult, code: int = 0) -> dict | list:
    assert result.returncode == code, result.describe()
    return json.loads(result.stdout)


def _preview(result: CliResult) -> dict:
    assert result.returncode == 3, result.describe()
    offset = result.stderr.index("{\n")
    return json.JSONDecoder().raw_decode(result.stderr, idx=offset)[0]


def _approved(command: Callable[..., CliResult], *args: str, code: int = 0) -> dict:
    preview = _preview(command(*args))
    return _json(command(*args, "--confirm", preview["confirmation"]), code)


def test_project_inventory_and_delete_review(networks, providers) -> None:
    ids = fleet.seed_networks(providers)
    other = _json(networks("list", account=fleet.SECOND))
    assert [(row["id"], row["name"], row["account"]) for row in other] == [
        (ids.second, fleet.NETWORK_NAME, fleet.SECOND),
    ]
    primary = _json(networks("show", str(ids.primary)))
    assert primary["ip_range"] == fleet.PRIMARY_RANGE
    assert {subnet["ip_range"]: subnet["type"] for subnet in primary["subnets"]} == {
        fleet.CLOUD_SUBNET: "cloud", fleet.LEGACY_SUBNET: "server",
    }
    assert primary["routes"] == [{"destination": fleet.ROUTE_DESTINATION, "gateway": fleet.MEMBER_IP}]
    assert {member["ip"]: member["alias_ips"] for member in primary["members"]} == {
        fleet.MEMBER_IP: [fleet.MEMBER_ALIAS], fleet.LEGACY_IP: [],
    }
    assert fleet.SECONDARY_NETWORK_IP not in {member["ip"] for member in primary["members"]}
    pages = providers.requests("hetzner", method="GET", path=f"/networks/{ids.primary}/members")
    assert [entry["query"]["page"] for entry in pages] == ["1", "2"]

    missing = networks("show", str(ids.primary), account=fleet.SECOND)
    assert missing.returncode != 0, missing.describe()
    delete = ("delete", str(ids.primary))
    preview = _preview(networks(*delete))
    assert preview["network"]["members"] == primary["members"]
    assert networks(*delete, "--confirm", "delete").returncode == 3
    assert providers.mutations("hetzner") == []

    assert _json(networks(*delete, "--confirm", preview["confirmation"]))["status"] == "success"
    deletes = providers.mutations("hetzner")
    assert [(request["method"], request["api_path"], request["account"]) for request in deletes] == [
        ("DELETE", f"/networks/{ids.primary}", fleet.PRIMARY),
    ]
    assert _json(networks("show", str(ids.second), account=fleet.SECOND))["ip_range"] == fleet.SECOND_RANGE


def test_edit_topology_and_attach_explicit_ip(networks, providers) -> None:
    ids = fleet.seed_networks(providers)
    network = str(ids.primary)
    overlapping = providers.hetzner.seed_network(
        "overlapping", "10.32.128.0/17", subnets=[("10.32.128.0/24", fleet.ZONE, "cloud")],
    )
    for args, reason in (
        (("create", "too-small", "--ip-range", "10.96.0.0/25"), "/24"),
        (("add-subnet", network, "--ip-range", "10.32.1.0/25", "--network-zone", fleet.ZONE), "overlap"),
        (("add-subnet", network, "--ip-range", "10.32.3.0/31", "--network-zone", fleet.ZONE), "/30"),
        (("remove-subnet", network, "--ip-range", fleet.LEGACY_SUBNET), "occupies"),
        (("attach", network, "jobs-1"), "not found"),
        (("attach", str(overlapping), servers.HZ_CACHE_1.name), "overlaps a network"),
    ):
        refused = networks(*args)
        assert refused.returncode != 0, refused.describe()
        assert reason in refused.stderr.lower(), refused.describe()
    assert providers.mutations("hetzner") == []

    created = _approved(networks, "create", "private-lab", "--ip-range", "10.96.0.0/24")
    assert created["status"] == "success"
    subnet = (str(created["network_id"]), "--ip-range", "10.96.0.0/30")
    assert _approved(networks, "add-subnet", *subnet, "--network-zone", fleet.ZONE)["status"] == "success"
    subnet_writes = providers.requests("hetzner", method="POST", path="/networks/\\d+/actions/add_subnet")
    assert [request["body"]["type"] for request in subnet_writes] == ["cloud"]

    explicit_ip = "10.32.2.21"
    attach = ("attach", network, fleet.ATTACH_SERVER.name, "--ip", explicit_ip)
    providers.hetzner.plan_network_attachment("rejected")
    rejected = _approved(networks, *attach, code=1)
    assert rejected["status"] == "failed" and rejected["action_id"] is None
    assert providers.hetzner.server(fleet.ATTACH_SERVER.server_id)["private_net"] == []

    attached = _approved(networks, *attach)
    assert attached["status"] == "success"
    assert attached["member"]["ip"] == explicit_ip
    route = (network, "--destination", "198.51.100.0/24", "--gateway", explicit_ip)
    assert _approved(networks, "add-route", *route)["status"] == "success"
    assert _approved(networks, "remove-route", *route)["status"] == "success"
    assert _approved(networks, "detach", network, fleet.ATTACH_SERVER.name)["status"] == "success"

    # The provider can reject a reviewed change after the last topology read.
    providers.hetzner.networks.reject_next_subnet_removal = True
    in_use = _approved(networks, "remove-subnet", *subnet, code=1)
    assert in_use["status"] == "failed" and in_use["action_id"] is None
    assert "resource_in_use" in in_use["error"]
    kept = _json(networks("show", str(created["network_id"])))
    assert [row["ip_range"] for row in kept["subnets"]] == ["10.96.0.0/30"]

    assert _approved(networks, "remove-subnet", *subnet)["status"] == "success"
    assert _json(networks("show", str(created["network_id"])))["subnets"] == []
    assert [request["status"] for request in providers.mutations("hetzner")] == [
        201, 201, 422, 201, 201, 201, 201, 422, 201,
    ]


@pytest.mark.parametrize("outcome", ["pending", "unknown"])
def test_check_submitted_attachment_without_writing_again(networks, providers, outcome: str) -> None:
    ids = fleet.seed_networks(providers)
    server = fleet.ATTACH_SERVER
    providers.hetzner.plan_network_attachment(outcome)
    code = 0 if outcome == "pending" else 1
    args = ("attach", str(ids.primary), server.name)
    receipt = _approved(networks, *args, code=code)
    assert receipt["status"] == outcome
    assert bool(receipt["action_id"]) == (outcome == "pending")
    assert receipt["verification"]
    before = providers.requests("hetzner")
    stale = networks("status", "--receipt", "-", account=fleet.SECOND, stdin=json.dumps(receipt))
    assert stale.returncode != 0 and "match the project" in stale.stderr
    for edited, account in (
        ({**receipt, "account": fleet.SECOND}, fleet.SECOND),
        ({**receipt, "action_id": (receipt["action_id"] or 0) + 1}, fleet.PRIMARY),
    ):
        rejected = networks("status", "--receipt", "-", account=account, stdin=json.dumps(edited))
        assert rejected.returncode != 0 and "cannot be verified" in rejected.stderr, rejected.describe()
    assert providers.requests("hetzner") == before
    duplicate = networks(*args)
    assert duplicate.returncode != 0 and "already has a membership" in duplicate.stderr

    providers.hetzner.settle_network_attachment(ids.primary, server.server_id, ready=False)
    pending = _json(networks("status", "--receipt", "-", stdin=json.dumps(receipt)), code)
    assert pending["status"] == outcome
    assert pending["member"]["status"] == "attaching"
    if outcome == "pending":
        assert pending["action_status"] == "success"
        blocked_route = networks(
            "add-route", str(ids.primary), "--destination", "198.51.100.0/24",
            "--gateway", pending["member"]["ip"],
        )
        assert blocked_route.returncode != 0 and "ready server" in blocked_route.stderr

    providers.hetzner.settle_network_attachment(ids.primary, server.server_id, ready=True)
    ready = _json(networks("status", "--receipt", "-", stdin=json.dumps(pending)), code)
    assert ready["status"] == ("success" if outcome == "pending" else "unknown")
    assert ready["member"]["status"] == "ok"
    assert IPv4Address(ready["member"]["ip"]) in IPv4Network(fleet.CLOUD_SUBNET)
    assert [request["body"] for request in providers.mutations("hetzner")] == [{"network": ids.primary}]


def test_status_refuses_an_account_repointed_to_another_live_project(cli, journey, providers) -> None:
    fleet.seed_networks(providers)
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    fleet.configure_projects(seed)

    def networks(*args: str, stdin: str | None = None) -> CliResult:
        return cli(sandbox, "hetzner", "networks", *args, "--account", fleet.PRIMARY, "--json", stdin=stdin)

    receipt = _approved(networks, "create", "another-private-net", "--ip-range", "10.80.0.0/16")
    assert receipt["status"] == "success"
    before = providers.requests("hetzner")
    other_project = seed.hetzner_account(fleet.SECOND)
    seed.config(hetzner=seed.hetzner_config(api_token=other_project.api_token))

    refused = networks("status", "--receipt", "-", stdin=json.dumps(receipt))
    assert refused.returncode != 0 and "cannot be verified" in refused.stderr, refused.describe()
    assert providers.requests("hetzner") == before

    fleet.configure_projects(seed)
    status = _json(networks("status", "--receipt", "-", stdin=json.dumps(receipt)))
    assert (status["status"], status["network_id"]) == ("success", receipt["network_id"])


def test_attach_uses_only_the_reviewed_subnet(networks, providers) -> None:
    ids = fleet.seed_networks(providers)
    attach = ("attach", str(ids.primary), fleet.ATTACH_SERVER.name, "--subnet")
    invalid = networks(*attach, "10.32.3.0/24")
    assert invalid.returncode != 0 and "subnet" in invalid.stderr.lower(), invalid.describe()
    assert providers.mutations("hetzner") == []

    args = (*attach, fleet.LEGACY_SUBNET)
    preview = _preview(networks(*args))
    assert preview["arguments"]["ip_range"] == fleet.LEGACY_SUBNET
    receipt = _json(networks(*args, "--confirm", preview["confirmation"]))
    assert receipt["status"] == "success" and receipt["member"]["status"] == "ok"
    assert receipt["member"]["subnet"] == fleet.LEGACY_SUBNET
    assert IPv4Address(receipt["member"]["ip"]) in IPv4Network(fleet.LEGACY_SUBNET)
    assert [request["body"] for request in providers.mutations("hetzner")] == [
        {"network": ids.primary, "ip_range": fleet.LEGACY_SUBNET},
    ]


def test_one_confirmation_submits_once_across_concurrent_cli_processes(networks, providers) -> None:
    ids = fleet.seed_networks(providers)
    providers.hetzner.plan_network_attachment("unobserved")
    args = ("attach", str(ids.primary), fleet.ATTACH_SERVER.name)
    confirmation = _preview(networks(*args))["confirmation"]
    confirmed = (*args, "--confirm", confirmation)

    with ThreadPoolExecutor(max_workers=2) as pool:
        competing = [pool.submit(networks, *confirmed) for _ in range(2)]
        results = sorted((entry.result() for entry in competing), key=lambda entry: entry.returncode)

    submitted, refused = results
    assert _json(submitted, code=1)["status"] == "unknown"
    assert refused.returncode == 3 and "already used" in refused.stderr, refused.describe()
    replay = networks(*confirmed)
    assert replay.returncode == 3 and "already used" in replay.stderr, replay.describe()
    requests = providers.mutations("hetzner")
    assert [(row["method"], row["body"]) for row in requests] == [("POST", {"network": ids.primary})]


def test_provider_readonly_token_can_inspect_and_cannot_delete(cli, journey, providers) -> None:
    ids = fleet.seed_networks(providers)
    readonly_token = f"{token_for(fleet.SECOND)}-readonly"
    providers.hetzner_projects.add_readonly_token(fleet.SECOND, readonly_token)
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    account = seed.hetzner_account(fleet.SECOND, api_token=readonly_token)
    seed.config(hetzner=seed.hetzner_config(accounts=[account]))

    def scoped(*args: str) -> CliResult:
        return cli(sandbox, "hetzner", "networks", *args, "--account", fleet.SECOND, "--json")

    before = _json(scoped("show", str(ids.second)))
    assert before["members"][0]["ip"] == fleet.SECOND_IP
    refusal = _approved(scoped, "delete", str(ids.second), code=1)
    assert refusal["status"] == "failed" and refusal["action_id"] is None
    assert "token_readonly" in refusal["error"]
    assert _json(scoped("show", str(ids.second))) == before
    requests = providers.requests("hetzner")
    assert {request["account"] for request in requests} == {fleet.SECOND}
    assert [(r["method"], r["status"], r["api_path"]) for r in providers.mutations("hetzner")] == [
        ("DELETE", 403, f"/networks/{ids.second}"),
    ]


def test_network_delete_refuses_a_gap_in_the_member_listing(networks, providers) -> None:
    project = providers.hetzner
    cidr = "10.32.1.0/24"
    network_id = project.seed_network(
        "private-lab", "10.32.0.0/16", subnets=[(cidr, fleet.ZONE, "cloud")],
        members=[
            SeedNetworkMember(110 + i, f"10.32.1.{10 + i}", cidr, type="load_balancer")
            for i in range(3)
        ],
    )
    project.networks.member_page_size = 1
    project.networks.skip_member_page = True

    refused = networks("delete", str(network_id))
    assert refused.returncode != 0 and "pagination" in refused.stderr.lower(), refused.describe()
    pages = providers.requests("hetzner", path=f"/networks/{network_id}/members")
    assert [request["query"]["page"] for request in pages] == ["1"]
    assert providers.mutations("hetzner") == []
