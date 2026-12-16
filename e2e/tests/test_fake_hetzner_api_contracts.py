"""Exercise Cloud pagination and Robot acknowledgments over authenticated loopback HTTP."""

from __future__ import annotations

import httpx
import pytest
from hcloud import Client

from e2e.harness.fake_providers.hetzner_robot import SeedRobotServer

pytestmark = pytest.mark.e2e_pr


@pytest.mark.parametrize("resource", ["locations", "server_types", "images", "networks", "ssh_keys"])
def test_cloud_list_honors_requested_page_and_size(providers, resource):
    project = providers.hetzner
    if resource == "networks":
        for index in range(3):
            project.seed_network(f"network-{index}", f"10.{index}.0.0/16")
    elif resource == "ssh_keys":
        for index in range(3):
            project.seed_ssh_key(f"key-{index}", f"ssh-ed25519 fixture-{index}")

    sdk = Client(token=project.token, api_endpoint=providers.hetzner_url)
    route_client = getattr(sdk, resource)
    pages = [route_client.get_list(page=page, per_page=1) for page in (1, 2, 3)]

    assert [len(getattr(page, resource)) for page in pages] == [1, 1, 1]
    assert len({getattr(page, resource)[0].id for page in pages}) == 3
    assert [page.meta.pagination.next_page for page in pages] == [2, 3, None]
    reads = providers.requests("hetzner", path=f"/{resource}", account=project.label)
    assert [(read["query"]["page"], read["query"]["per_page"]) for read in reads] == [
        ("1", "1"), ("2", "1"), ("3", "1"),
    ]
    assert not providers.mutations("hetzner")


def test_cloud_ssh_key_default_page_size_and_project_filter(providers):
    project = providers.hetzner
    for index in range(26):
        project.seed_ssh_key(f"key-{index}", f"ssh-ed25519 fixture-{index}")
    other = providers.hetzner_projects.add("other")
    other.seed_ssh_key("key-25", "ssh-ed25519 other-fixture")

    with httpx.Client(
        base_url=providers.hetzner_url, headers={"Authorization": f"Bearer {project.token}"}, trust_env=False,
    ) as client:
        first = client.get("ssh_keys", params={"page": "invalid", "per_page": 51}).raise_for_status().json()
        last = client.get("ssh_keys", params={"page": 2}).raise_for_status().json()
        filtered = client.get("ssh_keys", params={"name": "key-25", "per_page": 1}).raise_for_status().json()

    assert len(first["ssh_keys"]) == 25
    assert first["meta"]["pagination"] == {
        "page": 1, "per_page": 25, "previous_page": None, "next_page": 2, "last_page": 2, "total_entries": 26,
    }
    assert [row["name"] for row in last["ssh_keys"]] == ["key-25"]
    assert last["meta"]["pagination"]["next_page"] is None
    assert filtered["ssh_keys"] == last["ssh_keys"]
    assert filtered["meta"]["pagination"]["total_entries"] == 1
    sdk = Client(token=project.token, api_endpoint=providers.hetzner_url)
    assert len(sdk.ssh_keys.get_all()) == 26


def test_robot_reset_acknowledgment_and_errors_match_the_wire(providers):
    fleet = providers.robot_accounts.add("fixture")
    target = SeedRobotServer(101, "host-1", "192.0.2.51")
    unavailable = SeedRobotServer(102, "host-2", "192.0.2.52", methods=())
    fleet.seed_servers([target, unavailable])
    with httpx.Client(
        base_url=providers.robot_url, auth=(fleet.login.username, fleet.login.password), trust_env=False,
    ) as client:
        capability = client.get(f"reset/{target.number}").raise_for_status().json()["reset"]
        submitted = client.post(f"reset/{target.number}", data={"type": "hw"})
        missing = client.post(f"reset/{target.number}")
        invalid = client.post(f"reset/{target.number}", data={"type": "bad"})
        blocked = client.post(f"reset/{unavailable.number}", data={"type": "hw"})
        fleet.script_reset("rate_limited", retry_after=5)
        limited = client.post(f"reset/{target.number}", data={"type": "hw"})

    assert (capability["server_number"], capability["type"]) == (target.number, ["sw", "hw"])
    assert submitted.status_code == 200
    assert submitted.json() == {"reset": {
        "server_ip": target.ipv4, "server_ipv6_net": target.ipv6_network, "type": "hw",
    }}
    assert missing.status_code == invalid.status_code == 400
    assert missing.json() == {"error": {
        "status": 400, "code": "INVALID_INPUT", "message": "invalid input", "missing": ["type"], "invalid": None,
    }}
    assert invalid.json()["error"]["missing"] is None
    assert invalid.json()["error"]["invalid"] == ["type"]
    assert blocked.status_code == 404 and blocked.json()["error"]["code"] == "RESET_NOT_AVAILABLE"
    assert limited.status_code == 403 and limited.headers["Retry-After"] == "5"
    assert limited.json() == {"error": {
        "status": 403, "code": "RATE_LIMIT_EXCEEDED", "message": "rate limit exceeded",
        "max_request": 50, "interval": 3600,
    }}
    assert fleet.resets == [(target.number, "hw")]
