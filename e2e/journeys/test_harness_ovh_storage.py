"""Self-tests for the OVH block-storage routes and the sandbox's seeded data.

The block-storage screen creates, attaches and detaches volumes; the fake
answers those calls the way the API does and keeps the volume list in step,
so a person walking the sandbox sees what they just did. The sandbox seeds
volumes, IPs routed to servers and two findings for the same reason.
"""

from __future__ import annotations

import pytest

from e2e.harness import fleet
from e2e.harness.fake_cloud.routes_findings import FindingsCloud
from e2e.harness.fake_providers import ovh as fake_ovh
from e2e.sandbox.scenarios import ScenarioSeeder

pytestmark = [pytest.mark.e2e_pr]

PROJECT = fleet.OVH_PROJECT_ID
INSTANCE = fleet.OVH_BATCH_1.instance_id


def _client():
    import ovh

    credentials = fake_ovh.PRIMARY_CREDENTIALS
    return ovh.Client(
        endpoint="ovh-eu",
        application_key=credentials.application_key,
        application_secret=credentials.application_secret,
        consumer_key=credentials.consumer_key,
    )


def test_volumes_are_created_attached_and_detached(providers):
    fleet.seed_provider_fleet(providers, hetzner=False)
    client = _client()
    path = f"/cloud/project/{PROJECT}/volume"

    created = client.post(path, name="scratch-1", size=30, region="GRA7", type="classic")
    assert created["status"] == "available" and created["attachedTo"] == []
    assert [v["name"] for v in client.get(path)] == ["scratch-1"]

    attached = client.post(f"{path}/{created['id']}/attach", instanceId=INSTANCE)
    assert attached["status"] == "in-use" and attached["attachedTo"] == [INSTANCE]
    assert client.get(path)[0]["attachedTo"] == [INSTANCE]

    detached = client.post(f"{path}/{created['id']}/detach", instanceId=INSTANCE)
    assert detached["status"] == "available" and detached["attachedTo"] == []


def test_a_recreated_volume_never_reuses_a_deleted_volumes_id(providers):
    fleet.seed_provider_fleet(providers, hetzner=False)
    client = _client()
    path = f"/cloud/project/{PROJECT}/volume"
    create = {"size": 10, "region": "GRA7", "type": "classic"}
    first = client.post(path, name="a", **create)["id"]
    second = client.post(path, name="b", **create)["id"]
    client.delete(f"{path}/{first}")
    third = client.post(path, name="b", **create)["id"]
    assert len({first, second, third}) == 3
    assert {v["id"] for v in client.get(path) if v["name"] == "b"} == {second, third}


def test_attaching_to_an_unknown_instance_or_volume_is_refused(providers):
    import ovh

    fleet.seed_provider_fleet(providers, hetzner=False)
    volume_id = providers.ovh.seed_volume(PROJECT, "data-1", 50)
    client = _client()
    path = f"/cloud/project/{PROJECT}/volume"

    with pytest.raises(ovh.exceptions.ResourceNotFoundError):
        client.post(f"{path}/{volume_id}/attach", instanceId="missing")
    with pytest.raises(ovh.exceptions.ResourceNotFoundError):
        client.post(f"{path}/no-such-volume/attach", instanceId=INSTANCE)


def test_the_sandbox_seeds_volumes_and_routed_ips(providers):
    fleet.seed_provider_fleet(providers, hetzner=False)
    seeder = ScenarioSeeder.__new__(ScenarioSeeder)
    seeder.providers = providers
    seeder._seed_ovh_storage_and_ips()
    client = _client()

    volumes = {v["name"]: v for v in client.get(f"/cloud/project/{PROJECT}/volume")}
    assert volumes["data-1"]["attachedTo"] == []
    assert volumes["logs-1"]["attachedTo"] == [INSTANCE]
    routed = {ip: client.get(f"/ip/{ip.replace('/', '%2F')}")["routedTo"] for ip in client.get("/ip")}
    assert routed["1.2.3.4/32"] == {"serviceName": fleet.OVH_VPS_MAIL_1.service_name}
    assert routed["3.4.5.6/32"] is None


def test_the_sandbox_seeds_two_open_findings():
    class _Cloud:
        findings = FindingsCloud()

    seeder = ScenarioSeeder.__new__(ScenarioSeeder)
    seeder.fake_cloud = _Cloud()
    server = type("Entry", (), {"instance_id": "custom-web-1"})()
    seeder._seed_findings(server)

    rows = {row["rule"]: row for row in _Cloud.findings.listing({})["findings"]}
    assert set(rows) == {"auth_bruteforce_ip", "ip_flood"}
    assert all(row["status"] == "detected" for row in rows.values())
    ssh = rows["auth_bruteforce_ip"]
    assert ssh["instance_id"] == "custom-web-1"
    assert ssh["remediations"][0]["action"] == "block_ip"
    # The flood's rate limit lists its rates, so the card offers a choice.
    (rate_limit,) = rows["ip_flood"]["remediations"]
    assert rate_limit["action"] == "rate_limit"
    assert rate_limit["params"][0]["enum"] == ["500", "2000", "10000"]