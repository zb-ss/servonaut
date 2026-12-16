"""Exercise placement provider models and HTTP routing with the actual SDK."""
from __future__ import annotations

import pytest

from e2e.harness import placement_fleet as pf
from e2e.harness.fake_providers.hetzner import token_for
from e2e.harness.fake_providers.hetzner_placement import ADD, REMOVE, PlacementOutcome

hcloud = pytest.importorskip("hcloud")
pytestmark = pytest.mark.e2e_pr


def test_sdk_reads_paginated_groups_and_checks_server_only_actions(providers):
    pf.seed_placement_projects(providers)
    staging = providers.hetzner_projects.get(pf.STAGING)
    staging.placement_groups.page_size = 1
    staging.script_placement_outcome(ADD, PlacementOutcome(pending=True))
    sdk = hcloud.Client(token=token_for(pf.STAGING), api_endpoint=providers.hetzner_url)
    groups = {group.id: group for group in sdk.placement_groups.get_all()}
    assert set(groups) == {pf.STAGING_SOURCE.group_id, pf.STAGING_TARGET.group_id}
    source, target = groups[pf.STAGING_SOURCE.group_id], groups[pf.STAGING_TARGET.group_id]
    assert source.servers == [pf.STOPPED_GROUPED.server_id]
    assert target.servers == []
    server = sdk.servers.get_by_id(pf.STOPPED_FREE.server_id)
    # Match the production adapter's numeric wire ID. Older SDK helpers stringify it.
    submitted = sdk.request(
        method="POST", url=f"/servers/{server.id}/actions/{ADD}",
        json={"placement_group": target.id},
    )["action"]
    pending = sdk.servers.actions.get_by_id(submitted["id"])
    assert pending.status == "running"
    assert pending.resources == [{"type": "server", "id": server.id}]
    assert sdk.placement_groups.get_by_id(target.id).servers == []
    assert sdk.servers.actions.get_by_id(pending.id).status == "running"
    staging.finish_placement_action(pending.id)
    assert sdk.servers.actions.get_by_id(pending.id).status == "success"
    assert sdk.placement_groups.get_by_id(target.id).servers == [server.id]

    removed = sdk.servers.remove_from_placement_group(server)
    assert removed.status == "success"
    assert sdk.placement_groups.get_by_id(target.id).servers == []
    writes = providers.requests("hetzner", method="POST")
    assert [(request["account"], request["api_path"], request["body"]) for request in writes] == [
        (pf.STAGING, f"/servers/{server.id}/actions/{ADD}", {"placement_group": target.id}),
        (pf.STAGING, f"/servers/{server.id}/actions/{REMOVE}", None),
    ]


def test_sdk_can_create_and_delete_empty_group_and_read_only_token_refuses_write(providers):
    readonly = providers.add_hetzner_project("read-only")
    readonly.read_only = True
    sdk = hcloud.Client(token=token_for("read-only"), api_endpoint=providers.hetzner_url)
    assert sdk.placement_groups.get_all() == []
    with pytest.raises(hcloud.APIException) as exc:
        sdk.placement_groups.create(name="spread-new", type="spread")
    assert exc.value.code == "token_readonly"
    assert readonly.placement_groups.groups == {}

    readonly.read_only = False
    created = sdk.placement_groups.create(name="spread-new", type="spread")
    assert created.action is None
    assert sdk.placement_groups.get_by_id(created.placement_group.id).type == "spread"
    assert sdk.placement_groups.delete(created.placement_group)
    assert sdk.placement_groups.get_all() == []


@pytest.mark.asyncio
async def test_service_sends_numeric_group_id_via_the_real_sdk_on_all_versions(providers, seed):
    from servonaut.services.hetzner_service import HetznerService

    pf.seed_placement_projects(providers)
    config = seed.hetzner_config(
        api_token=token_for(pf.STAGING),
        label=pf.STAGING,
        cache_path=str(seed.data_dir / "placement-instances.json"),
        audit_path=str(seed.data_dir / "placement-audit.jsonl"),
    )
    service = HetznerService(config, allow_ambient_token=False)
    args = {"group_id": pf.STAGING_TARGET.group_id, "server_id": pf.STOPPED_FREE.server_id}
    preview = await service.prepare_placement_group_action("add_server", **args)
    receipt = await service.apply_placement_group_action("add_server", expected=preview, **args)
    assert receipt["status"] == "success"
    posts = providers.requests("hetzner", method="POST")
    assert [(entry["account"], entry["body"]) for entry in posts] == [
        (pf.STAGING, {"placement_group": pf.STAGING_TARGET.group_id}),
    ]
    assert type(posts[0]["body"]["placement_group"]) is int


@pytest.mark.asyncio
async def test_disposable_group_member_rejects_group_drift_after_confirmation(providers, seed):
    from servonaut.services.accounts import AccountRegistry
    from servonaut.services.hetzner_service import HetznerError

    pf.seed_placement_projects(providers)
    staging = providers.hetzner_projects.get(pf.STAGING)
    staging.seed_ssh_key(*pf.DEPLOY_KEY)
    config = seed.config(hetzner=seed.hetzner_config(accounts=[seed.hetzner_account(pf.STAGING)]))
    service = AccountRegistry(config).service("hetzner", pf.STAGING)
    group_id = pf.STAGING_TARGET.group_id

    def approve(summary):
        assert summary["disposable"] is True and summary["placement_group"]["name"] == pf.STAGING_TARGET.name
        staging.placement_groups.groups[group_id]["name"] = "renamed-group"
        return True

    with pytest.raises(HetznerError, match="placement group changed. Review server creation again"):
        await service.create_server(
            name="temporary-member", server_type="cx23", image="debian-12", location="fsn1",
            ssh_keys=[pf.DEPLOY_KEY[0]], placement_group_id=group_id, disposable=True, confirm=approve,
        )
    reads = providers.requests("hetzner", method="GET", path=f"/placement_groups/{group_id}", account=pf.STAGING)
    assert len(reads) == 2
    assert providers.mutations("hetzner") == []
