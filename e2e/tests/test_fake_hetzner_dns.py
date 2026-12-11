"""Exercise project-bound DNS reviews and writes against the HTTP fake."""
from __future__ import annotations

import asyncio
import json
import sqlite3
from contextlib import closing
from typing import Any

import pytest
from hcloud import Client

from e2e.harness import hetzner_dns as data
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, token_for
from e2e.harness.fake_providers.hetzner_dns import make_zone
from servonaut.config import manager
from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_dns import DNSReviewChanged
from servonaut.services.hetzner_dns_api import DNSRequestError
from servonaut.services.hetzner_service import HETZNER_API_URL_ENV, HetznerService

pytestmark = pytest.mark.e2e_pr
STAGING = "staging"
_RRSET = {"zone": data.ZONE_NAME, "name": "@", "record_type": "TXT"}


@pytest.fixture
def dns(
    providers: FakeProviders, journey, monkeypatch: pytest.MonkeyPatch,
) -> tuple[FakeProviders, HetznerService, HetznerService]:
    staging = providers.add_hetzner_project(STAGING)
    data.seed_dns(providers.hetzner, staging)
    monkeypatch.setenv(HETZNER_API_URL_ENV, providers.hetzner_url)
    monkeypatch.setattr(manager, "CONFIG_DIR", journey.staging / "config")

    def service(label: str) -> HetznerService:
        return HetznerService(
            HetznerConfig(label=label, api_token=token_for(label), audit_path=str(journey.staging / "hetzner-audit.jsonl")),
            allow_ambient_token=False,
        )

    return providers, service(PRIMARY_LABEL), service(STAGING)


def _preview(service: HetznerService, operation: str, **args: Any) -> dict:
    return asyncio.run(service.prepare_dns_action(operation, **args))


def _apply(service: HetznerService, operation: str, review: dict, **args: Any) -> dict:
    return asyncio.run(service.apply_dns_action(operation, expected=review, **args))


def _submit(service: HetznerService, operation: str, **args: Any) -> dict:
    return _apply(service, operation, _preview(service, operation, **args), **args)


def _restore_name_keyed_journal(*, with_endpoint: bool) -> None:
    metadata_schema = ", endpoint TEXT, zone_id INTEGER, zone_name TEXT" if with_endpoint else ""
    with closing(sqlite3.connect(manager.CONFIG_DIR / "hetzner-dns-receipts.sqlite3")) as db, db:
        rows = db.execute("SELECT scope, receipt, endpoint, zone_id, zone_name FROM active").fetchall()
        db.execute("ALTER TABLE active RENAME TO with_submission_key")
        db.execute(f"""CREATE TABLE active (scope TEXT, zone_key TEXT, receipt TEXT NOT NULL
            {metadata_schema}, PRIMARY KEY (scope, zone_key))""")
        for scope, receipt, *metadata in rows:
            original = (scope, json.loads(receipt)["zone_key"], receipt)
            if with_endpoint:
                db.execute("INSERT INTO active VALUES (?, ?, ?, ?, ?, ?)", (*original, *metadata))
            else:
                db.execute("INSERT INTO active VALUES (?, ?, ?)", original)
        db.execute("DROP TABLE with_submission_key")


def test_dns_inventory_is_paginated_and_secondary_remains_read_only(dns: tuple) -> None:
    providers, primary, staging = dns
    zones = asyncio.run(primary.list_dns_zones())
    assert [zone["id"] for zone in zones] == [data.PRIMARY_ZONE_ID, data.SECONDARY_ZONE_ID]
    requests = providers.requests("hetzner", account=PRIMARY_LABEL, path="/zones")
    assert [row["query"]["page"] for row in requests] == ["1", "2"]
    assert asyncio.run(staging.get_dns_zone(data.ZONE_NAME))["id"] == data.STAGING_ZONE_ID
    assert asyncio.run(primary.get_dns_zone(data.ZONE_NAME))["id"] == data.PRIMARY_ZONE_ID
    assert len(asyncio.run(staging.list_dns_rrsets(data.ZONE_NAME))) == 2
    nameserver = providers.hetzner.dns.zones[data.SECONDARY_ZONE_ID]["primary_nameservers"][0]
    nameserver["tsig_key"] = "synthetic-dns-field"
    secondary = asyncio.run(primary.get_dns_zone(data.SECONDARY_ZONE_ID))
    assert secondary["mode"] == "secondary" and secondary["status"] == "updating"
    assert secondary["transfer_status"] is None
    assert secondary["primary_nameservers"] == [{"address": "198.51.100.7", "port": 53}]
    with pytest.raises(ValueError, match="Secondary zones are read-only"):
        _preview(primary, "delete_zone", zone=data.SECONDARY_ZONE_ID)
    assert providers.mutations("hetzner") == []


def test_dns_wire_preserves_apex_txt_siblings_comments_and_null_ttl(dns: tuple) -> None:
    providers, primary, staging = dns
    args = {**_RRSET, "old_value": data.STAGING_TXT["value"], "record": {"value": '"service=new"'}}
    reviewed = _preview(staging, "edit_record", **args)
    assert reviewed["zone"]["id"] == data.STAGING_ZONE_ID
    assert data.STAGING_SIBLING_TXT in reviewed["before"]["records"] and data.STAGING_SIBLING_TXT in reviewed["after"]["records"]
    assert reviewed["changes"]["added"] == [{"value": '"service=new"', "comment": data.STAGING_TXT["comment"]}]
    edited = _apply(staging, "edit_record", reviewed, **args)
    assert edited["status"] == "success"
    assert edited["observed"]["records"] == reviewed["after"]["records"]
    inherited = _submit(staging, "set_rrset_ttl", **_RRSET, ttl=None)
    assert inherited["status"] == "success" and inherited["observed"]["ttl"] is None
    assert inherited["observed"]["effective_ttl"] == 900
    assert asyncio.run(primary.get_dns_rrset(**_RRSET))["records"] == [data.MAIN_TXT]
    edit, ttl = providers.mutations("hetzner")
    assert edit["account"] == ttl["account"] == STAGING
    assert edit["api_path"] == f"/zones/{data.STAGING_ZONE_ID}/rrsets/@/TXT/actions/set_records"
    assert edit["body"]["records"] == reviewed["after"]["records"]
    assert ttl["api_path"].endswith("/rrsets/@/TXT/actions/change_ttl")
    assert ttl["body"] == {"ttl": None}


def test_dns_narrow_add_remove_and_zone_ttl_wire_paths(dns: tuple) -> None:
    providers, primary, _ = dns
    record = {"value": '"another"', "comment": "Another value"}
    added = _submit(primary, "add_record", **_RRSET, record=record)
    assert added["status"] == "success" and record in added["observed"]["records"]
    removed = _submit(primary, "remove_record", **_RRSET, value=record["value"])
    assert removed["status"] == "success" and removed["observed"]["records"] == [data.MAIN_TXT]
    adjusted = _submit(primary, "set_zone_ttl", zone=data.ZONE_NAME, ttl=450)
    assert adjusted["status"] == "success" and adjusted["observed"]["ttl"] == 450
    assert asyncio.run(primary.get_dns_rrset(**_RRSET))["effective_ttl"] == 450
    endpoint = f"/zones/{data.PRIMARY_ZONE_ID}"
    assert [(row["api_path"], row["body"]) for row in providers.mutations("hetzner")] == [
        (endpoint + "/rrsets/@/TXT/actions/add_records", {"records": [record]}),
        (endpoint + "/rrsets/@/TXT/actions/remove_records", {"records": [{"value": record["value"]}]}),
        (endpoint + "/actions/change_ttl", {"ttl": 450}),
    ]


def test_dns_distinguishes_empty_inventory_from_provider_failure(dns: tuple) -> None:
    providers, _, staging = dns
    project = providers.hetzner_projects.get(STAGING)
    project.dns.zones.clear()
    assert asyncio.run(staging.list_dns_zones()) == []
    project.dns.fail_with = 503
    with pytest.raises(DNSRequestError, match="HTTP 503"):
        asyncio.run(staging.list_dns_zones())
    assert providers.mutations("hetzner") == []


def test_dns_wrong_project_and_sibling_drift_both_refuse_without_post(dns: tuple) -> None:
    providers, primary, staging = dns
    args = {**_RRSET, "records": [{"value": '"replace"', "comment": None}]}
    review = _preview(staging, "set_records", **args)
    with pytest.raises(ValueError, match="original project"):
        _apply(primary, "set_records", review, **args)
    state = providers.hetzner_projects.get(STAGING).dns
    state.rrsets[data.STAGING_ZONE_ID][("@", "TXT")]["records"][0]["comment"] = "Concurrent change"
    with pytest.raises(DNSReviewChanged, match="comments changed"):
        _apply(staging, "set_records", review, **args)
    with pytest.raises(ValueError, match="change protection"):
        _preview(primary, "set_rrset_ttl", zone=data.PRIMARY_ZONE_ID, name="www", record_type="A", ttl=600)
    assert providers.mutations("hetzner") == []
    assert not asyncio.run(staging.list_pending_dns_actions())


def test_dns_zone_and_record_set_deletion_have_independent_scoped_reviews(dns: tuple) -> None:
    providers, primary, _ = dns
    created = _submit(primary, "create_zone", name="test-zone.example", ttl=120)
    assert created["status"] == "success"
    zone_id = created["zone_id"]
    args = {"zone": zone_id, "name": "mail", "record_type": "TXT"}
    assert _submit(primary, "create_rrset", **args, records=[{"value": '"mail"'}])["status"] == "success"
    with pytest.raises(ValueError, match="final value"):
        _preview(primary, "remove_record", **args, value='"mail"')
    assert _submit(primary, "protect_rrset", **args, change=True)["status"] == "success"
    with pytest.raises(ValueError, match="change protection"):
        _preview(primary, "delete_rrset", **args)
    assert _submit(primary, "protect_rrset", **args, change=False)["status"] == "success"
    assert _submit(primary, "delete_rrset", **args)["status"] == "success"
    assert _submit(primary, "protect_zone", zone=zone_id, delete=True)["status"] == "success"
    with pytest.raises(ValueError, match="zone deletion protection"):
        _preview(primary, "delete_zone", zone=zone_id)
    assert _submit(primary, "protect_zone", zone=zone_id, delete=False)["status"] == "success"
    review = _preview(primary, "delete_zone", zone=zone_id)
    assert {row["record_type"] for row in review["affected_rrsets"]} == {"NS", "SOA"}
    assert _apply(primary, "delete_zone", review, zone=zone_id)["status"] == "success"
    paths = [row["api_path"] for row in providers.mutations("hetzner") if row["method"] == "DELETE"]
    assert paths == [f"/zones/{zone_id}/rrsets/mail/TXT", f"/zones/{zone_id}"]


def test_dns_pending_receipt_checks_causal_id_and_fences_other_changes(dns: tuple) -> None:
    providers, primary, staging = dns
    project = providers.hetzner_projects.get(STAGING)
    project.dns.script_next_action("set_rrset_records", "running")
    args = {**_RRSET, "records": [{"value": '"confirmed"'}]}
    pending = _submit(staging, "set_records", **args)
    assert pending["status"] == "pending" and pending["accepted"] is True
    assert asyncio.run(staging.list_pending_dns_actions()) == [pending]
    assert not asyncio.run(primary.list_pending_dns_actions())
    with pytest.raises(ValueError, match="unresolved"):
        _submit(staging, "set_rrset_ttl", **_RRSET, ttl=None)
    with pytest.raises(ValueError, match="original project"):
        asyncio.run(primary.get_dns_action_status(pending))
    modified = {**pending, "actions": [{**pending["actions"][0], "id": pending["actions"][0]["id"] + 1}]}
    with pytest.raises(ValueError, match="original project"):
        asyncio.run(staging.get_dns_action_status(modified))
    action_id = pending["actions"][0]["id"]
    project.dns.finish_action(action_id)
    completed = asyncio.run(staging.get_dns_action_status({**pending, "account": STAGING}))
    assert completed["status"] == "success" and completed["observed"]["records"] == [
        {**args["records"][0], "comment": None},
    ]
    assert not asyncio.run(staging.list_pending_dns_actions())
    assert len(providers.mutations("hetzner")) == 1
    paths = [row["api_path"] for row in providers.requests("hetzner", method="GET", path=r"/zones/actions/\d+")]
    assert paths and set(paths) == {f"/zones/actions/{action_id}"}


def test_dns_pending_create_fences_writes_by_the_returned_zone_id(dns: tuple) -> None:
    providers, primary, _ = dns
    state = providers.hetzner.dns
    state.script_next_action("create_zone", "running")
    created = _submit(primary, "create_zone", name="pending.example", ttl=120)
    assert created["status"] == "pending"
    # The zone may become visible while the external action is still running.
    state.add_zone(make_zone(created["zone_id"], "pending.example", ttl=120), [])
    args = {"zone": created["zone_id"], "name": "@", "record_type": "A", "records": [{"value": "192.0.2.30"}]}
    with pytest.raises(ValueError, match="unresolved"):
        _submit(primary, "create_rrset", **args)
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.parametrize("legacy_journal", [False, True])
def test_dns_zone_fence_survives_credential_rotation_with_private_receipts(dns: tuple, legacy_journal: bool) -> None:
    providers, original, staging = dns
    state = providers.hetzner
    state.dns.script_next_action("change_rrset_ttl", "dropped")
    lost = _submit(original, "set_rrset_ttl", **_RRSET, ttl=120)
    assert lost["zone_id"] == data.PRIMARY_ZONE_ID and lost["status"] == "unknown"
    if legacy_journal:
        _restore_name_keyed_journal(with_endpoint=False)
    token = token_for("refreshed-config")
    state.token = token
    replacement = HetznerService(HetznerConfig(api_token=token, label=PRIMARY_LABEL), allow_ambient_token=False)
    assert asyncio.run(replacement.list_pending_dns_actions()) == []
    with pytest.raises(ValueError, match="original project"):
        asyncio.run(replacement.get_dns_action_status(lost))
    with pytest.raises(ValueError, match="unresolved"):
        _submit(replacement, "set_rrset_ttl", **_RRSET, ttl=600)

    result = _submit(staging, "set_rrset_ttl", **_RRSET, ttl=600)
    assert result["status"] == "success" and result["zone_id"] == data.STAGING_ZONE_ID
    state.token = token_for(PRIMARY_LABEL)
    status = asyncio.run(original.get_dns_action_status(lost))
    assert status["status"] == "unknown" and status["observed"]["ttl"] == 120
    assert [row["account"] for row in providers.mutations("hetzner")] == [PRIMARY_LABEL, STAGING]


@pytest.mark.parametrize("legacy_journal", [False, True])
def test_dns_replaced_zone_has_separate_receipt_under_original_credential(dns: tuple, legacy_journal: bool) -> None:
    providers, primary, _ = dns
    state = providers.hetzner.dns
    state.script_next_action("change_ttl", "running")
    original = _submit(primary, "set_zone_ttl", zone=data.PRIMARY_ZONE_ID, ttl=120)
    assert original["status"] == "pending"
    if legacy_journal:
        _restore_name_keyed_journal(with_endpoint=True)

    state.zones.pop(data.PRIMARY_ZONE_ID)
    state.rrsets.pop(data.PRIMARY_ZONE_ID)
    replacement_id = data.PRIMARY_ZONE_ID + 100
    state.add_zone(make_zone(replacement_id, data.ZONE_NAME), [])
    state.script_next_action("change_ttl", "running")
    replacement = _submit(primary, "set_zone_ttl", zone=replacement_id, ttl=450)
    assert replacement["status"] == "pending" and replacement["zone_id"] == replacement_id
    with pytest.raises(ValueError, match="unresolved"):
        _submit(primary, "set_zone_ttl", zone=replacement_id, ttl=900)

    original_action = original["actions"][0]["id"]
    replacement_action = replacement["actions"][0]["id"]
    assert {row["zone_id"] for row in asyncio.run(primary.list_pending_dns_actions())} == {data.PRIMARY_ZONE_ID, replacement_id}
    state.finish_action(original_action, status="error")
    failed = asyncio.run(primary.get_dns_action_status(original))
    assert failed["status"] == "failed" and failed["actions"][0]["id"] == original_action
    (remaining,) = asyncio.run(primary.list_pending_dns_actions())
    assert remaining["submission_id"] == replacement["submission_id"]
    assert remaining["actions"][0]["id"] == replacement_action
    state.finish_action(replacement_action)
    completed = asyncio.run(primary.get_dns_action_status(replacement))
    assert completed["status"] == "success" and completed["observed"]["ttl"] == 450
    assert not asyncio.run(primary.list_pending_dns_actions())
    assert [row["api_path"] for row in providers.mutations("hetzner")] == [
        f"/zones/{data.PRIMARY_ZONE_ID}/actions/change_ttl", f"/zones/{replacement_id}/actions/change_ttl",
    ]


def test_dns_concurrent_profiles_can_claim_the_same_zone_only_once(dns: tuple) -> None:
    providers, primary, _ = dns
    label = "alternate"
    alias = providers.add_hetzner_project(label)
    alias.dns = providers.hetzner.dns
    alternate = HetznerService(HetznerConfig(label=label, api_token=token_for(label)), allow_ambient_token=False)
    alias.dns.script_next_action("change_rrset_ttl", "running")
    args = {**_RRSET, "ttl": 120}

    async def submit_both():
        services = (primary, alternate)
        reviews = await asyncio.gather(*(service.prepare_dns_action("set_rrset_ttl", **args) for service in services))
        return await asyncio.gather(*(
            service.apply_dns_action("set_rrset_ttl", expected=review, **args)
            for service, review in zip(services, reviews)
        ), return_exceptions=True)

    outcomes = asyncio.run(submit_both())
    (receipt,) = [outcome for outcome in outcomes if isinstance(outcome, dict)]
    (blocked,) = [outcome for outcome in outcomes if isinstance(outcome, ValueError)]
    assert receipt["status"] == "pending" and "unresolved" in str(blocked)
    assert len(providers.mutations("hetzner")) == 1


def test_dns_unresolved_create_fences_its_name_only_on_its_endpoint(dns: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    providers, primary, staging = dns
    name = "unsettled.example"
    providers.hetzner.dns.script_next_action("create_zone", "dropped")
    lost = _submit(primary, "create_zone", name=name)
    assert lost["status"] == "unknown" and lost["zone_id"] is None
    assert asyncio.run(primary.get_dns_zone(name))["name"] == name
    with pytest.raises(ValueError, match="unresolved"):
        _submit(staging, "create_zone", name=name)
    staged_id = data.STAGING_ZONE_ID + 100
    providers.hetzner_projects.get(STAGING).dns.add_zone(make_zone(staged_id, name.upper() + "."), [])
    with pytest.raises(ValueError, match="unresolved"):
        _submit(staging, "set_zone_ttl", zone=staged_id, ttl=600)
    assert _submit(staging, "create_zone", name="different.example")["status"] == "success"
    assert len(providers.mutations("hetzner")) == 2

    other = FakeProviders().start()
    try:
        monkeypatch.setenv(HETZNER_API_URL_ENV, other.hetzner_url)
        assert _submit(primary, "create_zone", name=name)["status"] == "success"
        assert len(other.mutations("hetzner")) == 1
    finally:
        other.stop()


@pytest.mark.parametrize("operation", ["delete_zone", "delete_rrset"])
def test_dns_deletion_requires_the_provider_not_found_code(dns: tuple, operation: str) -> None:
    providers, primary, _ = dns
    providers.hetzner.dns.generic_missing = True
    args = {"zone": data.PRIMARY_ZONE_ID}
    if operation == "delete_rrset":
        args.update(name="@", record_type="TXT")
    result = _submit(primary, operation, **args)
    assert result["accepted"] is True and result["actions"][0]["status"] == "success"
    assert result["status"] == "pending"
    providers.hetzner.dns.generic_missing = False
    status = asyncio.run(primary.get_dns_action_status(result))
    assert status["status"] == "success"
    assert [row["method"] for row in providers.mutations("hetzner")] == ["DELETE"]


def test_dns_lost_write_and_readonly_token_do_not_blindly_retry(dns: tuple) -> None:
    providers, primary, staging = dns
    primary_args = {**_RRSET, "ttl": 120}
    providers.hetzner.dns.script_next_action("change_rrset_ttl", "dropped")
    result = _submit(primary, "set_rrset_ttl", **primary_args)
    assert result["status"] == "unknown" and result["actions"] == []
    observed = asyncio.run(primary.get_dns_action_status(result))
    assert observed["status"] == "unknown" and observed["observed"]["ttl"] == 120
    with pytest.raises(ValueError, match="unresolved"):
        _submit(primary, "set_rrset_ttl", **primary_args)
    providers.hetzner_projects.get(STAGING).read_only = True
    denied = _submit(staging, "set_rrset_ttl", **_RRSET, ttl=600)
    assert denied["status"] == "failed" and denied["accepted"] is False
    assert asyncio.run(staging.list_pending_dns_actions()) == []
    providers.hetzner_projects.get(STAGING).read_only = False
    assert _submit(staging, "set_rrset_ttl", **_RRSET, ttl=600)["status"] == "success"
    assert [(row["account"], row["api_path"]) for row in providers.mutations("hetzner")] == [
        (PRIMARY_LABEL, f"/zones/{data.PRIMARY_ZONE_ID}/rrsets/@/TXT/actions/change_ttl"),
        (STAGING, f"/zones/{data.STAGING_ZONE_ID}/rrsets/@/TXT/actions/change_ttl"),
        (STAGING, f"/zones/{data.STAGING_ZONE_ID}/rrsets/@/TXT/actions/change_ttl"),
    ]


def test_installed_sdk_reads_the_same_fake_zone_contract(dns: tuple) -> None:
    providers, _, _ = dns
    sdk = Client(token=token_for(STAGING), api_endpoint=providers.hetzner_url)
    if not hasattr(sdk, "zones"):
        pytest.skip("The typed DNS client requires a newer SDK.")
    zone = sdk.zones.get(data.ZONE_NAME)
    assert zone.id == data.STAGING_ZONE_ID and zone.mode == "primary"
    txt = zone.get_rrset(name="@", type="TXT")
    assert txt.ttl == 120
    assert [(row.value, row.comment) for row in txt.records] == [
        (data.STAGING_TXT["value"], data.STAGING_TXT["comment"]),
        (data.STAGING_SIBLING_TXT["value"], data.STAGING_SIBLING_TXT["comment"]),
    ]
