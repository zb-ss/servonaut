"""The DNS CLI preserves siblings and confirms the original project."""
from __future__ import annotations

import json
from copy import deepcopy

import pytest

from e2e.harness import hetzner_dns as fixtures
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, token_for
from e2e.harness.hetzner_dns_fixtures import EMPTY_PROJECT, STAGING, UNAVAILABLE_PROJECT, seed_projects
from e2e.harness.seed import HomeSeeder

pytestmark = pytest.mark.e2e_pr
_COMMAND = ("hetzner", "dns")
_STAGE = ("--account", STAGING)
_NEW_TXT = '"service=updated"'
_STAGING_EDIT = ("edit-record", fixtures.ZONE_NAME, "@", "TXT", fixtures.STAGING_TXT["value"], "--value", _NEW_TXT, *_STAGE)


def _json(cli, sandbox, *args, stdin=None):
    result = cli(sandbox, *_COMMAND, *args, "--json", stdin=stdin)
    assert result.returncode == 0, result.describe()
    return json.loads(result.stdout)


def _review(cli, sandbox, *args):
    preview = _json(cli, sandbox, *args, "--preview")
    saved = sandbox.base / "dns-review.json"
    saved.write_text(json.dumps(preview), encoding="utf-8")
    return preview, ("--review-file", str(saved), "--confirm", preview["confirmation_target"])


def _unknown(cli, sandbox, *args, stdin=None):
    response = cli(sandbox, *_COMMAND, *args, "--json", stdin=stdin)
    assert response.returncode != 0, response.describe()
    result = json.loads(response.stdout)
    assert result["status"] == "unknown"
    return result


def test_cli_reads_colliding_zones_and_refuses_secondary_and_protected_edits(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    primary = _json(cli, sandbox, "show", fixtures.ZONE_NAME)["zone"]
    staged = _json(cli, sandbox, "show", fixtures.ZONE_NAME, *_STAGE)["zone"]
    assert (primary["id"], staged["id"]) == (fixtures.PRIMARY_ZONE_ID, fixtures.STAGING_ZONE_ID)
    listed = _json(cli, sandbox, "list")["zones"]
    assert [zone["id"] for zone in listed] == [fixtures.PRIMARY_ZONE_ID, fixtures.SECONDARY_ZONE_ID]
    secondary = _json(cli, sandbox, "show", fixtures.SECONDARY_ZONE_NAME)["zone"]
    assert secondary["mode"] == "secondary" and secondary["status"] == "updating"
    assert secondary["transfer_status"] is None and secondary["primary_nameservers"]
    assert _json(cli, sandbox, "list", "--account", EMPTY_PROJECT)["zones"] == []
    unavailable = cli(sandbox, *_COMMAND, "list", "--account", UNAVAILABLE_PROJECT, "--json")
    assert unavailable.returncode != 0 and not unavailable.stdout
    protected = cli(sandbox, *_COMMAND, "set-rrset-ttl", fixtures.ZONE_NAME, "www", "A", "900", "--preview")
    assert protected.returncode != 0 and "protection" in protected.stderr
    readonly = cli(sandbox, *_COMMAND, "delete-zone", fixtures.SECONDARY_ZONE_NAME, "--preview")
    assert readonly.returncode != 0 and "Secondary zones" in readonly.stderr
    assert providers.mutations("hetzner") == []


def test_cli_apex_edit_and_explicit_ttl_inheritance_use_the_reviewed_project(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    edit = _STAGING_EDIT[:-2]
    preview, confirmation = _review(cli, sandbox, *_STAGING_EDIT)
    assert f"staging/dns/zone/{fixtures.STAGING_ZONE_ID}/" in preview["confirmation_target"]
    assert fixtures.STAGING_SIBLING_TXT in preview["before"]["records"] and fixtures.STAGING_SIBLING_TXT in preview["after"]["records"]
    assert preview["changes"] == {"removed": [fixtures.STAGING_TXT], "added": [{**fixtures.STAGING_TXT, "value": _NEW_TXT}]}
    wrong = cli(sandbox, *_COMMAND, *edit, *confirmation)
    assert wrong.returncode != 0 and "project" in wrong.stderr
    assert providers.mutations("hetzner") == []

    state = providers.hetzner_projects.get(STAGING).dns
    records = state.rrsets[fixtures.STAGING_ZONE_ID][("@", "TXT")]["records"]
    sibling = next(row for row in records if row["value"] == fixtures.STAGING_SIBLING_TXT["value"])
    sibling["comment"] = "A more recent comment"
    stale = cli(sandbox, *_COMMAND, *edit, *_STAGE, *confirmation)
    assert stale.returncode != 0 and "changed" in stale.stderr.lower()
    assert providers.mutations("hetzner") == []
    _, confirmation = _review(cli, sandbox, *edit, *_STAGE)
    expected_sibling = {**fixtures.STAGING_SIBLING_TXT, "comment": sibling["comment"]}
    result = _json(cli, sandbox, *edit, *_STAGE, *confirmation)
    assert result["status"] == "success" and expected_sibling in result["observed"]["records"]
    assert {**fixtures.STAGING_TXT, "value": _NEW_TXT} in result["observed"]["records"]
    inherit = ("set-rrset-ttl", fixtures.ZONE_NAME, "@", "TXT", "inherit", *_STAGE)
    expiry, confirmation = _review(cli, sandbox, *inherit)
    assert (expiry["before"]["ttl"], expiry["after"]["ttl"], expiry["after"]["effective_ttl"]) == (120, None, 900)
    changed = _json(cli, sandbox, *inherit, *confirmation)
    assert changed["observed"]["ttl"] is None and changed["observed"]["effective_ttl"] == 900
    edit_request, ttl_request = providers.mutations("hetzner")
    assert edit_request["account"] == ttl_request["account"] == STAGING
    assert f"/zones/{fixtures.STAGING_ZONE_ID}/rrsets/" in edit_request["api_path"]
    assert edit_request["api_path"].endswith("/actions/set_records") and ttl_request["body"] == {"ttl": None}
    assert {row["value"]: row["comment"] for row in edit_request["body"]["records"]} == {
        _NEW_TXT: fixtures.STAGING_TXT["comment"], expected_sibling["value"]: expected_sibling["comment"],
    }
    assert _json(cli, sandbox, "rrset", fixtures.ZONE_NAME, "@", "TXT")["rrset"]["records"] == [fixtures.MAIN_TXT]

def test_cli_primary_zone_creation_protection_and_confirmed_deletion(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    name = "example.com"
    create = ("create-zone", name, "--ttl", "900", *_STAGE)
    _, confirmation = _review(cli, sandbox, *create)
    created = _json(cli, sandbox, *create, *confirmation)
    assert created["status"] == "success" and created["observed"]["mode"] == "primary"
    zone_id = str(created["zone_id"])
    for state in ("on", "off"):
        args = ("protect-zone", zone_id, state, *_STAGE)
        _, confirmation = _review(cli, sandbox, *args)
        protected = _json(cli, sandbox, *args, *confirmation)
        assert protected["observed"]["delete_protected"] is (state == "on")
        if state == "on":
            refused = cli(sandbox, *_COMMAND, "delete-zone", zone_id, *_STAGE, "--preview")
            assert refused.returncode != 0 and "protection" in refused.stderr
    delete = ("delete-zone", zone_id, *_STAGE)
    review, confirmation = _review(cli, sandbox, *delete)
    assert "affected_rrsets" in review
    deleted = _json(cli, sandbox, *delete, *confirmation)
    assert deleted["status"] == "success" and deleted["observed"] is None
    assert [(entry["method"], entry["account"]) for entry in providers.mutations("hetzner")] == [
        ("POST", STAGING), ("POST", STAGING), ("POST", STAGING), ("DELETE", STAGING),
    ]


def test_cli_review_can_only_be_claimed_once_even_after_the_original_records_return(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    original_review, confirmation = _review(cli, sandbox, *_STAGING_EDIT)
    receipt = _json(cli, sandbox, *_STAGING_EDIT, *confirmation)
    assert receipt["status"] == "success"
    state = providers.hetzner_projects.get(STAGING).dns
    state.rrsets[fixtures.STAGING_ZONE_ID][("@", "TXT")]["records"] = deepcopy(original_review["before"]["records"])

    replay = cli(sandbox, *_COMMAND, *_STAGING_EDIT, *confirmation, "--json")
    assert replay.returncode != 0 and "already used" in replay.stderr
    saved = _json(cli, sandbox, "status", "--receipt", "-", stdin=json.dumps(receipt))
    assert saved["status"] == "success" and saved["actions"] == receipt["actions"]
    assert len(providers.mutations("hetzner")) == 1

    fresh_review, fresh_confirmation = _review(cli, sandbox, *_STAGING_EDIT)
    assert fresh_review["review_id"] != original_review["review_id"]
    assert _json(cli, sandbox, *_STAGING_EDIT, *fresh_confirmation)["status"] == "success"
    assert len(providers.mutations("hetzner")) == 2


def test_cli_rotating_credentials_does_not_release_unsettled_zone_writes(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_projects(seed, providers)
    project = providers.hetzner
    project.dns.script_next_action("change_rrset_ttl", "running")
    command = ("set-rrset-ttl", fixtures.ZONE_NAME, "@", "TXT")
    _, confirmation = _review(cli, sandbox, *command, "120")
    pending = _json(cli, sandbox, *command, "120", *confirmation)
    assert pending["status"] == "pending"

    def use_token(label):
        token = token_for(label)
        project.token = token
        seed.config(hetzner=seed.hetzner_config(api_token=token, accounts=[seed.hetzner_account(STAGING)]))

    use_token("rotated-project-credential")
    assert _json(cli, sandbox, "pending")["receipts"] == []
    unavailable = cli(sandbox, *_COMMAND, "status", "--receipt", "-", stdin=json.dumps(pending))
    assert unavailable.returncode != 0 and "original project" in unavailable.stderr and not unavailable.stdout
    _, confirmation = _review(cli, sandbox, *command, "600")
    blocked = cli(sandbox, *_COMMAND, *command, "600", *confirmation, "--json")
    assert blocked.returncode != 0 and "unresolved" in blocked.stderr and not blocked.stdout
    assert [row["account"] for row in providers.mutations("hetzner")] == [PRIMARY_LABEL]

    _, confirmation = _review(cli, sandbox, *command, "600", *_STAGE)
    independent = _json(cli, sandbox, *command, "600", *_STAGE, *confirmation)
    assert independent["status"] == "success" and independent["zone_id"] == fixtures.STAGING_ZONE_ID

    project.dns.finish_action(pending["actions"][0]["id"])
    use_token(PRIMARY_LABEL)
    complete = _json(cli, sandbox, "status", "--receipt", "-", stdin=json.dumps(pending))
    assert complete["status"] == "success" and complete["zone_id"] == fixtures.PRIMARY_ZONE_ID
    use_token("rotated-project-credential")
    _, confirmation = _review(cli, sandbox, *command, "600")
    assert _json(cli, sandbox, *command, "600", *confirmation)["status"] == "success"
    assert [row["account"] for row in providers.mutations("hetzner")] == [PRIMARY_LABEL, STAGING, PRIMARY_LABEL]


@pytest.mark.parametrize("wrong_fields", [
    {"id": True},
    {"command": "delete_rrset"},
    {"resources": [{"type": "zone", "id": fixtures.PRIMARY_ZONE_ID}]},
    {"resources": [{"type": "zone", "id": fixtures.STAGING_ZONE_ID}, {"type": "server", "id": fixtures.STAGING_ZONE_ID}]},
])
def test_cli_does_not_trust_mismatched_original_dns_action(journey, providers, cli, wrong_fields):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    _, confirmation = _review(cli, sandbox, *_STAGING_EDIT)
    state = providers.hetzner_projects.get(STAGING).dns
    state.next_action_reply = wrong_fields

    receipt = _unknown(cli, sandbox, *_STAGING_EDIT, *confirmation)
    assert receipt["accepted"] is True and receipt["actions"] == []
    assert {**fixtures.STAGING_TXT, "value": _NEW_TXT} in receipt["observed"]["records"]
    status = _unknown(cli, sandbox, "status", "--receipt", "-", stdin=json.dumps(receipt))
    assert status["actions"] == []
    assert not providers.requests("hetzner", method="GET", path=r"/zones/actions/\d+")
    assert len(providers.mutations("hetzner")) == 1


def test_cli_requires_matching_dns_action_evidence_on_every_poll(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    _, confirmation = _review(cli, sandbox, *_STAGING_EDIT)
    state = providers.hetzner_projects.get(STAGING).dns
    state.script_next_action("set_rrset_records", "running")
    pending = _json(cli, sandbox, *_STAGING_EDIT, *confirmation)
    assert pending["status"] == "pending"
    action_id = pending["actions"][0]["id"]
    state.finish_action(action_id)
    action = deepcopy(state.actions[action_id])

    for reply in (
        {"id": action_id + 1}, {"command": "delete_rrset"},
        {"resources": [{"type": "zone", "id": str(fixtures.STAGING_ZONE_ID)}]},
    ):
        state.actions[action_id] = {**action, **reply}
        status = _unknown(cli, sandbox, "status", "--receipt", "-", stdin=json.dumps(pending))
        assert status["actions"] == pending["actions"]
        assert {**fixtures.STAGING_TXT, "value": _NEW_TXT} in status["observed"]["records"]
    state.actions[action_id] = action
    state.action_read_error = (404, None)
    unavailable = _unknown(cli, sandbox, "status", "--receipt", "-", stdin=json.dumps(pending))
    assert unavailable["actions"] == pending["actions"] and unavailable["accepted"] is True
    state.action_read_error = None
    completed = _json(cli, sandbox, "status", "--receipt", "-", stdin=json.dumps(pending))
    assert completed["status"] == "success" and completed["actions"][0]["id"] == action_id
    paths = providers.requests("hetzner", method="GET", path=r"/zones/actions/\d+")
    assert {row["api_path"] for row in paths} == {f"/zones/actions/{action_id}"}
    assert len(providers.mutations("hetzner")) == 1


@pytest.mark.parametrize("error", [(404, None), (403, "gateway_policy"), (403, "not_found"), (422, "service_error")])
def test_cli_keeps_undocumented_write_rejections_fenced(journey, providers, cli, error):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    _, confirmation = _review(cli, sandbox, *_STAGING_EDIT)
    state = providers.hetzner_projects.get(STAGING).dns
    state.next_write_error = error

    uncertain = _unknown(cli, sandbox, *_STAGING_EDIT, *confirmation)
    assert uncertain["accepted"] is None and uncertain["actions"] == []
    observed = _unknown(cli, sandbox, "status", "--receipt", "-", stdin=json.dumps(uncertain))
    assert {**fixtures.STAGING_TXT, "value": _NEW_TXT} in observed["observed"]["records"]
    another_edit = ("set-rrset-ttl", fixtures.ZONE_NAME, "@", "TXT", "inherit", *_STAGE)
    _, another_confirmation = _review(cli, sandbox, *another_edit)
    blocked = cli(sandbox, *_COMMAND, *another_edit, *another_confirmation)
    assert blocked.returncode != 0 and "unresolved" in blocked.stderr
    assert len(providers.mutations("hetzner")) == 1


def test_expired_signed_dns_review_cannot_submit_in_a_new_process(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    setting = "SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS"
    journey.env_overrides[setting] = "0.001"
    preview, stale = _review(cli, sandbox, *_STAGING_EDIT)
    expired = cli(sandbox, *_COMMAND, *_STAGING_EDIT, *stale, "--json")
    assert expired.returncode != 0 and "confirmation expired" in expired.stderr
    assert providers.mutations("hetzner") == []

    journey.env_overrides[setting] = "60"
    fresh, confirmation = _review(cli, sandbox, *_STAGING_EDIT)
    assert fresh["review_id"] != preview["review_id"]
    assert _json(cli, sandbox, *_STAGING_EDIT, *confirmation)["status"] == "success"
    assert len(providers.mutations("hetzner")) == 1
