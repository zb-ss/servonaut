"""Review CLI firewall changes against scoped, live read-backs."""

from __future__ import annotations

import json
import subprocess

import pytest

from e2e.harness import hetzner_firewalls as fixtures
from e2e.harness.processes import require_armed
from e2e.harness.seed import HomeSeeder
from e2e.journeys.hetzner_firewalls import seed_projects

pytestmark = pytest.mark.e2e_pr

_ID = str(fixtures.SHARED_FIREWALL_ID)
_COMMAND = ("hetzner", "firewalls")
_SET_RULES = ("set-rules", _ID, "--rules-file", "-")
_STAGING = ("--account", fixtures.STAGING)


def _json(cli, sandbox, *args, stdin=None):
    result = cli(sandbox, *_COMMAND, *args, "--json", stdin=stdin)
    assert result.returncode == 0, result.describe()
    return json.loads(result.stdout)


def _review(cli, sandbox, *args, stdin=None):
    return _json(cli, sandbox, *args, "--preview", stdin=stdin)


def _confirm(cli, sandbox, reviewed, *args, stdin=None):
    return cli(sandbox, *_COMMAND, *args, "--confirm", reviewed["confirm"], "--json", stdin=stdin)


def test_cli_inventory_is_paginated_and_isolated_by_project(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    primary = _json(cli, sandbox, "show", _ID)
    staging = _json(cli, sandbox, "show", _ID, *_STAGING)
    assert primary["account"] == fixtures.PRIMARY and staging["account"] == fixtures.STAGING
    assert primary["firewall"]["name"] == staging["firewall"]["name"] == fixtures.SHARED_FIREWALL_NAME
    assert primary["firewall"]["rules"][0]["port"] == "22"
    assert staging["firewall"]["rules"][0]["port"] == "443"
    assert staging["firewall"]["effective_server_ids"] == [fixtures.STAGING_DIRECT_SERVER_ID, fixtures.STAGING_SELECTED_SERVER_ID]
    assert {row["name"] for row in staging["firewall"]["effective_servers"]} == {"web-1", "lb-1"}
    inventory = _json(cli, sandbox, "list", *_STAGING)
    assert {item["id"] for item in inventory["firewalls"]} == {fixtures.SHARED_FIREWALL_ID, fixtures.UNUSED_FIREWALL_ID}
    reads = providers.requests("hetzner", path="/firewalls", account=fixtures.STAGING)
    assert [read["query"]["page"] for read in reads] == ["1", "2"]
    assert _json(cli, sandbox, "list", "--account", fixtures.EMPTY_PROJECT)["firewalls"] == []
    assert _json(cli, sandbox, "list", "--account", fixtures.READONLY_PROJECT)["firewalls"][0]["id"] == fixtures.READONLY_FIREWALL_ID
    unavailable = cli(sandbox, *_COMMAND, "list", "--account", fixtures.UNAVAILABLE_PROJECT, "--json")
    assert unavailable.returncode != 0 and not unavailable.stdout
    assert "inventory is unavailable" in unavailable.stderr

    providers.hetzner_projects.get(fixtures.STAGING).firewalls.list_error = (503, "service_unavailable")
    failed = cli(sandbox, *_COMMAND, "list", *_STAGING, "--json")
    assert failed.returncode != 0 and not failed.stdout and "inventory is unavailable" in failed.stderr
    assert providers.mutations("hetzner") == []


def test_cli_firewall_replacement_refuses_stale_cross_project_and_invalid_reviews(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    args = (*_SET_RULES, *_STAGING)
    state = providers.hetzner_projects.get(fixtures.STAGING).firewalls
    baseline = json.dumps([fixtures.inbound_rule("443")])
    same = _review(cli, sandbox, *args, stdin=baseline)
    unchanged = _confirm(cli, sandbox, same, *args, stdin=baseline)
    assert unchanged.returncode == 0, unchanged.describe()
    assert json.loads(unchanged.stdout)["status"] == "unchanged"

    cleared = "[]"
    before_drift = _review(cli, sandbox, *args, stdin=cleared)
    assert before_drift["no_inbound_rules"]
    assert {row["id"] for row in before_drift["affected_servers"]} == {
        fixtures.STAGING_DIRECT_SERVER_ID, fixtures.STAGING_SELECTED_SERVER_ID,
    }
    assert before_drift["changes"]["removed"][0]["port"] == "443"
    state.replace_rules(fixtures.SHARED_FIREWALL_ID, [fixtures.inbound_rule("8443")])
    stale = _confirm(cli, sandbox, before_drift, *args, stdin=cleared)
    assert stale.returncode != 0 and "changed" in stale.stderr

    preview = _review(cli, sandbox, *args, stdin=cleared)
    wrong_project = _confirm(cli, sandbox, preview, *_SET_RULES, "--account", fixtures.PRIMARY, stdin=cleared)
    assert wrong_project.returncode != 0 and "changed" in wrong_project.stderr
    invalid = cli(sandbox, *_COMMAND, *args, "--preview", stdin=json.dumps([fixtures.inbound_rule("80", "not-cidr")]))
    assert invalid.returncode != 0 and "CIDR" in invalid.stderr
    remove_member = cli(sandbox, *_COMMAND, "remove", _ID, "--server-id", str(fixtures.STAGING_SELECTED_SERVER_ID), *_STAGING, "--preview")
    assert remove_member.returncode != 0 and "label selector" in remove_member.stderr
    assert providers.mutations("hetzner") == []

    fresh = _review(cli, sandbox, *args, stdin=cleared)
    replaced = _confirm(cli, sandbox, fresh, *args, stdin=cleared)
    assert replaced.returncode == 0, replaced.describe()
    receipt = json.loads(replaced.stdout)
    assert receipt["status"] == "success" and len(receipt["actions"]) == 1
    assert receipt["observed"]["rules"] == []
    (post,) = providers.mutations("hetzner")
    assert (post["account"], post["api_path"], post["body"]) == (
        fixtures.STAGING, f"/firewalls/{_ID}/actions/set_rules", {"rules": []},
    )
    assert providers.hetzner.firewalls.get(fixtures.SHARED_FIREWALL_ID)["rules"][0]["port"] == "22"


def test_cli_readonly_token_reports_denial_without_changing_rules(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    args = ("set-rules", str(fixtures.READONLY_FIREWALL_ID), "--rules-file", "-", "--account", fixtures.READONLY_PROJECT)
    review = _review(cli, sandbox, *args, stdin="[]")
    refused = _confirm(cli, sandbox, review, *args, stdin="[]")
    assert refused.returncode != 0, refused.describe()
    assert json.loads(refused.stdout)["status"] == "failed"
    (attempt,) = providers.mutations("hetzner")
    assert (attempt["account"], attempt["status"]) == (fixtures.READONLY_PROJECT, 403)
    state = providers.hetzner_projects.get(fixtures.READONLY_PROJECT).firewalls
    assert state.get(fixtures.READONLY_FIREWALL_ID)["rules"][0]["port"] == "22"


def test_cli_receipts_distinguish_terminal_divergence_from_foreign_action_resources(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    args = (*_SET_RULES, *_STAGING)
    firewall = providers.hetzner_projects.get(fixtures.STAGING).firewalls
    first = _review(cli, sandbox, *args, stdin="[]")
    firewall.script_next_action(("success",), apply=False)
    partial = json.loads(_confirm(cli, sandbox, first, *args, stdin="[]").stdout)
    assert partial["status"] == "partial" and partial.get("terminal") is True
    assert partial["actions"][0]["status"] == "success"
    assert partial["observed"]["rules"][0]["port"] == "443"
    assert "fresh review" in partial["next_step"]
    fresh = _review(cli, sandbox, *args, stdin="[]")
    firewall.script_next_action(("success",), extra_action_resource={"type": "volume", "id": 120})
    unknown = json.loads(_confirm(cli, sandbox, fresh, *args, stdin="[]").stdout)
    assert unknown["status"] == "unknown" and unknown.get("terminal") is False and unknown["actions"] == []
    replayed = _confirm(cli, sandbox, fresh, *args, stdin="[]")
    assert replayed.returncode != 0
    assert len(providers.mutations("hetzner")) == 2


def test_cli_fresh_process_cannot_resubmit_an_unresolved_delete(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    firewall_id = fixtures.UNUSED_FIREWALL_ID
    args = ("delete", str(firewall_id), *_STAGING)
    state = providers.hetzner_projects.get(fixtures.STAGING).firewalls
    state.script_lost_delete_reply(firewall_id, removed=False)
    preview = _review(cli, sandbox, *args)
    receipt = json.loads(_confirm(cli, sandbox, preview, *args).stdout)
    assert receipt["status"] == "unknown" and receipt.get("terminal") is False
    refused = cli(sandbox, *_COMMAND, *args, "--preview", "--json")
    assert refused.returncode != 0 and "unresolved" in refused.stderr
    state.remove_for_readback(firewall_id)
    status = cli(sandbox, *_COMMAND, "status", "--receipt", "-", "--json", stdin=json.dumps(receipt))
    resolved = json.loads(status.stdout)
    assert resolved["terminal"] is True and resolved["observed"] is None
    (mutation,) = providers.mutations("hetzner")
    assert (mutation["method"], mutation["account"], mutation["api_path"]) == (
        "DELETE", fixtures.STAGING, f"/firewalls/{firewall_id}",
    )


def test_cli_recovers_accepted_delete_after_process_crash(journey, providers, cli, servonaut_cmd):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    firewall_id = fixtures.UNUSED_FIREWALL_ID
    args = ("delete", str(firewall_id), *_STAGING)
    state = providers.hetzner_projects.get(fixtures.STAGING).firewalls
    providers.hetzner.firewalls.seed(firewall_id, "same-id", rules=[])
    preview = _review(cli, sandbox, *args)
    hold = state.hold_delete_reply(firewall_id)
    process = subprocess.Popen(
        [*servonaut_cmd, *_COMMAND, *args, "--confirm", preview["confirm"], "--json"],
        cwd=sandbox.base, env=journey.child_env(sandbox), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        assert hold.entered.wait(10), "The fake never accepted the firewall deletion"
        assert state.get(firewall_id) is None
        assert process.poll() is None
        process.kill()
        stdout, _ = process.communicate(timeout=5)
        assert process.returncode != 0 and not stdout
        require_armed(journey.armed_log, pid=process.pid)
    finally:
        hold.release.set()
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=5)

    wrong_scope = cli(sandbox, *_COMMAND, "status", "--firewall-id", str(firewall_id), "--account", fixtures.PRIMARY)
    assert wrong_scope.returncode != 0 and "No pending firewall deletion receipt" in wrong_scope.stderr
    assert not providers.requests("hetzner", method="GET", path=f"/firewalls/{firewall_id}", account=fixtures.PRIMARY)
    collision = ("delete", str(firewall_id), "--account", fixtures.PRIMARY)
    refused = cli(sandbox, *_COMMAND, *collision, "--preview")
    assert refused.returncode != 0 and "unresolved" in refused.stderr
    recovered = cli(sandbox, *_COMMAND, "status", "--firewall-id", str(firewall_id), *_STAGING, "--json")
    assert recovered.returncode == 1, recovered.describe()
    result = json.loads(recovered.stdout)
    assert result["account"] == fixtures.STAGING and result["firewall_id"] == firewall_id
    assert result["status"] == "unknown" and result["terminal"] is True and result["observed"] is None
    assert providers.requests("hetzner", method="GET", path=f"/firewalls/{firewall_id}", account=fixtures.STAGING)
    assert _review(cli, sandbox, *collision)["account"] == fixtures.PRIMARY
    (mutation,) = providers.mutations("hetzner")
    assert (mutation["method"], mutation["account"], mutation["api_path"]) == (
        "DELETE", fixtures.STAGING, f"/firewalls/{firewall_id}",
    )
