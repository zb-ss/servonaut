"""Exercise Floating IP reviews and recovery through the real CLI process."""

from __future__ import annotations

import json

import pytest

from e2e.harness import hetzner_floating_ips as fleet
from e2e.harness.fake_providers.hetzner import token_for
from e2e.harness.seed import HomeSeeder

pytestmark = pytest.mark.e2e_pr


@pytest.fixture
def home(journey, providers):
    sandbox = journey.new_sandbox()
    fleet.seed_floating_ip_projects(HomeSeeder(sandbox.home), providers)
    return sandbox


def _command(cli, home, *args, account=fleet.PRIMARY):
    return cli(home, "hetzner", "floating-ips", *map(str, args), "--account", account, "--json")


def _result(command, code=0):
    assert command.returncode == code, command.describe()
    return json.loads(command.stdout)


def _preview(cli, home, *args, account=fleet.PRIMARY):
    return _result(_command(cli, home, *args, "--preview", account=account))


def _submit(cli, home, *args, preview, account=fleet.PRIMARY, code=0):
    return _result(_command(cli, home, *args, "--confirm", preview["confirm"], account=account), code)


def test_cli_scopes_inventory_and_rejects_unsafe_releases_or_assignments(cli, home, providers):
    primary = _result(_command(cli, home, "list"))
    staging = _result(_command(cli, home, "list", account=fleet.STAGING))
    assert (primary["account"], staging["account"]) == (fleet.PRIMARY, fleet.STAGING)
    assert {row["id"] for row in primary["floating_ips"]} == {fleet.TRANSFER_IP, fleet.FREE_IPV6, fleet.PROTECTED_IP}
    (staged,) = staging["floating_ips"]
    assert staged["id"] == fleet.STAGING_IP
    assert staged["name"] == next(row["name"] for row in primary["floating_ips"] if row["id"] == fleet.TRANSFER_IP)
    detail = _result(_command(cli, home, "show", fleet.FREE_IPV6))["floating_ip"]
    assert detail["address"] == "2001:db8:40::/64"
    assert _command(cli, home, "show", fleet.STAGING_IP).returncode != 0
    assert _result(_command(cli, home, "list", account=fleet.EMPTY_PROJECT))["floating_ips"] == []
    assert _command(cli, home, "list", account=fleet.UNAVAILABLE_PROJECT).returncode != 0

    for args in (
        ("release", fleet.TRANSFER_IP),
        ("release", fleet.PROTECTED_IP),
        ("assign", fleet.FREE_IPV6, fleet.MISSING_IPV6.server_id),
        ("assign", fleet.FREE_IPV6, fleet.INCOMPATIBLE_ZONE.server_id),
        ("assign", fleet.FREE_IPV6, fleet.STAGING_TARGET.server_id),
        ("assign", fleet.PROTECTED_IP, fleet.MISSING_IPV4.server_id),
    ):
        denied = _command(cli, home, *args, "--preview")
        assert denied.returncode not in {0, 3}, denied.describe()
    assert providers.mutations("hetzner") == []


def test_cli_transfer_requires_completed_unassign_and_fresh_assign_then_retries_only_assign(cli, home, providers):
    project = providers.hetzner
    guest_before = dict(project.floating_ips.guest_addresses)
    action_path = f"/floating_ips/{fleet.TRANSFER_IP}/actions"
    move = ("move", fleet.TRANSFER_IP, fleet.TARGET.server_id)
    assign = ("assign", fleet.TRANSFER_IP, fleet.TARGET.server_id)
    project.script_floating_ip_action("unassign", "pending")
    started = _submit(cli, home, *move, preview=_preview(cli, home, *move))
    assert started["status"] == "pending"
    assert started["current_server_id"] == fleet.SOURCE.server_id
    assert started["target_server_id"] == fleet.TARGET.server_id
    (unassign,) = started["actions"]
    denied = _command(cli, home, *assign, "--preview")
    assert denied.returncode != 0, denied.describe()
    assert [row["api_path"] for row in providers.mutations("hetzner")] == [f"{action_path}/unassign"]
    assert project.floating_ips.rows[fleet.TRANSFER_IP]["server"] == fleet.SOURCE.server_id

    project.settle_floating_ip_action(unassign["id"])
    progress = _result(_command(cli, home, "status", "move", fleet.TRANSFER_IP, "--marker", started["marker"]), 1)
    assert (progress["status"], progress["phase"], progress["current_server_id"]) == ("partial", "unassigned", None)
    assert progress["target_server_id"] == fleet.TARGET.server_id
    assert [row["api_path"] for row in providers.mutations("hetzner")] == [f"{action_path}/unassign"]

    preview = _preview(cli, home, *assign)
    project.script_floating_ip_action("assign", "failed")
    failed = _submit(cli, home, *assign, preview=preview, code=1)
    assert failed["status"] == "failed" and failed["current_server_id"] is None
    assert project.floating_ips.rows[fleet.TRANSFER_IP]["server"] is None
    reviewed = _preview(cli, home, *assign)
    assert reviewed["marker"] != preview["marker"]
    done = _submit(cli, home, *assign, preview=reviewed)
    assert (done["status"], done["current_server_id"]) == ("success", fleet.TARGET.server_id)
    assert [(row["account"], row["api_path"], row["body"]) for row in providers.mutations("hetzner")] == [
        (fleet.PRIMARY, f"{action_path}/unassign", None),
        (fleet.PRIMARY, f"{action_path}/assign", {"server": fleet.TARGET.server_id}),
        (fleet.PRIMARY, f"{action_path}/assign", {"server": fleet.TARGET.server_id}),
    ]
    assert project.floating_ips.guest_addresses == guest_before


def test_cli_lost_allocate_response_is_observational_and_blocks_a_new_submission(cli, home, providers):
    args = ("allocate", "lost-address", "--family", "ipv6", "--home-location", "hel1")
    preview = _preview(cli, home, *args, account=fleet.STAGING)
    project = providers.hetzner_projects.get(fleet.STAGING)
    project.script_floating_ip_action("allocate", "dropped")
    receipt = _submit(cli, home, *args, preview=preview, account=fleet.STAGING, code=1)
    assert receipt["status"] == "unknown" and receipt["floating_ip_id"] is None
    (allocated,) = [row for row in project.floating_ips.rows.values() if row["name"] == "lost-address"]
    allocated["name"] = "renamed-address"

    status = _result(_command(cli, home, "status", "allocate", "lost-address", "--marker", preview["marker"],
                              account=fleet.STAGING), 1)
    assert status["status"] == "unknown" and status["floating_ip_id"] is None
    assert status["observed_floating_ip"]["id"] == allocated["id"]
    assert status["observed_floating_ip"]["name"] == "renamed-address"
    foreign = _command(cli, home, "status", "allocate", "lost-address", "--marker", preview["marker"])
    assert foreign.returncode != 0 and str(allocated["id"]) not in foreign.stdout + foreign.stderr
    replacement = _command(cli, home, *args, "--preview", account=fleet.STAGING)
    assert replacement.returncode != 0, replacement.describe()
    new_name = _command(cli, home, "allocate", "second-address", *args[2:], "--preview", account=fleet.STAGING)
    assert new_name.returncode != 0 and "allocation may still be unresolved" in new_name.stderr
    assert preview["marker"] not in new_name.stdout + new_name.stderr
    _submit(cli, home, *args, preview=preview, account=fleet.STAGING, code=1)

    alternate = "alternate-project"
    providers.add_hetzner_project(alternate)
    seeder = HomeSeeder(home.home)
    seeder.config(hetzner=seeder.hetzner_config(accounts=[
        seeder.hetzner_account(fleet.STAGING, api_token=token_for(alternate)),
    ]))
    before = providers.requests("hetzner", account=alternate)
    rerouted = _command(cli, home, "status", "allocate", "lost-address", "--marker", preview["marker"],
                        account=fleet.STAGING)
    assert rerouted.returncode != 0 and str(allocated["id"]) not in rerouted.stdout + rerouted.stderr
    proof_reads = providers.requests("hetzner", account=alternate)[len(before):]
    assert [(row["method"], row["api_path"]) for row in proof_reads] == [("GET", "/floating_ips")]
    assert preview["marker"] not in rerouted.stdout + rerouted.stderr
    fresh = _command(cli, home, *args, "--preview", account=fleet.STAGING)
    assert fresh.returncode != 0, fresh.describe()
    assert preview["marker"] not in fresh.stdout + fresh.stderr

    (request,) = providers.mutations("hetzner")
    assert (request["account"], request["api_path"], request["body"]) == (
        fleet.STAGING, "/floating_ips",
        {"name": "lost-address", "type": "ipv6", "home_location": "hel1",
         "labels": {"servonaut-floating-ip-request": preview["marker"]}},
    )


def test_cli_deprotect_then_release_requires_separate_reviews(cli, home, providers):
    protect = ("protect", fleet.PROTECTED_IP, "--no-delete-protected")
    release = ("release", fleet.PROTECTED_IP)
    _submit(cli, home, *protect, preview=_preview(cli, home, *protect))
    final = _submit(cli, home, *release, preview=_preview(cli, home, *release))
    assert final["status"] == "success"
    path = f"/floating_ips/{fleet.PROTECTED_IP}"
    assert [(row["method"], row["api_path"], row["body"]) for row in providers.mutations("hetzner")] == [
        ("POST", f"{path}/actions/change_protection", {"delete": False}),
        ("DELETE", path, None),
    ]


def test_cli_pending_allocation_fences_its_returned_address_until_reconciled(cli, home, providers):
    project = providers.hetzner
    project.script_floating_ip_action("allocate", "pending")
    args = ("allocate", "awaiting-address", "--family", "ipv6", "--home-location", "fsn1")
    receipt = _submit(cli, home, *args, preview=_preview(cli, home, *args))
    assert receipt["status"] == "pending"
    identifier = receipt["floating_ip_id"]
    for operation in (
        ("release", identifier), ("protect", identifier, "--delete-protected"),
        ("assign", identifier, fleet.TARGET.server_id),
    ):
        refused = _command(cli, home, *operation, "--preview")
        assert refused.returncode != 0 and "submission is unresolved" in refused.stderr
    assert len(providers.mutations("hetzner")) == 1

    project.settle_floating_ip_action(receipt["actions"][0]["id"])
    reconciled = _result(_command(cli, home, "status", "allocate", "awaiting-address"))
    assert reconciled["status"] == "success" and reconciled["floating_ip_id"] == identifier
    released = _submit(cli, home, "release", identifier, preview=_preview(cli, home, "release", identifier))
    assert released["status"] == "success"
    assert [row["method"] for row in providers.mutations("hetzner")] == ["POST", "DELETE"]


def test_cli_ipv6_allocation_and_assignment_use_the_selected_project_and_leave_guest_alone(cli, home, providers):
    project = providers.hetzner_projects.get(fleet.STAGING)
    allocate = ("allocate", "new-address", "--family", "ipv6", "--home-location", "hel1")
    review = _preview(cli, home, *allocate, account=fleet.STAGING)
    assert review["pricing"]["currency"] == "USD"
    created = _submit(cli, home, *allocate, preview=review, account=fleet.STAGING)
    assert created["status"] == "success" and created["current_server_id"] is None
    assert created["floating_ip"]["address"].endswith("/64")
    identifier = created["floating_ip_id"]
    guest_before = dict(project.floating_ips.guest_addresses)
    assign = ("assign", identifier, fleet.STAGING_TARGET.server_id)
    assigned = _submit(cli, home, *assign, preview=_preview(cli, home, *assign, account=fleet.STAGING),
                       account=fleet.STAGING)
    assert assigned["current_server_id"] == fleet.STAGING_TARGET.server_id
    unassign = ("unassign", identifier)
    unassigned = _submit(cli, home, *unassign, preview=_preview(cli, home, *unassign, account=fleet.STAGING),
                         account=fleet.STAGING)
    assert unassigned["status"] == "success" and unassigned["current_server_id"] is None
    assert project.floating_ips.guest_addresses == guest_before
    assert [(row["account"], row["api_path"], row["body"]) for row in providers.mutations("hetzner")] == [
        (fleet.STAGING, "/floating_ips", {"name": "new-address", "type": "ipv6", "home_location": "hel1",
                                       "labels": {"servonaut-floating-ip-request": review["marker"]}}),
        (fleet.STAGING, f"/floating_ips/{identifier}/actions/assign", {"server": fleet.STAGING_TARGET.server_id}),
        (fleet.STAGING, f"/floating_ips/{identifier}/actions/unassign", None),
    ]
