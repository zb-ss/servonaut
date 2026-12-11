"""Review Load Balancer changes through separate real CLI processes."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from e2e.harness.load_balancer_fleet import BALANCER_NAME, PRIMARY, PRIMARY_BALANCER, SECOND, SECOND_BALANCER, seed_load_balancers
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr]


def _json(result, code=0):
    assert result.returncode == code, result.describe()
    return json.loads(result.stdout)


def _preview(result) -> dict:
    assert result.returncode == 3, result.describe()
    return json.JSONDecoder().raw_decode(result.stderr, idx=result.stderr.index("{\n"))[0]


def test_cli_project_price_review_and_recovery_of_pending_deletion(cli, journey, providers) -> None:
    sandbox = journey.new_sandbox()
    seed_load_balancers(HomeSeeder(sandbox.home), providers)

    def command(*arguments: str, account: str = SECOND):
        return cli(sandbox, "hetzner", "load-balancers", *arguments, "--account", account, "--json")

    listed = _json(command("list"))
    assert [(row["id"], row["name"], row["account"]) for row in listed] == [(SECOND_BALANCER, BALANCER_NAME, SECOND)]
    assert command("show", str(PRIMARY_BALANCER)).returncode != 0

    create = ("create", "new-edge", "--type", "lb11", "--location", "hel1")
    reviewed = _preview(command(*create))
    assert reviewed["price"]["monthly_price_gross"] == "7.18" and reviewed["price"]["currency"] == "USD"
    assert command(*create, "--confirm", reviewed["confirmation"], account=PRIMARY).returncode != 0
    assert providers.mutations("hetzner") == []
    reviewed = _preview(command(*create))
    created = _json(command(*create, "--confirm", reviewed["confirmation"]))
    assert created["status"] == "success" and created["account"] == SECOND
    assert command(*create, "--confirm", reviewed["confirmation"]).returncode == 3

    project = providers.hetzner_projects.get(SECOND)
    delete = ("delete", str(SECOND_BALANCER))
    reviewed = _preview(command(*delete))
    assert "stops routing traffic" in reviewed["impact"]
    project.plan_load_balancer_action(pending=True, legacy_delete=True)
    pending = _json(command(*delete, "--confirm", reviewed["confirmation"]))
    assert (pending["status"], pending["accepted"], pending["action_id"]) == ("pending", True, None)
    [waiting] = _json(command("pending"))
    assert waiting["marker"] == pending["marker"]
    status = ("status", "delete", str(SECOND_BALANCER), "--marker", pending["marker"])
    assert _json(command(*status))["status"] == "pending"
    action_id = max(project.actions)
    project.settle_load_balancer_action(action_id)
    assert _json(command(*status))["status"] == "success"
    assert [(row["account"], row["method"], row["api_path"]) for row in providers.mutations("hetzner")] == [
        (SECOND, "POST", "/load_balancers"), (SECOND, "DELETE", f"/load_balancers/{SECOND_BALANCER}"),
    ]


def test_cli_refuses_a_competing_paid_confirmation_after_the_first_finishes(cli, journey, providers) -> None:
    sandbox = journey.new_sandbox()
    seed_load_balancers(HomeSeeder(sandbox.home), providers)

    def command(*args: str):
        return cli(sandbox, "hetzner", "load-balancers", *args, "--account", SECOND, "--json", timeout=20)

    name = "overlap-edge"
    options = ("--type", "lb11", "--location", "hel1")
    create = ("create", name, *options)
    first, second = (_preview(command(*create)) for _ in range(2))
    project = providers.hetzner_projects.get(SECOND)
    hold = project.load_balancers.hold_next_named_list(name)
    with ThreadPoolExecutor(max_workers=1) as executor:
        contender = executor.submit(command, *create, "--confirm", second["confirmation"])
        try:
            assert hold.entered.wait(10), "The competing confirmation never entered its provider recheck."
            accepted = _json(command(*create, "--confirm", first["confirmation"]))
            assert accepted["status"] == "success"
        finally:
            hold.release.set()
        denied = contender.result(timeout=20)

    assert denied.returncode != 0 and "Request a fresh review" in denied.stderr, denied.describe()
    status = _json(command("status", "create", name, "--marker", accepted["marker"]))
    assert (status["status"], status["load_balancer_id"]) == ("success", accepted["load_balancer_id"])
    [original] = providers.mutations("hetzner")
    assert (original["account"], original["api_path"], original["body"]["name"]) == (SECOND, "/load_balancers", name)

    independent = ("create", "independent-edge", *options)
    reviewed = _preview(command(*independent))
    created = _json(command(*independent, "--confirm", reviewed["confirmation"]))
    assert created["status"] == "success"
    assert [row["body"]["name"] for row in providers.mutations("hetzner")] == [name, "independent-edge"]
