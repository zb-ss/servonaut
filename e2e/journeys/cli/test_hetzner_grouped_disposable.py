"""Review and persist grouped disposable launches through the CLI."""

from __future__ import annotations

import json

import pytest

from e2e.harness import placement_fleet as pf
from e2e.journeys.cli.test_hetzner_placement_groups import _review_json, _sandbox
from servonaut.services.hetzner_disposable_cleanup import DISPOSABLE_SERVER_LABEL
from servonaut.services.hetzner_grouped_launch_recovery import GROUPED_LAUNCH_LABEL

pytestmark = pytest.mark.e2e_pr


@pytest.mark.parametrize("outcome", ["success", "partial", "lost"])
def test_grouped_disposable_requires_one_review_and_one_write(cli, journey, providers, outcome):
    sandbox, project = _sandbox(journey, providers)
    project.seed_ssh_key(*pf.DEPLOY_KEY)
    name = "temporary-group-member"
    create = (
        "hetzner", "create", name, "--account", pf.STAGING,
        "--placement-group", str(pf.STAGING_TARGET.group_id), "--ssh-key", pf.DEPLOY_KEY[0],
        "--type", "cx23", "--image", "debian-12", "--location", "nbg1", "--no-wait", "--json",
    )
    opted_in = (*create, "--disposable")
    first = _review_json(cli(sandbox, *opted_in))
    assert first["disposable"] is True
    assert first["placement_group"] == {"id": pf.STAGING_TARGET.group_id, "name": pf.STAGING_TARGET.name}
    wrong_intent = cli(sandbox, *create, "--confirm", first["confirmation"])
    assert wrong_intent.returncode == 3, wrong_intent.describe()
    assert providers.mutations("hetzner") == []
    preview = _review_json(cli(sandbox, *opted_in))
    if outcome == "partial":
        project.placement_groups.omit_next_server_membership = True
    if outcome == "lost":
        project.lose_next_server_create_response = True
    submitted = cli(sandbox, *opted_in, "--confirm", preview["confirmation"])
    assert submitted.returncode == (0 if outcome == "success" else 1), submitted.describe()
    result = json.loads(submitted.stdout)
    if outcome != "success":
        assert result["status"] == ("partial" if outcome == "partial" else "unknown")
    assert result["disposable"] is result["owned_by_servonaut"] is (outcome != "lost")

    (post,) = providers.mutations("hetzner")
    assert (post["account"], post["method"], post["api_path"]) == (pf.STAGING, "POST", "/servers")
    labels = post["body"]["labels"]
    assert labels[GROUPED_LAUNCH_LABEL] == preview["marker"]
    assert labels[DISPOSABLE_SERVER_LABEL] != preview["marker"]
    assert labels[DISPOSABLE_SERVER_LABEL] not in submitted.stdout
    assert post["body"]["placement_group"] == pf.STAGING_TARGET.group_id

    provider_server = project.server_named(name)
    assert provider_server is not None
    cleanup = cli(sandbox, "hetzner", "cleanup", "preview", "--account", pf.STAGING, "--json")
    assert cleanup.returncode == 0, cleanup.describe()
    report = json.loads(cleanup.stdout)
    assert report["candidates"] == ([] if outcome == "lost" else [{"id": provider_server["id"], "name": name}])
    assert providers.mutations("hetzner") == [post]


@pytest.mark.parametrize("failure", ["repriced", "rejected"])
def test_grouped_disposable_preserves_known_no_creation_errors(cli, journey, providers, failure):
    sandbox, project = _sandbox(journey, providers)
    project.seed_ssh_key(*pf.DEPLOY_KEY)
    name = "reviewed-temporary"
    create = (
        "hetzner", "create", name, "--account", pf.STAGING,
        "--placement-group", str(pf.STAGING_TARGET.group_id), "--ssh-key", pf.DEPLOY_KEY[0],
        "--type", "cx23", "--image", "debian-12", "--location", "fsn1", "--no-wait", "--json", "--disposable",
    )
    preview = _review_json(cli(sandbox, *create))
    assert preview["monthly_price_gross"] and preview["currency"] == "EUR"
    if failure == "repriced":
        project.pricing_currency_after_read = "USD"
    else:
        project.reject_next_grouped_server_create = True

    result = cli(sandbox, *create, "--confirm", preview["confirmation"])
    assert result.returncode == 1, result.describe()
    if failure == "repriced":
        assert "server catalog or price changed. Review creation again." in result.stderr
        assert providers.mutations("hetzner") == []
        assert _review_json(cli(sandbox, *create))["currency"] == "USD"
    else:
        assert "Hetzner rejected server creation (HTTP 422)" in result.stderr
        (post,) = providers.mutations("hetzner")
        assert (post["method"], post["api_path"], post["status"]) == ("POST", "/servers", 422)
        status = cli(sandbox, "hetzner", "placement-groups", "launch-status", name, "--account", pf.STAGING, "--json")
        assert status.returncode == 1, status.describe()
        assert json.loads(status.stdout)["status"] == "failed"
        assert providers.mutations("hetzner") == [post]
    assert project.server_named(name) is None
