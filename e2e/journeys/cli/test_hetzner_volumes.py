"""Volume reviews and reconciliation through the real CLI process."""

from __future__ import annotations

import json

import pytest

from e2e.harness import fleet
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, token_for
from e2e.harness.fake_providers.hetzner_volumes import SeedVolume
from e2e.harness.hetzner_volumes import (
    ATTACHED_FILESYSTEM_GB, ATTACHED_VOLUME, EMPTY_PROJECT, PRIMARY_PRICE, PRIMARY_VOLUME,
    PROTECTED_VOLUME, SECOND_PRICE, SECOND_VOLUME, UNAVAILABLE_PROJECT,
)
from e2e.harness.seed import HomeSeeder
from e2e.harness.terminal import run_in_terminal
from e2e.journeys.hetzner_volumes import (
    STAGING, apply, assert_quote, command, interrupt_committed_post, payload, review, volume_home,
)

pytestmark = pytest.mark.e2e_pr


def test_cli_acknowledges_an_unanswered_growth_and_requires_a_fresh_quoted_review(cli, journey, providers, servonaut_cmd):
    sandbox = volume_home(journey, providers)
    identity = str(PRIMARY_VOLUME)
    growth = ("grow", identity, "--size", "25")
    first = review(cli, sandbox, *growth)
    before_ack = review(cli, sandbox, "grow", identity, "--size", "30")
    providers.hetzner.script_next_volume(lose_response=True)
    submitted = command(cli, sandbox, *growth, "--confirm", first["confirm"])
    assert submitted.returncode == 1 and json.loads(submitted.stdout)["accepted"] is None
    marker = first["marker"]
    receipt = command(cli, sandbox, "status", "grow", identity, "--marker", marker)
    assert receipt.returncode == 1 and json.loads(receipt.stdout)["observed_result"] == "expected_state"

    phrase = f"{PRIMARY_LABEL}/volumes/grow/{identity}/{marker}/acknowledge"
    args = ("hetzner", "volumes", "acknowledge", "grow", identity, "--marker", marker, "--json")
    pipe = cli(sandbox, *args, stdin=phrase + "\n")
    assert pipe.returncode == 4 and "interactive terminal" in pipe.stderr
    terminal = run_in_terminal(
        [*servonaut_cmd, *args], env=journey.child_env(sandbox), cwd=sandbox.base,
        until=lambda output: "to acknowledge: " in output, keys=(phrase + "\n").encode(),
        description="Acknowledge an unanswered volume growth",
    )
    assert terminal.returncode == 0, terminal.text
    assert "operator_acknowledged_unknown" in terminal.text and "reviewed_pricing" in terminal.text
    assert len(providers.mutations("hetzner")) == 1
    old = command(cli, sandbox, "grow", identity, "--size", "30", "--confirm", before_ack["confirm"])
    assert old.returncode != 0 and len(providers.mutations("hetzner")) == 1
    fresh = review(cli, sandbox, "grow", identity, "--size", "30")
    assert "may already have taken effect" in fresh["recovery_warning"]
    assert_quote(fresh, location="fsn1", size=30, increase=5, currency="EUR", gross=PRIMARY_PRICE[2])
    result = command(cli, sandbox, "grow", identity, "--size", "30", "--confirm", fresh["confirm"])
    assert payload(result)["status"] == "success"
    assert [row["body"] for row in providers.mutations("hetzner")] == [{"size": 25}, {"size": 30}]


def test_cli_volume_inventory_is_project_scoped(cli, journey, providers) -> None:
    sandbox = volume_home(journey, providers)
    primary = payload(command(cli, sandbox, "list"))
    staging = payload(command(cli, sandbox, "list", account=STAGING))
    assert (primary["account"], staging["account"]) == (PRIMARY_LABEL, STAGING)
    primary_rows = {row["id"]: row for row in primary["volumes"]}
    staging_rows = {row["id"]: row for row in staging["volumes"]}
    assert set(primary_rows) == {PRIMARY_VOLUME, PROTECTED_VOLUME, ATTACHED_VOLUME}
    assert set(staging_rows) == {SECOND_VOLUME}
    assert primary_rows[PRIMARY_VOLUME]["name"] == staging_rows[SECOND_VOLUME]["name"] == "data-1"
    assert primary_rows[PRIMARY_VOLUME]["location"] == "fsn1"
    assert staging_rows[SECOND_VOLUME]["location"] == "hel1"

    legacy = payload(command(cli, sandbox, "show", str(ATTACHED_VOLUME)))["volume"]
    assert legacy["assignee"] == {"id": fleet.HZ_CACHE_1.server_id, "type": "server"}
    assert legacy["attachment_known"] is True
    assert primary_rows[PROTECTED_VOLUME]["delete_protected"] is True
    assert payload(command(cli, sandbox, "list", account=EMPTY_PROJECT))["volumes"] == []
    error = command(cli, sandbox, "list", account=UNAVAILABLE_PROJECT)
    assert error.returncode != 0 and not error.stdout, error.describe()
    assert [entry["query"]["page"] for entry in providers.requests(
        "hetzner", method="GET", path="/volumes", account=PRIMARY_LABEL,
    )] == ["1", "2", "3"]
    assert providers.mutations("hetzner") == []


def test_cli_refuses_invalid_volume_changes_without_writes(cli, journey, providers) -> None:
    sandbox = volume_home(journey, providers)
    for args in (
        ("attach", str(ATTACHED_VOLUME), str(fleet.HZ_WEB_1.server_id)),
        ("attach", str(PRIMARY_VOLUME), str(fleet.HZ_BUILD_1.server_id)),
        ("grow", str(PRIMARY_VOLUME), "--size", "10"),
        ("delete", str(PROTECTED_VOLUME)),
        ("delete", str(ATTACHED_VOLUME)),
    ):
        refused = command(cli, sandbox, *args, "--preview")
        assert refused.returncode not in {0, 3}, refused.describe()

    rename = ("rename", str(PRIMARY_VOLUME), "data-review")
    declined = command(cli, sandbox, *rename)
    assert declined.returncode == 3 and not declined.stdout, declined.describe()
    preview = review(cli, sandbox, *rename)
    wrong = command(cli, sandbox, *rename, "--confirm", preview["confirm"], account=STAGING)
    assert wrong.returncode != 0 and not wrong.stdout, wrong.describe()
    changed = command(cli, sandbox, "rename", str(PRIMARY_VOLUME), "different", "--confirm", preview["confirm"])
    assert changed.returncode != 0 and not changed.stdout, changed.describe()
    assert providers.mutations("hetzner") == []


def test_cli_create_and_grow_quote_the_selected_project_and_keep_guest_format(cli, journey, providers) -> None:
    sandbox = volume_home(journey, providers)
    staging = providers.hetzner_projects.get(STAGING)
    create = ("create", "new-storage", "--location", "hel1", "--size", "24")
    staged = review(cli, sandbox, *create, account=STAGING)
    assert_quote(staged, location="hel1", size=24, increase=24, currency="USD", gross=SECOND_PRICE[2])
    assert providers.mutations("hetzner") == []
    created = payload(command(cli, sandbox, *create, "--confirm", staged["confirm"], account=STAGING))
    assert created["status"] == "success"
    volume_id = created["volume_id"]
    assert created["marker"] == staged["marker"]
    path = f"/volumes/{volume_id}"
    same = command(cli, sandbox, *create, "--confirm", staged["confirm"], account=STAGING)
    assert len(providers.mutations("hetzner")) == 1, same.describe()

    attach = ("attach", str(volume_id), str(fleet.HZ_SECOND_WEB_1.server_id))
    assert apply(cli, sandbox, *attach, account=STAGING)["status"] == "success"
    before = staging.volume(volume_id)
    grow = ("grow", str(volume_id), "--size", "38")
    preview = review(cli, sandbox, *grow, account=STAGING)
    assert_quote(preview, location="hel1", size=38, increase=14, currency="USD", gross=SECOND_PRICE[2])
    assert "guest filesystem" in preview["effect"]
    grown = payload(command(cli, sandbox, *grow, "--confirm", preview["confirm"], account=STAGING))
    assert grown["status"] == "success" and grown["volume"]["size"] == 38
    after = staging.volume(volume_id)
    assert after["format"] == before["format"]
    assert after["linux_device"] == before["linux_device"]

    create_body = providers.mutations("hetzner")[0]["body"]
    assert create_body["labels"] == {"servonaut-volume-request": staged["marker"]}
    assert [(event["account"], event["method"], event["api_path"], event["body"])
            for event in providers.mutations("hetzner")] == [
        (STAGING, "POST", "/volumes", {"name": "new-storage", "location": "hel1", "size": 24,
                                       "labels": create_body["labels"]}),
        (STAGING, "POST", f"{path}/actions/attach",
         {"assignee": {"type": "server", "id": fleet.HZ_SECOND_WEB_1.server_id}, "automount": False}),
        (STAGING, "POST", f"{path}/actions/resize", {"size": 38}),
    ]


def test_cli_edits_and_deletes_a_detached_volume_after_removing_protection(cli, journey, providers) -> None:
    sandbox = volume_home(journey, providers)
    volume_id = str(ATTACHED_VOLUME)
    path = f"/volumes/{volume_id}"
    grow = ("grow", volume_id, "--size", "42")
    preview = review(cli, sandbox, *grow)
    assert_quote(preview, location="fsn1", size=42, increase=12, currency="EUR", gross=PRIMARY_PRICE[2])
    grown = payload(command(cli, sandbox, *grow, "--confirm", preview["confirm"]))["volume"]
    assert grown["size"] == 42 and grown["format"] == "ext4"
    assert providers.hetzner.volume_filesystem_sizes[ATTACHED_VOLUME] == ATTACHED_FILESYSTEM_GB
    assert apply(cli, sandbox, "detach", volume_id)["volume"]["assignee"] is None
    assert apply(cli, sandbox, "rename", volume_id, "archived-storage")["volume"]["name"] == "archived-storage"
    assert apply(cli, sandbox, "protect", volume_id, "--delete-protected")["volume"]["delete_protected"] is True
    refused = command(cli, sandbox, "delete", volume_id, "--preview")
    assert refused.returncode not in {0, 3}, refused.describe()
    assert apply(cli, sandbox, "protect", volume_id, "--no-delete-protected")["volume"]["delete_protected"] is False
    assert apply(cli, sandbox, "delete", volume_id)["status"] == "success"

    assert [(event["account"], event["method"], event["api_path"], event["body"])
            for event in providers.mutations("hetzner")] == [
        (PRIMARY_LABEL, "POST", f"{path}/actions/resize", {"size": 42}),
        (PRIMARY_LABEL, "POST", f"{path}/actions/detach", None),
        (PRIMARY_LABEL, "PUT", path, {"name": "archived-storage"}),
        (PRIMARY_LABEL, "POST", f"{path}/actions/change_protection", {"delete": True}),
        (PRIMARY_LABEL, "POST", f"{path}/actions/change_protection", {"delete": False}),
        (PRIMARY_LABEL, "DELETE", path, None),
    ]
    assert providers.hetzner.volume(ATTACHED_VOLUME) is None


def test_cli_checks_the_acknowledged_volume_after_provider_metadata_changes(cli, journey, providers) -> None:
    sandbox = volume_home(journey, providers)
    staging = providers.hetzner_projects.get(STAGING)
    staging.script_next_volume(running_reads=None)
    create = ("create", "new-storage", "--location", "hel1", "--size", "24")

    pending = apply(cli, sandbox, *create, account=STAGING)
    assert (pending["status"], pending["accepted"]) == ("pending", True)
    volume_id, action_id = pending["volume_id"], pending["action_id"]
    assert volume_id and action_id
    (submitted,) = providers.mutations("hetzner")

    # The inventory may expose the volume before the create action has settled.
    with staging._lock:
        staging.volumes[volume_id]["status"] = "available"
    refused = command(cli, sandbox, "delete", str(volume_id), "--preview", account=STAGING)
    assert refused.returncode != 0 and not refused.stdout, refused.describe()
    assert "An earlier Hetzner operation is unresolved" in refused.stderr, refused.describe()
    assert providers.mutations("hetzner") == [submitted]

    staging.settle_volume_action(action_id)
    with staging._lock:
        staging.volumes[volume_id].update(name="renamed-storage", labels={})

    recovered = payload(command(cli, sandbox, "status", "create", "new-storage", account=STAGING))
    assert (recovered["status"], recovered["accepted"]) == ("success", True)
    assert (recovered["volume_id"], recovered["action_id"]) == (volume_id, action_id)
    assert recovered["volume"]["name"] == "renamed-storage"
    assert recovered.get("observed_volume") is None
    assert review(cli, sandbox, "delete", str(volume_id), account=STAGING)["target"] == str(volume_id)
    assert providers.mutations("hetzner") == [submitted]


def test_cli_reports_a_marker_only_candidate_after_the_process_dies(
    cli, journey, providers, servonaut_cmd,
) -> None:
    sandbox = volume_home(journey, providers)
    create = ("create", "crash-storage", "--location", "hel1", "--size", "24")
    staged = review(cli, sandbox, *create, account=STAGING)
    submitted = interrupt_committed_post(
        journey, sandbox, providers, servonaut_cmd, *create, "--confirm", staged["confirm"],
        account=STAGING, path="/volumes",
    )
    assert submitted["body"]["labels"] == {"servonaut-volume-request": staged["marker"]}
    fresh = command(cli, sandbox, *create, "--preview", account=STAGING)
    assert fresh.returncode != 0, fresh.describe()
    assert providers.mutations("hetzner") == [submitted]

    staging = providers.hetzner_projects.get(STAGING)
    status = ("status", "create", "crash-storage")
    by_target = payload(command(cli, sandbox, *status, account=STAGING), expected=1)
    by_marker = payload(command(cli, sandbox, *status, "--marker", staged["marker"], account=STAGING), expected=1)
    for receipt in (by_target, by_marker):
        assert (receipt["account"], receipt["status"], receipt["marker"]) == (
            STAGING, "unknown", staged["marker"],
        )
        assert receipt["volume_id"] is receipt["volume"] is receipt["accepted"] is None
        assert receipt["observed_volume"]["name"] == "crash-storage"

    # Replace the candidate externally and reuse its label. The original name
    # is now available, so a name collision cannot explain the submission fence.
    original_id = by_target["observed_volume"]["id"]
    replacement_id = original_id + 100
    staging.remove_volume(original_id)
    staging.seed_volumes([SeedVolume(
        replacement_id, "renamed-storage", 24, "hel1", labels=tuple(submitted["body"]["labels"].items()),
    )])
    observed = payload(command(cli, sandbox, *status, "--marker", staged["marker"], account=STAGING), expected=1)
    assert observed["status"] == "unknown" and observed["volume_id"] is None
    assert observed["accepted"] is None
    assert observed["observed_volume"]["id"] == replacement_id
    again = command(cli, sandbox, *create, "--preview", account=STAGING)
    assert again.returncode != 0, again.describe()
    replay = command(cli, sandbox, *create, "--confirm", staged["confirm"], account=STAGING)
    assert providers.mutations("hetzner") == [submitted], replay.describe()


@pytest.mark.parametrize("account", [PRIMARY_LABEL, STAGING], ids=["missing-primary-files", "missing-named-project-id"])
def test_restored_identity_with_rotated_token_cannot_retry_an_uncertain_volume_create(
    cli, journey, providers, servonaut_cmd, account: str,
) -> None:
    sandbox = volume_home(journey, providers)
    seed = HomeSeeder(sandbox.home)
    config_path = seed.config_path
    sidecar = config_path.with_name(f".{config_path.name}.hetzner-project")
    original_primary_identity = sidecar.read_text()
    create = ("create", "pending-storage", "--location", "hel1", "--size", "24")
    staged = review(cli, sandbox, *create, account=account)
    submitted = interrupt_committed_post(
        journey, sandbox, providers, servonaut_cmd, *create, "--confirm", staged["confirm"],
        account=account, path="/volumes",
    )
    provider = providers.hetzner_projects.get(account)
    with provider._lock:
        (volume,) = [row for row in provider.volumes.values() if row["name"] == "pending-storage"]
        volume.update(name="renamed-storage")
    original_id = volume["id"]
    replacement = token_for("recovered-volume-project")
    providers.hetzner_projects.rotate_token(account, replacement)

    if account == PRIMARY_LABEL:
        config_path.unlink()
        sidecar.unlink()
        journey.env_overrides["HCLOUD_TOKEN"] = replacement
    else:
        raw = seed.read_config()
        saved = next(row for row in raw["hetzner"]["accounts"] if row["label"] == STAGING)
        original_named_identity = saved.pop("recovery_project_id")
        saved["api_token"] = replacement
        config_path.write_text(json.dumps(raw), encoding="utf-8")

    before = len(providers.requests("hetzner", method="GET", path=r"/volumes(?:/\d+)?", account=account))
    status_refusals = []
    for identifiers in ((), ("--marker", staged["marker"]), ("--marker", "e" * 32)):
        looked_up = command(cli, sandbox, "status", "create", "pending-storage", *identifiers, account=account)
        assert looked_up.returncode != 0 and not looked_up.stdout, looked_up.describe()
        assert all(value not in looked_up.stderr for value in (
            staged["marker"], "renamed-storage", str(original_id), replacement,
        )), looked_up.describe()
        status_refusals.append(looked_up.stderr)
    assert len(set(status_refusals)) == 1
    assert len(providers.requests("hetzner", method="GET", path=r"/volumes(?:/\d+)?", account=account)) == before

    attempted = command(cli, sandbox, *create, "--preview", account=account)
    if attempted.returncode == 0:
        # Exercise the actual confirmed route if the fresh preview is incorrectly admitted.
        unexpected = payload(attempted)
        command(cli, sandbox, *create, "--confirm", unexpected["confirm"], account=account)
    assert providers.mutations("hetzner") == [submitted], attempted.describe()
    assert attempted.returncode != 0 and "could not be verified" in attempted.stderr, attempted.describe()
    assert staged["marker"] not in attempted.stderr

    # The replacement token really reaches the provider that holds the accepted resource.
    visible = payload(command(cli, sandbox, "list", account=account))
    assert any(row["id"] == original_id and row["name"] == "renamed-storage" for row in visible["volumes"])
    if account == PRIMARY_LABEL:
        assert sidecar.read_text() != original_primary_identity
    else:
        assert sidecar.read_text() == original_primary_identity
        saved = next(row for row in seed.read_config()["hetzner"]["accounts"] if row["label"] == STAGING)
        assert saved["recovery_project_id"] and saved["recovery_project_id"] != original_named_identity


def test_prior_success_with_another_active_token_does_not_prove_a_separate_volume_project(
    cli, journey, providers, servonaut_cmd,
) -> None:
    sandbox = volume_home(journey, providers)
    seed = HomeSeeder(sandbox.home)
    projects = providers.hetzner_projects
    alternate_token = token_for("active-volume-alias")
    projects.add_token(PRIMARY_LABEL, alternate_token)
    raw = seed.read_config()
    saved = next(row for row in raw["hetzner"]["accounts"] if row["label"] == STAGING)
    saved["api_token"] = alternate_token
    seed.config_path.write_text(json.dumps(raw), encoding="utf-8")

    allocate = ("create", "prior-credential-storage", "--location", "hel1", "--size", "24")
    assert apply(cli, sandbox, *allocate, account=STAGING)["status"] == "success"

    create = ("create", "same-volume-name", "--location", "hel1", "--size", "24")
    staged = review(cli, sandbox, *create)
    submitted = interrupt_committed_post(
        journey, sandbox, providers, servonaut_cmd, *create, "--confirm", staged["confirm"],
        account=PRIMARY_LABEL, path="/volumes",
    )
    with providers.hetzner._lock:
        original = next(row for row in providers.hetzner.volumes.values() if row["name"] == "same-volume-name")
        original["name"] = "renamed-storage"

    for account in (STAGING, EMPTY_PROJECT):
        refusal = command(cli, sandbox, *create, "--preview", account=account)
        if refusal.returncode == 0:
            unexpected = payload(refusal)
            command(cli, sandbox, *create, "--confirm", unexpected["confirm"], account=account)
        assert refusal.returncode != 0 and "could not be verified" in refusal.stderr, refusal.describe()
        assert staged["marker"] not in refusal.stderr
    looked_up = command(
        cli, sandbox, "status", "create", "same-volume-name", "--marker", staged["marker"], account=STAGING,
    )
    assert looked_up.returncode != 0 and staged["marker"] not in looked_up.stdout + looked_up.stderr

    disjoint = ("create", "different-storage", "--location", "hel1", "--size", "24")
    assert apply(cli, sandbox, *disjoint, account=EMPTY_PROJECT)["status"] == "success"
    assert apply(cli, sandbox, *disjoint, account=STAGING)["status"] == "success"
    assert providers.mutations("hetzner")[1] == submitted
    assert [(row["account"], row["body"]["name"]) for row in providers.mutations("hetzner")] == [
        (PRIMARY_LABEL, "prior-credential-storage"), (PRIMARY_LABEL, "same-volume-name"),
        (EMPTY_PROJECT, "different-storage"), (PRIMARY_LABEL, "different-storage"),
    ]
