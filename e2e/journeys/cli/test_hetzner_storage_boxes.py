"""Storage Box management through the real CLI and the local provider fake."""

from __future__ import annotations

import json
import secrets

import pytest

from e2e.harness import hetzner_storage_boxes as boxes
from e2e.harness.fake_providers.hetzner_storage_boxes import BoxOutcome
from e2e.harness.seed import HomeSeeder
from e2e.harness.terminal import run_in_terminal
from servonaut.services.hetzner_storage_box_api import REQUEST_LABEL

pytestmark = pytest.mark.e2e_pr


def _home(journey, providers, **labels):
    sandbox = journey.new_sandbox()
    boxes.seed_box_projects(HomeSeeder(sandbox.home), providers, **labels)
    return sandbox


def _cli(cli, home, *args, account=boxes.PRIMARY, stdin=None):
    scope = ("--account", account) if account is not None else ()
    return cli(home, "hetzner", "storage-boxes", *args, *scope, "--json", stdin=stdin)


def _json(result, expected=0):
    assert result.returncode == expected, result.describe()
    return json.loads(result.stdout)


def _preview(cli, home, *args, account=boxes.PRIMARY):
    result = _cli(cli, home, *args, "--preview", account=account)
    assert result.returncode == 3 and not result.stdout, result.describe()
    return json.JSONDecoder().raw_decode(result.stderr)[0]


def test_cli_acknowledges_an_unanswered_box_resize_on_its_original_project(cli, journey, providers, servonaut_cmd):
    home = _home(journey, providers)
    identity = str(boxes.STAGING_BOX)
    growth = ("resize", identity, "--type-id", str(boxes.LARGE_TYPE))
    preview = _preview(cli, home, *growth, account=boxes.STAGING)
    project = providers.storage_box_projects.get(boxes.STAGING)
    project.next_outcome = BoxOutcome(lose_response=True)
    result = _json(_cli(cli, home, *growth, "--confirm", preview["confirmation"], account=boxes.STAGING), expected=1)
    assert result["accepted"] is None and result["observed_result"] == "expected_state"
    marker = result["marker"]
    phrase = f"{boxes.STAGING}/storage-boxes/resize/{identity}/{marker}/acknowledge"
    args = ("hetzner", "storage-boxes", "acknowledge", "resize", identity, "--marker", marker,
            "--account", boxes.STAGING, "--json")
    terminal = run_in_terminal(
        [*servonaut_cmd, *args], env=journey.child_env(home), cwd=home.base,
        until=lambda output: "to acknowledge: " in output, keys=(phrase + "\n").encode(),
        description="Acknowledge an unanswered Storage Box resize",
    )
    assert terminal.returncode == 0, terminal.text
    assert "operator_acknowledged_unknown" in terminal.text and "reviewed_pricing" in terminal.text
    looked_up = _json(_cli(cli, home, "status", "resize", identity, "--marker", marker, account=boxes.STAGING), expected=1)
    assert looked_up["status"] == "unknown" and looked_up["operator_disposition"]["fence_active"] is False
    foreign = _cli(cli, home, "status", "resize", identity, "--marker", marker)
    assert foreign.returncode != 0 and marker not in foreign.stdout + foreign.stderr
    fresh = _preview(cli, home, "protect", identity, "--delete-protection", account=boxes.STAGING)
    assert "may already have taken effect" in fresh["recovery_warning"]
    (wire,) = providers.mutations("hetzner-storage")
    assert wire["account"] == boxes.STAGING and wire["body"] == {"storage_box_type": "bx21"}


def test_selected_storage_box_project_and_reviewed_rollback(cli, journey, providers):
    home = _home(journey, providers)
    primary = _json(_cli(cli, home, "list"))
    staging = _json(_cli(cli, home, "list", account=boxes.STAGING))
    assert (primary[0]["name"], staging[0]["name"]) == (boxes.NAME, boxes.NAME)
    assert (primary[0]["id"], staging[0]["id"]) == (boxes.PRIMARY_BOX, boxes.STAGING_BOX)
    wrong = _cli(cli, home, "show", str(boxes.PRIMARY_BOX), account=boxes.STAGING)
    assert wrong.returncode == 1 and not wrong.stdout, wrong.describe()
    assert _json(_cli(cli, home, "list", account=boxes.EMPTY)) == []
    error = _cli(cli, home, "list", account=boxes.UNAVAILABLE)
    assert error.returncode == 1 and not error.stdout, error.describe()

    rollback = ("rollback", str(boxes.PRIMARY_BOX), str(boxes.OLDER_SNAPSHOT))
    review = _preview(cli, home, *rollback)
    assert [item["id"] for item in review["impact"]["newer_snapshots"]] == [boxes.LATEST_SNAPSHOT]
    refused = _cli(cli, home, *rollback, "--confirm", review["confirmation"], account=boxes.STAGING)
    assert refused.returncode != 0 and not refused.stdout, refused.describe()
    assert providers.mutations() == []
    receipt = _json(_cli(cli, home, *rollback, "--confirm", review["confirmation"]))
    assert receipt["status"] == "success" and receipt["marker"] == review["marker"]
    (mutation,) = providers.mutations("hetzner-storage")
    assert (mutation["account"], mutation["api_path"], mutation["body"]) == (
        boxes.PRIMARY, f"/storage_boxes/{boxes.PRIMARY_BOX}/actions/rollback_snapshot",
        {"snapshot": f"snapshot-{boxes.OLDER_SNAPSHOT}"},
    )
    assert providers.requests("hetzner") == []


def test_cli_box_confirmations_name_the_registry_project_for_colliding_ids(cli, journey, providers):
    primary_label, secondary_label = "Main-Archive", "Remote-Archive"
    home = _home(journey, providers, primary_label=primary_label, staging_label=secondary_label)
    box_id = boxes.PRIMARY_BOX
    secondary = providers.storage_box_projects.get(boxes.STAGING)
    secondary.seed_box(box_id, "remote-box", type_id=boxes.SMALL_TYPE, location="hel1")
    for label, project, name in (
        (secondary_label.lower(), secondary_label, "remote-box"), (None, primary_label, boxes.NAME),
    ):
        shown = _json(_cli(cli, home, "show", str(box_id), account=label))
        assert (shown["id"], shown["account"], shown["name"]) == (box_id, project, name)
        listed = _json(_cli(cli, home, "list", account=label))
        assert {row["account"] for row in listed} == {project}
        assert next(row["name"] for row in listed if row["id"] == box_id) == name

    text = cli(home, "hetzner", "storage-boxes", "list", "--account", secondary_label.lower())
    assert text.returncode == 0 and text.stdout.startswith(f"Hetzner project {secondary_label}\n")

    change = ("protect", str(box_id), "--delete-protection")
    main = _preview(cli, home, *change, account=None)
    remote = _preview(cli, home, *change, account=secondary_label.lower())
    for review, project in ((main, primary_label), (remote, secondary_label)):
        assert review["account"] == project
        assert review["confirmation"].startswith(f"{project}/storage-box/{box_id}/protect@")

    request_count = len(providers.requests("hetzner-storage"))
    refused = _cli(cli, home, *change, "--confirm", main["confirmation"], account=secondary_label.lower())
    assert refused.returncode != 0 and not refused.stdout
    assert len(providers.requests("hetzner-storage")) == request_count

    for review, label, project in ((main, None, primary_label), (remote, secondary_label.lower(), secondary_label)):
        applied = _json(_cli(cli, home, *change, "--confirm", review["confirmation"], account=label))
        assert (applied["status"], applied["account"], applied["box_id"]) == ("success", project, box_id)
    assert [row["account"] for row in providers.mutations("hetzner-storage")] == [boxes.PRIMARY, boxes.STAGING]
    audit = home.home / ".servonaut" / "hetzner_audit.jsonl"
    entries = (json.loads(line) for line in audit.read_text().splitlines())
    submitted = [row["account"] for row in entries if row.get("status") == "submitting"]
    assert submitted == [primary_label, secondary_label]


def test_provision_with_a_local_password_and_resume_the_same_cli_receipt(cli, journey, providers):
    home = _home(journey, providers)
    create = ("create", "weekly-box", "--type-id", str(boxes.SMALL_TYPE), "--location", "hel1")
    review = _preview(cli, home, *create, account=boxes.STAGING)
    assert review["pricing"]["rates"]["price_monthly"]["gross"] == "5.0000"
    assert review["requires_password"] and "password" not in review["arguments"]
    reference = ("--confirm", review["confirmation"])
    no_input = _cli(cli, home, *create, *reference, account=boxes.STAGING)
    assert no_input.returncode == 4 and not no_input.stdout, no_input.describe()
    assert providers.mutations() == []

    secret = f"{secrets.token_urlsafe(24)}Aa1!"
    state = providers.storage_box_projects.get(boxes.STAGING)
    state.next_outcome = BoxOutcome(running_reads=None)
    accepted = _cli(cli, home, *create, *reference, "--password-stdin", account=boxes.STAGING, stdin=secret + "\n")
    exposed = secret in accepted.stdout + accepted.stderr
    assert not exposed, "The process must not emit the local password."
    pending = _json(accepted)
    assert (pending["status"], pending["accepted"]) == ("pending", True)
    state.finish_action(pending["action_id"])
    status = _json(_cli(cli, home, "status", "create", "weekly-box", "--marker", pending["marker"], account=boxes.STAGING))
    assert status["status"] == "success" and status["box"]["name"] == "weekly-box"
    replay = _json(_cli(cli, home, *create, *reference, account=boxes.STAGING))
    assert replay["status"] == "success" and replay["box_id"] == status["box_id"]
    (post,) = providers.mutations("hetzner-storage")
    redacted = post["body"]["password"] == "<redacted>"
    assert redacted, "The fake provider must redact the password."
    assert post["account"] == boxes.STAGING and post["body"]["location"] == "hel1"


def _confirm_with_password(cli, home, arguments, review, *, expected=0):
    secret = f"{secrets.token_urlsafe(24)}Aa1!"
    result = _cli(cli, home, *arguments, "--confirm", review["confirmation"], "--password-stdin", stdin=secret + "\n")
    exposed = secret in result.stdout + result.stderr
    assert not exposed, "The process must not emit the local password."
    return _json(result, expected)


@pytest.mark.parametrize("outcome", [
    BoxOutcome(omit_action=True),
    BoxOutcome(extra_action_resources=(("primary_ip", 8590900),)),
])
def test_cli_reads_direct_box_id_even_when_original_action_is_unavailable(cli, journey, providers, outcome):
    home = _home(journey, providers)
    name = "weekly-box"
    create = ("create", name, "--type-id", str(boxes.SMALL_TYPE), "--location", "fsn1")
    review = _preview(cli, home, *create)
    providers.storage_box_projects.get(boxes.PRIMARY).next_outcome = outcome
    receipt = _confirm_with_password(cli, home, create, review)
    box_id = receipt["box_id"]
    assert type(box_id) is int and box_id > 0

    path = f"/storage_boxes/{box_id}"
    requests_before = len(providers.requests("hetzner-storage", method="GET", path=path))
    status = _json(_cli(cli, home, "status", "create", name, "--marker", review["marker"]))
    assert (status["status"], status["accepted"], status["action_id"]) == ("pending", True, None)
    assert status["box"]["id"] == box_id and status["box"]["name"] == name
    assert len(providers.requests("hetzner-storage", method="GET", path=path)) == requests_before + 1
    assert len(providers.mutations("hetzner-storage")) == 1


@pytest.mark.parametrize("outcome", [
    BoxOutcome(lose_response=True),
    BoxOutcome(substitute_error=(409, None)),
    BoxOutcome(substitute_error=(409, "not_found")),
])
def test_cli_ambiguous_create_observes_a_scoped_copied_marker_without_releasing_the_fence(cli, journey, providers, outcome):
    home = _home(journey, providers)
    name = "weekly-box"
    create = ("create", name, "--type-id", str(boxes.SMALL_TYPE), "--location", "fsn1")
    review = _preview(cli, home, *create)
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    state.next_outcome = outcome
    receipt = _confirm_with_password(cli, home, create, review, expected=1)
    assert (receipt["status"], receipt["accepted"], receipt["box_id"], receipt["action_id"]) == (
        "unknown", None, None, None,
    )
    replacement_id = 8590901
    with state.lock:
        original = next(value for value in state.boxes.values() if value["name"] == name)
        original.update(name="renamed-box", labels={})
        state.seed_box(replacement_id, "other-box", type_id=boxes.SMALL_TYPE)
        state.boxes[replacement_id]["labels"][REQUEST_LABEL] = review["marker"]
    other = providers.storage_box_projects.get(boxes.STAGING)
    with other.lock:
        other.boxes[boxes.STAGING_BOX]["labels"][REQUEST_LABEL] = review["marker"]

    status_args = ("status", "create", name, "--marker", review["marker"])
    status = _json(_cli(cli, home, *status_args), expected=1)
    assert (status["status"], status["accepted"], status["box_id"], status["action_id"]) == (
        "unknown", None, None, None,
    )
    assert status["box"] is None and status["observed_box"]["id"] == replacement_id
    assert "labels" not in status["observed_box"]
    requests = len(providers.requests("hetzner-storage"))
    refused = _cli(cli, home, *status_args, account=boxes.STAGING)
    assert refused.returncode != 0 and not refused.stdout, refused.describe()
    assert len(providers.requests("hetzner-storage")) == requests
    duplicate = _cli(cli, home, *create, "--preview")
    assert "needs reconciliation" in duplicate.stderr
    assert len(providers.mutations("hetzner-storage")) == 1


def test_cli_creation_reconciles_only_the_reviewed_box_access(cli, journey, providers):
    home = _home(journey, providers)
    name = "weekly-box"
    create = ("create", name, "--type-id", str(boxes.SMALL_TYPE), "--location", "fsn1", "--no-external")
    review = _preview(cli, home, *create)
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    state.next_outcome = BoxOutcome(running_reads=None)
    receipt = _confirm_with_password(cli, home, create, review)
    state.finish_action(receipt["action_id"])

    status_args = ("status", "create", name, "--marker", review["marker"])
    with state.lock:
        actual = state.boxes[receipt["box_id"]]["access_settings"]
        actual["reachable_externally"] = True
    pending = _json(_cli(cli, home, *status_args))
    assert pending["status"] == "pending" and pending["box"]["access_settings"]["reachable_externally"] is True
    with state.lock:
        actual["reachable_externally"] = False
    checked = _json(_cli(cli, home, *status_args))
    assert checked["status"] == "success" and checked["box"]["access_settings"]["reachable_externally"] is False
    assert len(providers.mutations("hetzner-storage")) == 1


def test_cli_keeps_unpriced_preview_available_and_blocks_confirmation_before_input(cli, journey, providers):
    home = _home(journey, providers)
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    with state.lock:
        state.types[boxes.SMALL_TYPE]["prices"] = []
    create = ("create", "weekly-box", "--type-id", str(boxes.SMALL_TYPE), "--location", "fsn1")
    review = _preview(cli, home, *create)
    assert review["pricing"]["price_status"] == "unknown" and review["pricing"]["rates"] is None
    refused = _cli(cli, home, *create, "--confirm", review["confirmation"])
    assert refused.returncode != 0 and not refused.stdout, refused.describe()
    assert "Refresh pricing and request a new review" in refused.stderr
    assert providers.mutations("hetzner-storage") == []


def test_cli_subaccount_creation_requires_reviewed_directory_and_read_only_access(cli, journey, providers):
    home = _home(journey, providers)
    box_id = str(boxes.PRIMARY_BOX)
    change = ("subaccount-add", box_id, "--name", "browse-archive", "--home-directory", "/archive", "--readonly")
    review = _preview(cli, home, *change)
    state = providers.storage_box_projects.get(boxes.PRIMARY)
    state.next_outcome = BoxOutcome(running_reads=None)
    receipt = _confirm_with_password(cli, home, change, review)
    state.finish_action(receipt["action_id"])

    status_args = ("status", "subaccount_create", box_id, "--marker", review["marker"])
    with state.lock:
        actual = state.subaccounts[boxes.PRIMARY_BOX][receipt["resource_id"]]
        actual["home_directory"] = "/other"
    assert _json(_cli(cli, home, *status_args))["status"] == "pending"
    with state.lock:
        actual["home_directory"] = "/archive"
        actual["access_settings"]["readonly"] = False
    assert _json(_cli(cli, home, *status_args))["status"] == "pending"
    with state.lock:
        actual["access_settings"]["readonly"] = True
    checked = _json(_cli(cli, home, *status_args))
    assert checked["status"] == "success" and checked["resource_id"] == receipt["resource_id"]
    assert len(providers.mutations("hetzner-storage")) == 1


def test_expired_storage_box_confirmation_cannot_submit_in_a_new_process(cli, journey, providers):
    home = _home(journey, providers)
    command = ("delete", str(boxes.PRIMARY_BOX))
    setting = "SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS"
    journey.env_overrides[setting] = "0.001"
    stale = _preview(cli, home, *command)
    expired = _cli(cli, home, *command, "--confirm", stale["confirmation"])
    assert expired.returncode != 0 and "confirmation expired" in expired.stderr
    assert providers.mutations("hetzner-storage") == []

    journey.env_overrides[setting] = "60"
    fresh = _preview(cli, home, *command)
    assert fresh["confirmation"] != stale["confirmation"]
    result = _json(_cli(cli, home, *command, "--confirm", fresh["confirmation"]))
    assert result["status"] == "success"
    assert [row["method"] for row in providers.mutations("hetzner-storage")] == ["DELETE"]
