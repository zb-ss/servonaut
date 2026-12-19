"""Journey: request a snapshot and reconcile its outcome from a new process."""

from __future__ import annotations

import json
import re
import signal
import subprocess
from dataclasses import asdict, replace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from e2e.harness import fleet
from e2e.harness.fake_providers.hetzner import PREFIX, PRIMARY_LABEL, SeedImage, token_for
from e2e.harness.hetzner_images import SECOND_SNAPSHOT_ID
from e2e.harness.processes import require_armed, run_cli
from e2e.harness.provider_redirects import HETZNER_URL_ENV
from e2e.harness.seed import HomeSeeder
from e2e.journeys.hetzner_images import STAGING, seed_projects
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import HetznerAccount
from servonaut.services.config_sync_service import ConfigSyncService

pytestmark = pytest.mark.e2e_pr

SERVER_ID = str(fleet.HZ_SECOND_WEB_1.server_id)
CREATE_PATH = f"/servers/{SERVER_ID}/actions/create_image"
DESCRIPTION = "Before maintenance"
_CREATE_SNAPSHOT = (
    "hetzner", "images", "create", SERVER_ID, "--description", DESCRIPTION,
    "--account", STAGING, "--confirm", f"{STAGING}/server/{SERVER_ID}", "--json",
)
_SNAPSHOT_STATUS = ("hetzner", "images", "snapshot-status", SERVER_ID, "--account", STAGING, "--json")
_INTERRUPT_BEFORE_POST = """\
import os
import signal
import sys
from pathlib import Path
from urllib.parse import urlsplit
from unittest.mock import patch

from requests.adapters import HTTPAdapter

from servonaut.config.manager import CONFIG_DIR
from servonaut.main import main

config_dir, post_path = sys.argv[1:3]
assert CONFIG_DIR == Path(config_dir), "The CLI must use the seeded test home"
del sys.argv[1:3]
send = HTTPAdapter.send

def interrupt(adapter, request, **kwargs):
    if request.method == "POST" and urlsplit(request.url).path == post_path:
        print("Interrupted before sending the snapshot POST", file=sys.stderr, flush=True)
        os.kill(os.getpid(), signal.SIGKILL)
    return send(adapter, request, **kwargs)

with patch.object(HTTPAdapter, "send", interrupt):
    main()
"""


def _snapshot_preview_marker(stderr: str) -> str:
    preview_json = re.search(r"(?ms)^\{.*?^\}", stderr)
    assert preview_json is not None, stderr
    return json.loads(preview_json.group())["marker"]


def _replace_project_token(seed: HomeSeeder, token: str, *, new_project: bool = False) -> None:
    config = seed.read_config()
    selected = next(entry for entry in config["hetzner"]["accounts"] if entry["label"] == STAGING)
    assert selected["recovery_project_id"], "The configured slot needs a persisted recovery identity"
    selected["api_token"] = token
    if new_project:
        selected["recovery_project_id"] = uuid4().hex
    seed.config_path.write_text(json.dumps(config), encoding="utf-8")


def test_snapshot_without_provider_evidence_remains_unresolved(journey, providers, cli, servonaut_cmd) -> None:
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    config_dir = sandbox.home / ".servonaut"
    post_path = f"{PREFIX}{CREATE_PATH}"
    target = f"{STAGING}/server/{SERVER_ID}"
    create = ("hetzner", "images", "create", SERVER_ID, "--account", STAGING,
              "--confirm", target, "--json", "--description")
    interrupted = run_cli(
        [servonaut_cmd[0], "-c", _INTERRUPT_BEFORE_POST, str(config_dir), post_path],
        *create, DESCRIPTION, env=journey.child_env(sandbox), cwd=sandbox.base,
        armed_log=journey.armed_log, log=journey.children,
    )
    assert interrupted.returncode == -signal.SIGKILL, interrupted.describe()
    assert "Interrupted before sending the snapshot POST" in interrupted.stderr
    assert not interrupted.stdout
    assert (config_dir / "hetzner-image-recovery").is_dir()
    marker = _snapshot_preview_marker(interrupted.stderr)
    assert providers.mutations("hetzner") == []

    for identifiers in ((), ("--marker", marker)):
        lookup = cli(sandbox, *_SNAPSHOT_STATUS, *identifiers)
        assert lookup.returncode == 1, lookup.describe()
        receipt = json.loads(lookup.stdout)
        assert (receipt["status"], receipt["account"], receipt["marker"]) == ("unknown", STAGING, marker)
        assert receipt["image_id"] is receipt["action_id"] is None
    lookups = providers.requests("hetzner", method="GET", path="/images", account=STAGING)
    assert any(marker in request["query"].get("label_selector", "") for request in lookups)

    attempted = cli(sandbox, *create, "A fresh snapshot description")
    assert attempted.returncode != 0 and "status" in attempted.stderr.lower(), attempted.describe()
    assert providers.mutations("hetzner") == []


def _interrupt_accepted_snapshot(journey, sandbox, providers, servonaut_cmd) -> tuple[str, dict]:
    hold = providers.hold_next_accepted_post("hetzner", account=STAGING, path=CREATE_PATH)
    try:
        with subprocess.Popen(
            [*servonaut_cmd, *_CREATE_SNAPSHOT], env=journey.child_env(sandbox), cwd=sandbox.base,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as process:
            try:
                accepted = hold.accepted.wait(15)
                assert not accepted or process.poll() is None
            finally:
                if process.poll() is None:
                    process.kill()
                stdout, stderr = process.communicate(timeout=10)
                journey.children.append(f"Snapshot submission exited {process.returncode}\n{stdout}\n{stderr}")
    finally:
        hold.release.set()

    require_armed(journey.armed_log, pid=process.pid)
    assert accepted, f"The fake never accepted the snapshot\n{stdout}\n{stderr}"
    assert process.returncode == -signal.SIGKILL
    assert not stdout, "The submitting CLI must die before it writes a receipt"
    (submitted,) = providers.mutations("hetzner")
    assert (submitted["account"], submitted["method"], submitted["api_path"], submitted["status"]) == (
        STAGING, "POST", CREATE_PATH, 201,
    )

    marker = _snapshot_preview_marker(stderr)
    assert marker in submitted["body"]["labels"].values()
    return marker, submitted


@pytest.mark.parametrize("connection_change", ("unchanged", "rotated-token", "alternate-endpoint"))
def test_snapshot_lookup_keeps_the_fence_when_the_submitting_cli_dies(
    journey, providers, cli, servonaut_cmd, connection_change: str,
) -> None:
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_projects(seed, providers)
    marker, submitted = _interrupt_accepted_snapshot(journey, sandbox, providers, servonaut_cmd)
    project = providers.hetzner_projects.get(STAGING)
    (candidate,) = [image for image in project.images.values() if marker in image["labels"].values()]
    if connection_change == "rotated-token":
        replacement_token = token_for("rotated-project")
        projects = providers.hetzner_projects
        projects.rotate_token(STAGING, replacement_token)
        assert projects.for_token(token_for(STAGING)) is None
        assert projects.for_token(replacement_token) is projects.get(STAGING)
        _replace_project_token(seed, replacement_token)
    elif connection_change == "alternate-endpoint":
        journey.env_overrides[HETZNER_URL_ENV] = providers.hetzner_url.replace("127.0.0.1", "localhost")

    replay = cli(sandbox, *_CREATE_SNAPSHOT)
    assert replay.returncode != 0 and "status" in replay.stderr.lower(), replay.describe()
    assert providers.mutations("hetzner") == [submitted]
    by_target = cli(sandbox, *_SNAPSHOT_STATUS)
    by_marker = cli(sandbox, *_SNAPSHOT_STATUS, "--marker", marker)
    if connection_change == "unchanged":
        for lookup in (by_target, by_marker):
            assert _unknown_snapshot(lookup, marker)["observed_image_id"] == candidate["id"]
        # Simulate an external deletion and a different image carrying the
        # same provider label, with the same source server and description.
        replacement_id = candidate["id"] + 100
        with project._lock:
            project.images.pop(candidate["id"])
        project.seed_images([SeedImage(
            replacement_id, "snapshot", DESCRIPTION,
            created_from=(int(SERVER_ID), fleet.HZ_SECOND_WEB_1.name),
            labels=tuple(candidate["labels"].items()),
        )])
        # A caller providing the observed replacement ID still has no
        # acknowledgement from the original submission.
        observed = cli(sandbox, *_SNAPSHOT_STATUS, "--marker", marker, "--image-id", str(replacement_id))
        assert _unknown_snapshot(observed, marker)["observed_image_id"] == replacement_id
        repeated = cli(sandbox, *_CREATE_SNAPSHOT)
        assert repeated.returncode != 0, repeated.describe()
    else:
        for lookup in (by_target, by_marker):
            assert lookup.returncode != 0, lookup.describe()
            output = lookup.stdout + lookup.stderr
            assert all(secret not in output for secret in (marker, str(candidate["id"]), DESCRIPTION))
        assert not providers.requests(
            "hetzner", method="GET", path=r"/images(?:/\d+)?", account=STAGING,
        )
    assert providers.mutations("hetzner") == [submitted]


def _unknown_snapshot(result, marker: str) -> dict:
    assert result.returncode == 1, result.describe()
    receipt = json.loads(result.stdout)
    assert (receipt["status"], receipt["account"], receipt["marker"]) == ("unknown", STAGING, marker)
    assert receipt["image_id"] is receipt["action_id"] is receipt["accepted"] is None
    assert receipt["image"] is None
    return receipt


def test_snapshot_rotation_can_check_ids_captured_in_the_submission_reply(journey, providers, cli) -> None:
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_projects(seed, providers)
    project = providers.hetzner_projects.get(STAGING)
    project.script_next_snapshot(running_reads=None)
    result = cli(sandbox, *_CREATE_SNAPSHOT)
    assert result.returncode == 0, result.describe()
    pending = json.loads(result.stdout)
    assert pending["status"] == "pending" and pending["accepted"] is True
    assert pending["image_id"] and pending["action_id"]

    replacement = token_for("rotated-acknowledged-project")
    providers.hetzner_projects.rotate_token(STAGING, replacement)
    _replace_project_token(seed, replacement)
    project.finish_snapshot(pending["action_id"])
    lookup = cli(sandbox, *_SNAPSHOT_STATUS, "--marker", pending["marker"])
    assert lookup.returncode == 0, lookup.describe()
    status = json.loads(lookup.stdout)
    assert (status["status"], status["accepted"]) == ("success", True)
    assert (status["image_id"], status["action_id"]) == (pending["image_id"], pending["action_id"])
    (submitted,) = providers.mutations("hetzner")
    assert (submitted["account"], submitted["api_path"]) == (STAGING, CREATE_PATH)


@pytest.mark.parametrize("separate_removal", [False, True], ids=["one-pull", "two-pulls"])
def test_sync_cannot_admit_a_new_paid_snapshot_scope_for_an_unverified_project(
    journey, providers, cli, servonaut_cmd, separate_removal: bool,
) -> None:
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_projects(seed, providers)
    marker, submitted = _interrupt_accepted_snapshot(journey, sandbox, providers, servonaut_cmd)

    manager = ConfigManager(config_path=seed.config_path)
    sync = ConfigSyncService(Mock(), manager)
    original = next(a for a in manager.get().hetzner.accounts if a.label == STAGING)
    original_id = original.recovery_project_id
    assert original_id
    remote = sync._strip_sensitive(asdict(manager.get()))
    old_slot = next(a for a in remote["hetzner"]["accounts"] if a["label"] == STAGING)
    assert "api_token" not in old_slot and "recovery_project_id" not in old_slot

    renamed = "renamed-project"
    if separate_removal:
        remote["hetzner"]["accounts"].remove(old_slot)
        sync.apply_remote_config(remote)
        # A separate, freshly loaded sync session later sees the new label.
        manager = ConfigManager(config_path=seed.config_path)
        sync = ConfigSyncService(Mock(), manager)
        remote = sync._strip_sensitive(asdict(manager.get()))
        remote["hetzner"]["accounts"].append({"label": renamed})
    else:
        old_slot["label"] = renamed
    sync.apply_remote_config(remote)

    replacement = token_for("rotated-project")
    providers.hetzner_projects.rotate_token(STAGING, replacement)
    current = manager.get()
    next(a for a in current.hetzner.accounts if a.label == renamed).api_token = replacement
    manager.save(current)

    refused = cli(
        sandbox, "hetzner", "images", "create", SERVER_ID, "--account", renamed,
        "--confirm", f"{renamed}/server/{SERVER_ID}", "--description", "After review", "--json",
    )
    assert refused.returncode != 0, refused.describe()
    assert "verified original project" in refused.stderr
    assert "trusted local configuration backup" in refused.stderr
    assert all(
        value not in refused.stdout + refused.stderr
        for value in (marker, original_id, replacement, DESCRIPTION)
    )
    assert providers.mutations("hetzner") == [submitted]

    listed = cli(sandbox, "hetzner", "images", "list", "--account", renamed, "--json")
    assert listed.returncode == 0, listed.describe()
    assert DESCRIPTION in listed.stdout
    assert providers.mutations("hetzner") == [submitted]


def test_sync_allows_paid_snapshot_for_a_genuinely_additional_project(journey, providers, cli) -> None:
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_projects(seed, providers)
    manager = ConfigManager(config_path=seed.config_path)
    sync = ConfigSyncService(Mock(), manager)
    additional = "additional-project"
    project = providers.add_hetzner_project(additional)
    server = replace(fleet.HZ_SECOND_WEB_1, server_id=4300100, name="web-2")
    project.seed_servers([server])

    remote = sync._strip_sensitive(asdict(manager.get()))
    remote["hetzner"]["accounts"].append({"label": additional})
    sync.apply_remote_config(remote)
    current = manager.get()
    next(a for a in current.hetzner.accounts if a.label == additional).api_token = project.token
    manager.save(current)

    created = cli(
        sandbox, "hetzner", "images", "create", str(server.server_id), "--account", additional,
        "--confirm", f"{additional}/server/{server.server_id}", "--description", DESCRIPTION, "--json",
    )
    assert created.returncode == 0, created.describe()
    (submitted,) = providers.mutations("hetzner")
    assert (submitted["account"], submitted["api_path"]) == (
        additional, f"/servers/{server.server_id}/actions/create_image",
    )


def test_lost_clone_stops_stock_launches_through_minted_identity_and_other_profiles(
    journey, providers, cli,
) -> None:
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_projects(seed, providers)
    primary_server = str(fleet.HZ_CACHE_1.server_id)
    established = cli(
        sandbox, "hetzner", "images", "create", primary_server, "--account", PRIMARY_LABEL,
        "--description", "Established project snapshot", "--confirm", f"{PRIMARY_LABEL}/server/{primary_server}",
        "--json",
    )
    assert established.returncode == 0, established.describe()
    assert json.loads(established.stdout)["image_id"]

    name = "web-after-backup"
    project = providers.hetzner_projects.get(STAGING)
    project.lose_next_server_create_response = True
    clone = (
        "hetzner", "images", "clone", str(SECOND_SNAPSHOT_ID), name, "--account", STAGING,
        "--type", "cax11", "--location", "fsn1", "--allow-no-ssh-keys", "--json",
        "--confirm", f"{STAGING}/image/{SECOND_SNAPSHOT_ID}/clone/{name}",
    )
    first = cli(sandbox, *clone)
    assert first.stdout, first.describe()
    receipt = json.loads(first.stdout)
    assert receipt["status"] == "unknown" and receipt["server_id"] is None
    server = project.server_named(name)
    assert server is not None
    server["name"] = "renamed-externally"

    stock = ("hetzner", "create", "Web-After-Backup", "--yes", "--no-wait", "--json")
    same = cli(sandbox, *stock, "--account", STAGING)
    assert same.returncode != 0 and "unresolved" in same.stderr, same.describe()

    raw = seed.read_config()
    account = next(entry for entry in raw["hetzner"]["accounts"] if entry["label"] == STAGING)
    prev_identity = account.pop("recovery_project_id")
    replacement = token_for("restored-account")
    providers.hetzner_projects.rotate_token(STAGING, replacement)
    account["api_token"] = replacement
    seed.config_path.write_text(json.dumps(raw), encoding="utf-8")
    for attempted in ((*stock, "--account", STAGING), clone):
        refused = cli(sandbox, *attempted)
        assert refused.returncode != 0 and "another project on this device" in refused.stderr, refused.describe()
        assert receipt["marker"] not in refused.stderr + refused.stdout
    updated = next(a for a in ConfigManager(config_path=seed.config_path).load().hetzner.accounts if a.label == STAGING)
    assert updated.recovery_project_id and updated.recovery_project_id != prev_identity
    assert [(call["account"], call["api_path"]) for call in providers.mutations("hetzner")] == [
        (PRIMARY_LABEL, f"/servers/{primary_server}/actions/create_image"), (STAGING, "/servers"),
    ]

    key = providers.hetzner.seed_ssh_key(
        "launch-review", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA qa",
    )
    same_name = cli(sandbox, *stock, "--account", PRIMARY_LABEL, "--ssh-key", str(key["id"]))
    assert same_name.returncode != 0 and "another project on this device" in same_name.stderr, same_name.describe()
    assert receipt["marker"] not in same_name.stderr + same_name.stdout
    independent = cli(sandbox, "hetzner", "create", "unrelated-server", "--yes", "--no-wait", "--json",
                      "--account", PRIMARY_LABEL, "--ssh-key", str(key["id"]))
    assert independent.returncode == 0, independent.describe()
    assert [(call["account"], call["body"]["name"]) for call in providers.mutations("hetzner")
            if call["api_path"] == "/servers"] == [(STAGING, name), (PRIMARY_LABEL, "unrelated-server")]


@pytest.mark.parametrize('operation', ['snapshot', 'clone'])
def test_two_active_credentials_and_earlier_success_do_not_authorize_a_second_paid_write(
    journey, providers, cli, operation,
) -> None:
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_projects(seed, providers)
    project = providers.hetzner_projects.get(STAGING)
    alternate = 'staging-alias'
    alternate_token = token_for(alternate)
    providers.hetzner_projects.add_token(STAGING, alternate_token)
    assert providers.hetzner_projects.for_token(token_for(STAGING)) is project
    assert providers.hetzner_projects.for_token(alternate_token) is project
    manager = ConfigManager(config_path=seed.config_path)
    config = manager.load()
    config.hetzner.accounts.append(HetznerAccount(label=alternate, api_token=alternate_token))
    manager.save(config)
    identities = {account.label: account.recovery_project_id for account in manager.load().hetzner.accounts}
    assert identities[STAGING] and identities[alternate] and identities[STAGING] != identities[alternate]

    def snapshot(account: str, source: str) -> tuple[str, ...]:
        return ('hetzner', 'images', 'create', source, '--account', account, '--description', DESCRIPTION,
                '--confirm', f'{account}/server/{source}', '--json')

    proof_server = str(fleet.HZ_SECOND_LB_1.server_id)
    previous = cli(sandbox, *snapshot(alternate, proof_server))
    assert previous.returncode == 0, previous.describe()
    assert json.loads(previous.stdout)['image_id']

    name = 'lost-server'

    def clone(account: str) -> tuple[str, ...]:
        return ('hetzner', 'images', 'clone', str(SECOND_SNAPSHOT_ID), name, '--account', account,
                '--type', 'cax11', '--location', 'fsn1', '--allow-no-ssh-keys', '--json',
                '--confirm', f'{account}/image/{SECOND_SNAPSHOT_ID}/clone/{name}')

    if operation == 'clone':
        project.lose_next_server_create_response = True
        first = cli(sandbox, *clone(STAGING))
        server = project.server_named(name)
        assert server is not None
        server['name'] = 'renamed-externally'
        retry = clone(alternate)
        status = ('hetzner', 'images', 'clone-status', name, '--account', alternate, '--json')
    else:
        project.script_next_snapshot(lose_response=True)
        first = cli(sandbox, *snapshot(STAGING, SERVER_ID))
        retry = snapshot(alternate, SERVER_ID)
        status = ('hetzner', 'images', 'snapshot-status', SERVER_ID, '--account', alternate, '--json')
    assert first.stdout, first.describe()
    receipt = json.loads(first.stdout)
    assert receipt['status'] == 'unknown'
    before = providers.mutations('hetzner')
    assert len(before) == 2 and all(request['account'] == STAGING for request in before)
    for args in (retry, (*status, '--marker', receipt['marker'])):
        refused = cli(sandbox, *args)
        assert refused.returncode != 0, refused.describe()
        assert receipt['marker'] not in refused.stderr + refused.stdout
    if operation == 'clone':
        stock = cli(sandbox, 'hetzner', 'create', 'Lost-Server', '--account', alternate, '--yes', '--json')
        assert stock.returncode != 0 and 'another project on this device' in stock.stderr, stock.describe()
    assert providers.mutations('hetzner') == before

    permitted = cli(sandbox, *snapshot(alternate, proof_server))
    assert permitted.returncode == 0, permitted.describe()
    assert len(providers.mutations('hetzner')) == 3


@pytest.mark.parametrize("new_project_id", (False, True), ids=("same-slot", "new-project-id"))
def test_snapshot_recovery_cannot_adopt_a_replacement_projects_image(
    journey, providers, cli, servonaut_cmd, new_project_id: bool,
) -> None:
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_projects(seed, providers)
    source = fleet.HZ_SECOND_WEB_1
    marker, submitted = _interrupt_accepted_snapshot(journey, sandbox, providers, servonaut_cmd)
    original = providers.hetzner_projects.get(STAGING)
    (accepted,) = [image for image in original.images.values() if marker in image["labels"].values()]
    image_id = accepted["id"]
    foreign_description = "Replacement project image"
    foreign = providers.add_hetzner_project("replacement-project")
    foreign.seed_servers([source])
    # A known marker from another configured project cannot be reinterpreted
    # as this project's receipt, even if its inventory carries a copied label.
    copied_labels = tuple(accepted["labels"].items()) if new_project_id else ()
    foreign.seed_images([SeedImage(
        image_id, "snapshot", foreign_description, created_from=(source.server_id, source.name),
        labels=copied_labels,
    )])
    _replace_project_token(seed, foreign.token, new_project=new_project_id)

    for identifiers in ((), ("--marker", marker, "--image-id", str(image_id))):
        lookup = cli(sandbox, *_SNAPSHOT_STATUS, *identifiers)
        assert lookup.returncode != 0, lookup.describe()
        output = lookup.stdout + lookup.stderr
        assert all(value not in output for value in (DESCRIPTION, foreign_description, foreign.token, marker))

    if not new_project_id:
        refused = cli(sandbox, *_CREATE_SNAPSHOT)
        assert refused.returncode != 0, refused.describe()
        refusal = refused.stdout + refused.stderr
        assert marker not in refusal and foreign.token not in refusal
    assert not providers.requests(
        "hetzner", method="GET", path=r"/images(?:/\d+)?", account=foreign.label,
    )
    visible = cli(sandbox, "hetzner", "images", "list", "--account", STAGING, "--json")
    assert visible.returncode == 0, visible.describe()
    assert foreign_description in visible.stdout
    assert providers.mutations("hetzner") == [submitted]


def test_lost_snapshot_reply_only_observes_a_candidate_in_the_selected_project(journey, providers, cli) -> None:
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    project = providers.hetzner_projects.get(STAGING)
    project.script_next_snapshot(running_reads=0, lose_response=True)
    create = ("hetzner", "images", "create", SERVER_ID, "--description", DESCRIPTION, "--json")

    declined = cli(sandbox, *create, "--account", STAGING, stdin="")
    assert declined.returncode != 0, declined.describe()
    assert f"{STAGING}/server/{SERVER_ID}" in declined.stderr
    assert "Attached volumes are excluded" in declined.stderr
    wrong_project = cli(
        sandbox,
        *create,
        "--account",
        PRIMARY_LABEL,
        "--confirm",
        f"{PRIMARY_LABEL}/server/{SERVER_ID}",
    )
    assert wrong_project.returncode != 0, wrong_project.describe()
    assert providers.mutations("hetzner") == []

    created = cli(sandbox, *create, "--account", STAGING, "--confirm", f"{STAGING}/server/{SERVER_ID}")
    assert created.returncode == 1, created.describe()
    receipt = json.loads(created.stdout)
    assert _unknown_snapshot(created, receipt["marker"])["observed_image_id"]
    (submitted,) = providers.mutations("hetzner")
    assert (submitted["account"], submitted["method"], submitted["api_path"], submitted["status"]) == (
        STAGING, "POST", CREATE_PATH, 201,
    )
    assert submitted["body"]["description"] == DESCRIPTION
    assert submitted["body"]["type"] == "snapshot"

    # A new invocation can find an observation without claiming a provider ID.
    reconciled = cli(
        sandbox, "hetzner", "images", "snapshot-status", SERVER_ID,
        "--marker", receipt["marker"], "--account", STAGING, "--json",
    )
    status = _unknown_snapshot(reconciled, receipt["marker"])
    assert status["observed_image_id"] == receipt["observed_image_id"]
    reconciliations = providers.requests("hetzner", method="GET", path="/images", account=STAGING)
    assert any(receipt["marker"] in request["query"].get("label_selector", "") for request in reconciliations)
    assert providers.mutations("hetzner") == [submitted]


def test_pending_snapshot_reports_later_failure_without_recreating(journey, providers, cli) -> None:
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    project = providers.hetzner_projects.get(STAGING)
    project.script_next_snapshot(running_reads=None)

    created = cli(
        sandbox, "hetzner", "images", "create", SERVER_ID, "--description", DESCRIPTION,
        "--account", STAGING, "--confirm", f"{STAGING}/server/{SERVER_ID}", "--json",
    )
    assert created.returncode == 0, created.describe()
    pending = json.loads(created.stdout)
    assert pending["status"] == "pending"
    action_id = pending["action_id"]
    assert action_id
    assert pending["image_id"]

    project.finish_snapshot(action_id, fails=True)
    status = cli(
        sandbox, "hetzner", "images", "snapshot-status", SERVER_ID,
        "--action-id", str(action_id), "--image-id", str(pending["image_id"]),
        "--account", STAGING, "--json",
    )
    assert status.returncode == 1, status.describe()
    failed = json.loads(status.stdout)
    assert (failed["status"], failed["action_id"], failed["account"]) == ("failed", action_id, STAGING)
    assert failed["error"]
    assert providers.requests(
        "hetzner", method="GET", path=f"/servers/actions/{action_id}", account=STAGING,
    )
    assert [(entry["account"], entry["api_path"]) for entry in providers.mutations("hetzner")] == [
        (STAGING, CREATE_PATH),
    ]


def test_snapshot_release_after_token_rotation_keeps_paid_review(journey, providers, cli, servonaut_cmd):
    from e2e.harness.terminal import run_in_terminal

    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_projects(seed, providers)
    marker, submitted = _interrupt_accepted_snapshot(journey, sandbox, providers, servonaut_cmd)
    replacement = token_for("rotated-released-project")
    providers.hetzner_projects.rotate_token(STAGING, replacement)
    _replace_project_token(seed, replacement)

    refused = cli(sandbox, *_CREATE_SNAPSHOT)
    assert refused.returncode != 0, refused.describe()
    assert STAGING in refused.stderr and "snapshot" in refused.stderr
    assert "current token can't check" in refused.stderr, refused.describe()
    assert marker not in refused.stdout and marker not in refused.stderr

    phrase = f"{STAGING}/snapshot/{SERVER_ID}/release-unverified"
    command = (*_SNAPSHOT_STATUS, "--marker", marker, "--release-unverified")
    piped = cli(sandbox, *command, stdin=phrase + "\n")
    assert piped.returncode == 4 and "interactive terminal" in piped.stderr
    assert providers.mutations("hetzner") == [submitted]

    terminal = run_in_terminal(
        [*servonaut_cmd, *command], env=journey.child_env(sandbox), cwd=sandbox.base,
        until=lambda output: "to release: " in output, keys=(phrase + "\n").encode(),
        description="Release unverified snapshot hold",
    )
    require_armed(journey.armed_log, pid=terminal.pid)
    assert terminal.returncode == 1
    assert "can't check the outcome" in terminal.text and "Hetzner Console" in terminal.text
    assert "released without provider evidence" in terminal.text
    assert "operator_released_without_provider_evidence" in terminal.text

    preview = cli(sandbox, "hetzner", "images", "create", SERVER_ID, "--description", "Next snapshot",
                  "--account", STAGING, "--json")
    assert preview.returncode == 3 and "separate monthly charge" in preview.stderr
    assert providers.mutations("hetzner") == [submitted]


def test_snapshot_release_is_refused_when_saved_ids_let_the_rotated_token_check(
    journey, providers, cli, servonaut_cmd,
):
    from e2e.harness.terminal import TerminalTimeout, run_in_terminal

    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_projects(seed, providers)
    project = providers.hetzner_projects.get(STAGING)
    project.script_next_snapshot(running_reads=None)
    created = cli(sandbox, *_CREATE_SNAPSHOT)
    assert created.returncode == 0, created.describe()
    pending = json.loads(created.stdout)
    assert pending["accepted"] is True and pending["image_id"]
    replacement = token_for("rotated-checkable-project")
    providers.hetzner_projects.rotate_token(STAGING, replacement)
    _replace_project_token(seed, replacement)

    command = (*_SNAPSHOT_STATUS, "--marker", pending["marker"], "--release-unverified")
    with pytest.raises(TerminalTimeout) as refused:
        run_in_terminal(
            [*servonaut_cmd, *command], env=journey.child_env(sandbox), cwd=sandbox.base,
            until=lambda output: "to release: " in output, keys=b"\n",
            description="Release a snapshot the rotated token can check",
        )
    assert "can check this submission" in str(refused.value) and "snapshot-status" in str(refused.value)
    assert "to release: " not in str(refused.value)
    assert len(providers.mutations("hetzner")) == 1


def test_snapshot_terminal_acknowledgement_holds_provider_outcome_unknown(journey, providers, cli, servonaut_cmd):
    from e2e.harness.terminal import run_in_terminal

    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home), providers)
    marker, submitted = _interrupt_accepted_snapshot(journey, sandbox, providers, servonaut_cmd)
    observed = _unknown_snapshot(cli(sandbox, *_SNAPSHOT_STATUS, "--marker", marker), marker)["observed_image_id"]
    phrase = f"{STAGING}/cloud/snapshot/{SERVER_ID}/{marker}/acknowledge/observed-{observed}"
    command = (*_SNAPSHOT_STATUS, "--marker", marker, "--acknowledge")
    piped = cli(sandbox, *command, stdin=phrase + "\n")
    assert piped.returncode == 4 and "interactive terminal" in piped.stderr
    assert providers.mutations("hetzner") == [submitted]

    terminal = run_in_terminal(
        [*servonaut_cmd, *command], env=journey.child_env(sandbox), cwd=sandbox.base,
        until=lambda output: "to acknowledge: " in output, keys=(phrase + "\n").encode(),
        description="Acknowledge unknown snapshot outcome",
    )
    require_armed(journey.armed_log, pid=terminal.pid)
    assert terminal.returncode == 1
    assert "Provider status: UNKNOWN" in terminal.text and "separate monthly charge" in terminal.text
    status = _unknown_snapshot(cli(sandbox, *_SNAPSHOT_STATUS, "--marker", marker), marker)
    assert status["operator_disposition"]["disposition"] == "operator_acknowledged_unknown"
    assert status["operator_disposition"]["fence_active"] is False
    preview = cli(sandbox, "hetzner", "images", "create", SERVER_ID, "--description", "Next snapshot",
                  "--account", STAGING, "--json")
    assert preview.returncode == 3 and "separate monthly charge" in preview.stderr
    assert providers.mutations("hetzner") == [submitted]
