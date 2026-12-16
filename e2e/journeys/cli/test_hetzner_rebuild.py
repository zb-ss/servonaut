"""Rebuild through a reviewed CLI request and read its receipt after restart."""

from __future__ import annotations

import json
import re
import signal
import subprocess

import pytest

from e2e.harness.fake_providers.hetzner import REBUILD_RESPONSE_PASSWORD
from e2e.harness.processes import require_armed
from e2e.harness.seed import HomeSeeder
from e2e.journeys.hetzner_images import REBUILD_IMAGE_ID, REBUILD_SERVER_ID, REBUILD_VOLUME_ID, STAGING, seed_rebuild_target

pytestmark = pytest.mark.e2e_pr

_PATH = f"/servers/{REBUILD_SERVER_ID}/actions/rebuild"
_TARGET = f"{STAGING}/server/{REBUILD_SERVER_ID}/rebuild/{STAGING}/image/{REBUILD_IMAGE_ID}"
_REBUILD = ("hetzner", "images", "rebuild", str(REBUILD_SERVER_ID), str(REBUILD_IMAGE_ID), "--account", STAGING, "--json")
_STATUS = ("hetzner", "images", "rebuild-status", str(REBUILD_SERVER_ID), "--account", STAGING, "--json")


def _review(cli, sandbox) -> str:
    result = cli(sandbox, *_REBUILD, "--confirm", _TARGET)
    assert result.returncode != 0 and "--marker" in result.stderr, result.describe()
    result = cli(sandbox, *_REBUILD)
    match = re.search(r"(?ms)^\{.*?^\}", result.stderr)
    assert match is not None, result.describe()
    preview = json.loads(match.group())
    assert preview["target"] == _TARGET
    assert preview["server"]["volume_ids"] == [REBUILD_VOLUME_ID]
    assert "primary disk" in preview["impact"][0]
    return preview["marker"]


def test_rebuild_reconciles_pending_action_in_a_new_cli_process(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_rebuild_target(HomeSeeder(sandbox.home), providers)
    state = providers.hetzner_projects.get(STAGING)
    state.script_next_rebuild(pending=True)
    marker = _review(cli, sandbox)
    assert providers.mutations("hetzner") == []

    submission = cli(sandbox, *_REBUILD, "--marker", marker, "--confirm", _TARGET)
    pending = json.loads(submission.stdout)
    assert (pending["status"], pending["server_id"], pending["image_id"], pending["marker"]) == (
        "pending", REBUILD_SERVER_ID, REBUILD_IMAGE_ID, marker,
    )
    action_id = pending["action_id"]
    state.finish_rebuild(action_id)
    lookup = cli(sandbox, *_STATUS, "--action-id", str(action_id))
    assert lookup.returncode == 0, lookup.describe()
    assert json.loads(lookup.stdout)["status"] == "success"
    assert REBUILD_RESPONSE_PASSWORD not in submission.stdout + submission.stderr + lookup.stdout + lookup.stderr
    assert state.servers[REBUILD_SERVER_ID]["volumes"] == [REBUILD_VOLUME_ID]
    assert state.servers[REBUILD_SERVER_ID]["image"]["id"] == REBUILD_IMAGE_ID
    (request,) = providers.mutations("hetzner")
    assert (request["account"], request["api_path"], request["body"]) == (STAGING, _PATH, {"image": REBUILD_IMAGE_ID})


def test_rebuild_crash_after_provider_accepts_prevents_replay(journey, providers, cli, servonaut_cmd):
    sandbox = journey.new_sandbox()
    seed_rebuild_target(HomeSeeder(sandbox.home), providers)
    marker = _review(cli, sandbox)
    hold = providers.hold_next_accepted_post("hetzner", account=STAGING, path=_PATH)
    try:
        with subprocess.Popen(
            [*servonaut_cmd, *_REBUILD, "--marker", marker, "--confirm", _TARGET],
            env=journey.child_env(sandbox), cwd=sandbox.base, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as process:
            try:
                accepted = hold.accepted.wait(15)
                assert not accepted or process.poll() is None
            finally:
                if process.poll() is None:
                    process.kill()
                stdout, stderr = process.communicate(timeout=10)
                journey.children.append(f"Rebuild submission exited {process.returncode}\n{stdout}\n{stderr}")
    finally:
        hold.release.set()
    require_armed(journey.armed_log, pid=process.pid)
    assert accepted and process.returncode == -signal.SIGKILL and not stdout

    checked = cli(sandbox, *_STATUS, "--marker", marker)
    unknown = json.loads(checked.stdout)
    assert (unknown["status"], unknown["image_id"], unknown["action_id"], unknown["marker"]) == (
        "unknown", REBUILD_IMAGE_ID, None, marker,
    )
    assert "remains blocked" in unknown["next_step"]
    action_id = next(iter(providers.hetzner_projects.get(STAGING).actions))
    guessed = cli(sandbox, *_STATUS, "--action-id", str(action_id), "--marker", marker)
    assert guessed.returncode != 0 and "action ID" in guessed.stderr
    for args in ((), ("--marker", marker, "--confirm", _TARGET)):
        replay = cli(sandbox, *_REBUILD, *args)
        assert replay.returncode != 0 and "status" in replay.stderr.lower(), replay.describe()
    (request,) = providers.mutations("hetzner")
    assert request["api_path"] == _PATH and request["body"] == {"image": REBUILD_IMAGE_ID}
