"""Snapshot status establishes a total HTTP deadline in the real CLI."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from contextlib import closing
from threading import Event

import pytest
from aiohttp import web

from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL
from e2e.harness.seed import HomeSeeder
from e2e.journeys.cli.test_hetzner_snapshots import (
    _CREATE_SNAPSHOT, _SNAPSHOT_STATUS, SERVER_ID, STAGING, seed_projects,
)

pytestmark = pytest.mark.e2e_pr


def _stream_first_action(monkeypatch: pytest.MonkeyPatch, action_id: int) -> tuple[list[float], Event]:
    """Send data within the socket idle timeout while exceeding the watch budget."""
    started: list[float] = []
    disconnected = Event()
    write_eof = web.Response.write_eof

    async def stream(response: web.Response, data: bytes = b"") -> None:
        request = response._req
        if request is None or request.method != "GET" or not request.path.endswith(f"/servers/actions/{action_id}") or started:
            await write_eof(response, data)
            return
        body = response.body
        assert isinstance(body, bytes)
        started.append(time.monotonic())
        step = max(1, len(body) // 22)
        try:
            for offset in range(0, len(body), step):
                await response.write(body[offset:offset + step])
                await asyncio.sleep(0.2)
            await web.StreamResponse.write_eof(response)
        except (BrokenPipeError, ConnectionResetError):
            disconnected.set()

    monkeypatch.setattr(web.Response, "write_eof", stream)
    return started, disconnected


def _saved_receipt(seed: HomeSeeder, marker: str) -> tuple:
    path = seed.config_path.parent / "hetzner-image-recovery" / "receipts.sqlite3"
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
        return db.execute(
            "SELECT status, accepted, action_id, image_id FROM receipts WHERE marker=?", (marker,),
        ).fetchone()


@pytest.mark.parametrize("marker_only", [False, True])
def test_snapshot_watch_closes_a_trickled_body_and_keeps_the_saved_receipt(
    journey, providers, cli, monkeypatch: pytest.MonkeyPatch, marker_only: bool,
) -> None:
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_projects(seed, providers)
    config = seed.read_config()
    config["hetzner"].update(image_action_wait_seconds=1, image_action_poll_interval_seconds=0.1)
    seed.config_path.write_text(json.dumps(config))
    project = providers.hetzner_projects.get(STAGING)
    project.script_next_snapshot(running_reads=None)
    created = cli(sandbox, *_CREATE_SNAPSHOT)
    assert created.returncode == 0, created.describe()
    original = json.loads(created.stdout)
    assert original["status"] == "pending"
    marker, action_id, image_id = (original[key] for key in ("marker", "action_id", "image_id"))
    options = ("--marker", marker)
    if not marker_only:
        options += ("--action-id", str(action_id), "--image-id", str(image_id))
    saved = _saved_receipt(seed, marker)
    assert saved == ("pending", 1, action_id, image_id)
    mutations = providers.mutations("hetzner")
    assert len(mutations) == 1

    project.finish_snapshot(action_id)
    started, disconnected = _stream_first_action(monkeypatch, action_id)
    waiter = cli(sandbox, *_SNAPSHOT_STATUS, *options, "--wait")
    exit_time = time.monotonic()
    assert len(started) == 1
    assert exit_time - started[0] < 2.5, "The CLI waited for the trickled body past its one-second deadline."
    assert disconnected.wait(2), "The provider connection remained open after the CLI returned."
    timed_out = json.loads(waiter.stdout)
    assert timed_out["status"] in {"pending", "unknown"}
    assert waiter.returncode == (1 if timed_out["status"] == "unknown" else 0)
    assert (timed_out["account"], timed_out["marker"]) == (STAGING, marker)
    assert "timed out" in timed_out["error"]
    assert _saved_receipt(seed, marker) == saved
    if not marker_only:
        assert (timed_out["action_id"], timed_out["image_id"]) == (action_id, image_id)

    verified = cli(sandbox, *_SNAPSHOT_STATUS, *options, "--wait")
    assert verified.returncode == 0, verified.describe()
    result = json.loads(verified.stdout)
    assert (result["status"], result["action_id"], result["image_id"], result["marker"]) == (
        "success", action_id, image_id, marker,
    )
    assert providers.mutations("hetzner") == mutations
    if marker_only:
        calls = providers.requests("hetzner")
        wrong = cli(sandbox, "hetzner", "images", "snapshot-status", SERVER_ID, "--account", PRIMARY_LABEL,
                    "--marker", marker, "--wait", "--json")
        assert wrong.returncode != 0 and not wrong.stdout
        assert providers.requests("hetzner") == calls
