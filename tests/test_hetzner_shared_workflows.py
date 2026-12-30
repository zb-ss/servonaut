"""Compatibility and boundary checks for shared Cloud waits and pagination."""

from __future__ import annotations

import asyncio
import json
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Thread
from time import monotonic
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from servonaut.cli.hetzner import _run_async
from servonaut.config.schema import HetznerConfig
from servonaut.services import hetzner_polling
from servonaut.services.hetzner_load_balancer_api import read_rows
from servonaut.services.hetzner_service import (
    HetznerError,
    HetznerPlacementCreateIncomplete,
    HetznerService,
    _GroupedServerCreate,
)
from servonaut.services.hetzner_volume_api import volume_rows


class PagedClient:
    def __init__(self, field: str, pages: list[tuple[dict, dict]]) -> None:
        self.field = field
        self.pages = deque(pages)
        self.calls: list[tuple[str, str, dict]] = []

    def request(self, *, method: str, url: str, params: dict) -> dict:
        self.calls.append((method, url, params))
        row, metadata = self.pages.popleft()
        return {self.field: [row], "meta": {"pagination": metadata}}


def list_resources(client: PagedClient) -> list[dict]:
    filters = {"name": "example"}
    if client.field == "volumes":
        return volume_rows(client, **filters)
    return read_rows(client, "/load_balancers", client.field, **filters)


@pytest.mark.parametrize("field", ["volumes", "load_balancers"])
def test_both_families_keep_raw_rows_filters_and_page_order(field: str) -> None:
    first = {"id": 3, "name": "example"}
    second = {"id": 1, "name": "example", "details": {"id": 7}}
    client = PagedClient(field, [
        (first, {"page": 1, "next_page": 2, "last_page": 2, "total_entries": 2}),
        (second, {"next_page": None}),
    ])

    assert list_resources(client) == [first, second]
    assert client.calls == [
        ("GET", f"/{field}", {"name": "example", "page": page}) for page in (1, 2)
    ]


@pytest.mark.parametrize("field", ["volumes", "load_balancers"])
@pytest.mark.parametrize("changes", [
    {"page": 1}, {"page": True}, {"next_page": 2}, {"next_page": 4},
    {"last_page": 3}, {"total_entries": 4},
])
def test_both_families_reject_wrong_pages_cycles_gaps_and_changing_counts(field: str, changes: dict) -> None:
    first = {"page": 1, "next_page": 2, "last_page": 2, "total_entries": 2}
    second = {"page": 2, "next_page": None, **changes}
    client = PagedClient(field, [({"id": 1}, first), ({"id": 2}, second)])

    with pytest.raises(ValueError, match="pagination|inventory"):
        list_resources(client)
    assert [params["page"] for _, _, params in client.calls] == [1, 2]


@pytest.mark.asyncio
async def test_wait_does_not_start_a_check_after_its_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 5.0
    budgets: list[float] = []
    sleeps: list[float] = []

    async def check(remaining: float) -> float:
        budgets.append(remaining)
        return 2.0

    async def sleep(delay: float) -> None:
        nonlocal now
        sleeps.append(delay)
        now += delay

    monkeypatch.setattr(hetzner_polling, "monotonic", lambda: now)
    monkeypatch.setattr(hetzner_polling, "sleep", sleep)
    await hetzner_polling.poll_until_deadline(8.0, check)
    assert budgets == [3.0, 1.0]
    assert sleeps == [2.0, 1.0]
    assert now <= 8.0


@pytest.mark.asyncio
@pytest.mark.parametrize(("elapsed", "expected_sleeps"), [(1.25, [1.75]), (3.0, []), (3.5, [])])
async def test_wait_uses_the_time_remaining_after_a_check(
    monkeypatch: pytest.MonkeyPatch, elapsed: float, expected_sleeps: list[float],
) -> None:
    now = 5.0
    budgets: list[float] = []
    sleeps: list[float] = []

    async def check(remaining: float) -> float:
        nonlocal now
        budgets.append(remaining)
        now += elapsed
        return 2.0

    async def sleep(delay: float) -> None:
        nonlocal now
        sleeps.append(delay)
        now += delay

    monkeypatch.setattr(hetzner_polling, "monotonic", lambda: now)
    monkeypatch.setattr(hetzner_polling, "sleep", sleep)
    await hetzner_polling.poll_until_deadline(8.0, check)

    assert budgets == [3.0]
    assert sleeps == expected_sleeps
    assert now == max(8.0, 5.0 + elapsed)


@pytest.mark.asyncio
async def test_wait_returns_immediately_after_a_terminal_check(monkeypatch: pytest.MonkeyPatch) -> None:
    budgets: list[float] = []

    async def check(remaining: float) -> None:
        budgets.append(remaining)

    async def sleep(delay: float) -> None:
        pytest.fail(f"A terminal check requested a sleep of {delay} seconds.")

    monkeypatch.setattr(hetzner_polling, "monotonic", lambda: 5.0)
    monkeypatch.setattr(hetzner_polling, "sleep", sleep)
    await hetzner_polling.poll_until_deadline(8.0, check)

    assert budgets == [3.0]


@pytest.mark.asyncio
async def test_grouped_compute_wait_keeps_its_client_and_status_cadence(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = deque([SimpleNamespace(id=17, status="starting"), SimpleNamespace(id=17, status="running")])
    seen_ids: list[int] = []
    delays: list[float] = []

    def get_server(server_id: int) -> Any:
        seen_ids.append(server_id)
        return responses.popleft()

    async def sleep(delay: float) -> None:
        delays.append(delay)

    monkeypatch.setattr(hetzner_polling, "sleep", sleep)
    scoped_client = SimpleNamespace(servers=SimpleNamespace(get_by_id=get_server))
    service = HetznerService(HetznerConfig(), allow_ambient_token=False)
    result = await service._wait_until_running(17, 5, client=scoped_client)
    assert result.status == "running"
    assert seen_ids == [17, 17] and delays == [2.0]


@pytest.mark.asyncio
@pytest.mark.parametrize("previous_status", [None, "starting"], ids=["first-read", "after-pending"])
async def test_grouped_slow_status_read_times_out_with_the_accepted_receipt(
    monkeypatch: pytest.MonkeyPatch, previous_status: str | None,
) -> None:
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = Event()
    reads: list[int] = []
    journal = Mock()

    def get_server(server_id: int) -> Any:
        reads.append(server_id)
        if previous_status and len(reads) == 1:
            return SimpleNamespace(id=server_id, status=previous_status)
        loop.call_soon_threadsafe(started.set)
        release.wait(5)
        return SimpleNamespace(id=17, name="web-1", status="running")

    async def skip_sleep(delay: float) -> None:
        assert delay > 0

    monkeypatch.setattr(hetzner_polling, "sleep", skip_sleep)
    client = SimpleNamespace(servers=SimpleNamespace(get_by_id=get_server))
    placement = _GroupedServerCreate(
        client=client, group={"id": 13}, summary={"name": "web-1"}, statuses=[201],
        journal=journal, receipt={"marker": "a" * 32}, intent="fixture",
        accepted_server_id=17, accepted_action_id=21,
    )
    response = SimpleNamespace(server=SimpleNamespace(id=17, name="web-1"))
    service = HetznerService(HetznerConfig(), allow_ambient_token=False)
    task = asyncio.create_task(service._complete_grouped_create(placement, response, True, 1))
    try:
        await asyncio.wait_for(started.wait(), timeout=10)
        done, _ = await asyncio.wait({task}, timeout=1.5)
        assert task in done, "The wait should end while the provider status read remains stalled."
        with pytest.raises(HetznerPlacementCreateIncomplete) as caught:
            await task
        receipt = caught.value
        assert (receipt.status, receipt.server_id, receipt.action_id, receipt.group_id) == ("partial", 17, 21, 13)
        assert f"last status: {previous_status or 'unknown'}" in str(receipt.__cause__)
        assert reads == ([17, 17] if previous_status else [17])
        assert not release.is_set()
        assert journal.mock_calls == []
    finally:
        release.set()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_snapshot_wait_cancellation_does_not_start_another_status_read(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeping = asyncio.Event()
    reads = []
    pending = {"status": "pending", "image_id": 31, "action_id": 11}

    def read(receipt: dict, deadline: float) -> dict:
        reads.append((receipt, deadline))
        return receipt

    async def sleep(delay: float) -> None:
        assert delay > 0
        sleeping.set()
        await asyncio.Future()

    monkeypatch.setattr(hetzner_polling, "sleep", sleep)
    service = HetznerService(HetznerConfig(), allow_ambient_token=False)
    task = asyncio.create_task(service._wait_for_image_action(pending, read))
    await asyncio.wait_for(sleeping.wait(), timeout=10)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert [receipt for receipt, _ in reads] == [pending]


@pytest.mark.parametrize("grouped_client", [False, True], ids=["stock-create", "grouped-client"])
def test_cli_wait_releases_its_worker_before_a_silent_provider_replies(
    tmp_path, monkeypatch: pytest.MonkeyPatch, grouped_client: bool,
) -> None:
    pytest.importorskip("hcloud")
    # Long enough for the request to arrive on a busy machine, and far shorter than
    # the provider's silence.
    wait_seconds, silence_seconds = 5, 60
    requests: list[tuple[str, str, bool]] = []
    release = Event()
    responding = Event()
    server = {"id": 17, "name": "web-1", "status": "starting"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None:
            pass

        def _reply(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _record(self) -> None:
            auth_matches = self.headers.get("Authorization") == "Bearer fixture-original"
            requests.append((self.command, self.path, auth_matches))

        def do_GET(self) -> None:
            self._record()
            release.wait(silence_seconds)
            responding.set()
            self._reply(200, {"server": {**server, "status": "running"}})

        def do_POST(self) -> None:
            self._record()
            self.rfile.read(int(self.headers["Content-Length"]))
            self._reply(201, {
                "server": server, "root_password": None, "next_actions": [],
                "action": {
                    "id": 21, "command": "create_server", "status": "success", "progress": 100,
                    "started": "2025-01-01T00:00:00+00:00", "resources": [{"id": 17, "type": "server"}],
                },
            })

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as provider:
        thread = Thread(target=provider.serve_forever)
        thread.start()
        try:
            monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", f"http://127.0.0.1:{provider.server_port}/v1")
            monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", tmp_path)
            config = HetznerConfig(api_token="fixture-original", audit_path=str(tmp_path / "audit.jsonl"))
            service = HetznerService(config, allow_ambient_token=False)
            selected = service._get_image_action_client() if grouped_client else service.client
            config.api_token = "fixture-changed"
            monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", "http://127.0.0.1:1/v1")

            if grouped_client:
                command = service._wait_until_running(17, wait_seconds, client=selected)
            else:
                command = service.create_server(
                    "web-1", server_type="cx23", image="debian-12",
                    wait_timeout_seconds=wait_seconds, allow_no_ssh_keys=True,
                )
            started = monotonic()
            with pytest.raises(HetznerError, match="Timed out waiting for server 17"):
                _run_async(command)
            elapsed = monotonic() - started

            assert elapsed < silence_seconds / 2, f"CLI wait blocked for {elapsed:.2f} seconds."
            assert not responding.is_set()
            expected = [] if grouped_client else [("POST", "/v1/servers", True)]
            assert requests == [*expected, ("GET", "/v1/servers/17", True)]

            # An unscoped read still works on the original, pinned SDK client.
            release.set()
            assert selected.servers.get_by_id(17).status == "running"
            assert requests == [*expected, ("GET", "/v1/servers/17", True), ("GET", "/v1/servers/17", True)]
        finally:
            release.set()
            provider.shutdown()
            thread.join()
