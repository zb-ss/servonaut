"""Real CLI-loop checks for deadline-bound Cloud status reads."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeoutError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from time import monotonic
from typing import Any

import httpx
import pytest

from servonaut.services import hetzner_status_transport


_CLI_READINESS = """
import os
import sys
from pathlib import Path
from time import monotonic

from servonaut.cli.hetzner import _run_async
from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_service import HetznerError, HetznerService

config = HetznerConfig(
    api_token="fixture-original", audit_path=sys.argv[1],
    cache_path=str(Path(sys.argv[1]).with_name("inventory.json")),
    image_request_timeout_seconds=0.2 if sys.argv[2] == "retry" else 15,
)
cache = Path(config.cache_path)
cache.write_text("{}")
service = HetznerService(config, allow_ambient_token=False)
selected = service.client
config.api_token = "fixture-other"
os.environ["SERVONAUT_HETZNER_API_URL"] = "http://127.0.0.1:1/v1"

started = monotonic()
try:
    result = _run_async(service.create_server(
        "web-1", server_type="cx23", image="debian-12",
        wait_timeout_seconds=4 if sys.argv[2] in {"running", "retry"} else 1,
        allow_no_ssh_keys=True,
    ))
except HetznerError as exc:
    if sys.argv[2] in {"running", "retry"}:
        raise
    assert "Server 17 was created." in str(exc)
    if sys.argv[2] in {"headers", "body"}:
        assert "Timed out waiting for server 17" in str(exc)
        assert monotonic() - started < 1.75, "CLI exceeded the readiness deadline."
    elif sys.argv[2] == "wrong-id":
        assert "refresh server 17" in str(exc)
    elif sys.argv[2] == "redirect":
        assert "refresh server 17" in str(exc)
else:
    assert sys.argv[2] in {"running", "retry"}
    assert result["id"] == "17" and result["name"] == "web-1"
    assert result["type"] == "cx23" and result["region"] == "fsn1"
assert service.client is selected
assert not cache.exists()
"""


@pytest.mark.parametrize("behavior", ["headers", "body", "running", "retry", "wrong-id", "redirect"])
def test_cli_readiness_cancels_real_status_get(tmp_path: Path, behavior: str) -> None:
    pytest.importorskip("hcloud")
    release = Event()
    completed = Event()
    ledger = []
    server = {
        "id": 17, "name": "web-1", "status": "starting",
        "server_type": {"id": 1, "name": "cx23"},
        "location": {"id": 1, "name": "fsn1"},
        "datacenter": {"id": 1, "name": "fsn1-dc1", "location": {"id": 1, "name": "fsn1"}},
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None:
            pass

        def _record(self) -> None:
            ledger.append((self.command, self.path, self.headers.get("Authorization") == "Bearer fixture-original"))

        def _send(self, data: bytes) -> None:
            self.wfile.write(data)
            self.wfile.flush()

        def do_POST(self) -> None:
            self._record()
            self.rfile.read(int(self.headers["Content-Length"]))
            data = json.dumps({
                "server": server, "root_password": None, "next_actions": [],
                "action": {
                    "id": 21, "command": "create_server", "status": "success", "progress": 100,
                    "started": "2025-01-01T00:00:00+00:00", "resources": [{"id": 17, "type": "server"}],
                },
            }).encode()
            self.send_response(201)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self._send(data)

        def do_GET(self) -> None:
            self._record()
            if self.path != "/v1/servers/17":
                self.send_error(404)
                return
            if behavior == "redirect":
                self.send_response(302)
                self.send_header("Location", "/elsewhere")
                self.end_headers()
                return
            if behavior == "retry" and len(ledger) == 2:
                release.wait(5)
                return
            status = "starting" if behavior == "running" and len(ledger) == 2 else "running"
            data = json.dumps({"server": {**server, "status": status, "id": 18 if behavior == "wrong-id" else 17}})
            data = data.encode()
            try:
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                if behavior == "headers":
                    self.flush_headers()
                    for index in range(12):
                        if release.wait(0.2):
                            return
                        self._send(f"X-Fixture-{index}: progress\r\n".encode())
                    self._send(b"\r\n")
                else:
                    self.end_headers()
                if behavior == "body":
                    for index in range(12):
                        if release.wait(0.2):
                            return
                        self._send(data[index:index + 1])
                    data = data[12:]
                self._send(data)
                completed.set()
            except (BrokenPipeError, ConnectionResetError):
                pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as provider:
        thread = Thread(target=provider.serve_forever)
        thread.start()
        try:
            env = {
                "HOME": str(tmp_path), "PATH": os.defpath, "LANG": "C.UTF-8",
                "XDG_CONFIG_HOME": str(tmp_path / "config"),
                "PYTHONPATH": os.environ.get("PYTHONPATH", str(Path(__file__).resolve().parents[1] / "src")),
                "SERVONAUT_HETZNER_API_URL": f"http://127.0.0.1:{provider.server_port}/v1",
            }
            child = subprocess.run(
                [sys.executable, "-c", _CLI_READINESS, str(tmp_path / "audit.jsonl"), behavior],
                env=env, capture_output=True, text=True, timeout=6, check=False,
            )
            assert child.returncode == 0, child.stderr
            expected = [("POST", "/v1/servers", True), ("GET", "/v1/servers/17", True)]
            if behavior in {"running", "retry"}:
                expected.append(expected[-1])
            assert ledger == expected
            audits = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
            assert (audits[0]["disposition"], audits[0]["server_id"]) == ("accepted", 17)
            if behavior not in {"running", "retry"}:
                assert (audits[1]["action"], audits[1]["server_id"]) == ("create_server_readiness", 17)
            if behavior in {"headers", "body"}:
                assert not completed.is_set(), "The CLI waited until the trickled response completed."
        finally:
            release.set()
            provider.shutdown()
            thread.join()


@pytest.mark.asyncio
async def test_hcloud_write_connection_refusal_is_not_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from servonaut.config.schema import HetznerConfig
    from servonaut.services.hetzner_service import HetznerError, HetznerService

    pytest.importorskip("hcloud")
    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", tmp_path)
    audit = tmp_path / "audit.jsonl"
    config = HetznerConfig(api_token="fixture-only", audit_path=str(audit), require_ssh_keys_on_create=False)
    with (
        socket.create_server(("127.0.0.1", 0)) as listener,
        # The client's end of a connection: refused by every system, and no other process can take the port.
        socket.create_connection(listener.getsockname()) as closed_provider,
    ):
        monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", f"http://127.0.0.1:{closed_provider.getsockname()[1]}/v1")
        service = HetznerService(config, allow_ambient_token=False)
        with pytest.raises(HetznerError, match="creation request was not sent"):
            await service.create_server("web-1", wait_until_running=False)
    assert json.loads(audit.read_text())["disposition"] == "not_sent"


@pytest.mark.asyncio
async def test_sdk_worker_timeout_uses_builtin_timeout_error(monkeypatch: pytest.MonkeyPatch) -> None:
    exchange: Future = Future()
    exchange.set_exception(FutureTimeoutError())

    def submit(coro, _loop):
        coro.close()
        return exchange

    monkeypatch.setattr(hetzner_status_transport.asyncio, "run_coroutine_threadsafe", submit)
    reads = hetzner_status_transport.StatusReads(object(), monotonic() + 2, 2)
    async with reads as read:
        with pytest.raises(TimeoutError, match="Hetzner status read expired.") as expired:
            await read(reads.request, httpx.Request("GET", "http://127.0.0.1/v1/servers/17"), 1)
    assert type(expired.value) is TimeoutError
