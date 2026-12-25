"""The stand-in as a web server, its record of requests and its control address.

The control protocol, for a test runner (JSON in and out, on the same port):

``GET /__kit__/world``
    ``{"accounts": [{"settings": {ENV: value}, "servers": [{"id", "name",
    "state", "part", "public_ip", "private_ip"}]}], "states": {state: word},
    "parts": [...], "credential_names": [...]}``
``GET /__kit__/requests``
    ``{"requests": [...], "actions": [{"account", "id", "action"}]}``. A request
    is ``{"listener": "api" or "other", "method", "path", "query", "host",
    "account": number or null, "credential_in": ["header:authorization",
    "query:name", "path", "body"], "status", "time"}``. ``host`` is the real
    host the connector meant (header ``X-Kit-Host``). ``actions`` are the power
    actions that were carried out.
``POST /__kit__/scenario``
    ``{"name": ..., "seconds": 60, "part": "", "status": 500}`` switches one
    fault on and empties the record. Names: ok, limit, unauthorized, forbidden,
    down, hang, html, broken_json, empty_body, page2_fails, part_down, echo,
    redirect, power_refused, power_slow, power_error.
``POST /__kit__/change``
    Any of ``{"count": n}``, ``{"rename": id}``, ``{"readdress": id}``,
    ``{"reorder": true}``, ``{"state": {"id": id, "state": state}}``.
``POST /__kit__/reset``
    A fresh world, no fault, an empty record.

A mistake answers 400 with ``{"error": "..."}``.

A connector is pointed at the stand-in with the variable
``SERVONAUT_CONNECTOR_TEST_API`` set to its address. A connector without the
helper takes part if it honours that variable.
"""

from __future__ import annotations

import contextlib
import json
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import fields
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from servonaut_connector.testing._fake import (
    SCENARIOS,
    FakeProvider,
    FakeReply,
    FakeRequest,
    Scenario,
    forms,
)

_PREFIX = "/__kit__/"
_RECORD_MAX = 100_000


class _Web(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, control: "_Control", listener: str) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.control = control
        self.listener = listener
        self.url = f"http://127.0.0.1:{self.server_port}"

    def handle_error(self, request: object, client_address: object) -> None:
        pass  # a connector that stopped waiting is part of the tests


class _Handler(BaseHTTPRequestHandler):
    server: _Web

    def log_message(self, *args: object) -> None:
        pass

    def _serve(self) -> None:
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        request = FakeRequest(
            self.command, url.path,
            {key: values[0] for key, values in parse_qs(url.query).items()},
            {key.lower(): value for key, value in self.headers.items()},
            self.rfile.read(length),
        )
        if url.path.startswith(_PREFIX):
            reply = self.server.control.command(request)
        else:
            reply = self.server.control.api(request, self.server.listener)
        self._send(reply)

    def _send(self, reply: FakeReply) -> None:
        data = reply.data
        if not isinstance(data, bytes):
            data = b"" if data is None else json.dumps(data).encode("utf-8")
        self.send_response(reply.status)
        headers = {
            "Content-Type": "application/json", "Content-Length": str(len(data)),
            **reply.headers,
        }
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve


class _Control:
    def __init__(self, provider: FakeProvider) -> None:
        self.provider = provider
        self.requests: list[dict] = []

    def api(self, request: FakeRequest, listener: str) -> FakeReply:
        entry = self._entry(request, listener)
        if listener == "other":
            reply, entry["account"] = FakeReply(200, {}), self.provider.account_of(request)
        else:
            reply, entry["account"] = self.provider.answer(request)
        entry["status"] = reply.status
        return reply

    def _entry(self, request: FakeRequest, listener: str) -> dict:
        """Recorded on arrival, so that a request that hangs is seen too."""
        entry = {
            "listener": listener, "method": request.method, "path": request.path,
            "query": request.query, "host": request.headers.get("x-kit-host", ""),
            "credential_in": self._places(request), "account": None, "status": None,
            "time": time.monotonic(),
        }
        with self.provider.lock:
            if len(self.requests) < _RECORD_MAX:
                self.requests.append(entry)
        return entry

    def _places(self, request: FakeRequest) -> list[str]:
        """Where a credential stood in the request."""
        needles = [
            form for number in range(len(self.provider.accounts))
            for value in self.provider.credentials(number) for form in forms(value)
        ]
        texts = [(f"header:{name}", value) for name, value in request.headers.items()]
        texts += [(f"query:{name}", value) for name, value in request.query.items()]
        texts += [("path", request.path), ("body", request.body.decode("utf-8", "replace"))]
        return [where for where, text in texts if any(needle in text for needle in needles)]

    def command(self, request: FakeRequest) -> FakeReply:
        name = request.path.removeprefix(_PREFIX)
        try:
            body = json.loads(request.body or b"{}")
            return FakeReply(200, self._run(request.method, name, body))
        except (ValueError, TypeError, KeyError) as error:
            return FakeReply(400, {"error": str(error)})

    def _run(self, method: str, name: str, body: dict) -> Any:
        provider = self.provider
        if method == "GET" and name == "world":
            return provider.describe()
        if method == "GET" and name == "requests":
            with provider.lock:
                return {"requests": list(self.requests), "actions": list(provider.actions)}
        if method == "POST" and name == "scenario":
            self.switch(**body)
        elif method == "POST" and name == "change":
            provider.change(body)
        elif method == "POST" and name == "reset":
            provider.reset()
            self.requests.clear()
        else:
            raise ValueError(f"unknown command {method} {name}")
        return {"ok": True}

    def switch(self, name: str = "ok", **options: Any) -> None:
        if name not in SCENARIOS or set(options) - {item.name for item in fields(Scenario)}:
            raise ValueError(f"unknown scenario; use one of {', '.join(SCENARIOS)}")
        with self.provider.lock:
            self.provider.scenario = Scenario(name, **options)
            self.provider.actions.clear()
            self.requests.clear()


class Running:
    """A started stand-in: ``url``, ``provider`` and short ways to its record."""

    def __init__(self, provider: FakeProvider) -> None:
        self.provider = provider
        self._control = _Control(provider)
        self._servers = [_Web(self._control, "api"), _Web(self._control, "other")]
        self.url = provider.url = self._servers[0].url
        provider.other_url = self._servers[1].url
        for server in self._servers:
            threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()

    def scenario(self, name: str = "ok", **options: Any) -> None:
        self._control.switch(name, **options)

    @property
    def requests(self) -> list[dict]:
        with self.provider.lock:
            return list(self._control.requests)

    @property
    def actions(self) -> list[dict]:
        with self.provider.lock:
            return list(self.provider.actions)

    def close(self) -> None:
        self.provider.stopped.set()
        for server in self._servers:
            server.shutdown()
            server.server_close()


@contextlib.contextmanager
def running(provider: FakeProvider) -> Iterator[Running]:
    """``with running(FakeAcme()) as fake: ... fake.url``."""
    fake = Running(provider)
    try:
        yield fake
    finally:
        fake.close()


def serve(provider_class: type[FakeProvider]) -> None:
    """Run as a program until standard input closes: ``serve(FakeAcme)``.

    The first line of output is ``{"url": ..., "accounts": [settings, ...]}``.
    """
    with running(provider_class()) as fake:
        started = {"url": fake.url, "accounts": list(fake.provider.accounts)}
        print(json.dumps(started), flush=True)
        sys.stdin.read()
