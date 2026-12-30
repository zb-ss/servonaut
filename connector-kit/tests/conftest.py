"""A connector made on the fly, and a small API on this computer."""

from __future__ import annotations

import importlib
import json
import sys
import threading
import types
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from servonaut_connector import Connector
from servonaut_connector._api import TEST_API
from servonaut_connector._scrub import Scrubber, scrubber

pytest_plugins = ["servonaut_connector.testing.pytest_plugin"]
EXAMPLES = Path(__file__).parent / "examples"
MANIFEST = """\
contract = 1
id = "community/acme"
family = "acme"
title = "Acme"
version = "1.2.3"
summary = "Lists servers."
license = "MIT"
source = "https://example.test/acme"
capabilities = {capabilities}
hosts = {hosts}
{extra}
[runtime]
python = ">=3.11"
module = "acme"
[[settings]]
key = "token"
label = "API token"
kind = "secret"
env = "ACME_TOKEN"
required = true
[[settings]]
key = "regions"
label = "Regions"
kind = "list"
env = "ACME_REGIONS"
[[settings]]
key = "debug"
label = "Debug"
kind = "bool"
env = "ACME_DEBUG"
[[settings]]
key = "url"
label = "Panel address"
kind = "url"
env = "ACME_URL"
"""


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    for name in ("ACME_TOKEN", "ACME_REGIONS", "ACME_DEBUG", "ACME_URL", TEST_API):
        monkeypatch.delenv(name, raising=False)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(name, raising=False)
    fresh = Scrubber()
    for key, value in vars(fresh).items():
        setattr(scrubber, key, value)


@pytest.fixture
def make_connector(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., Connector]:
    def make(
        capabilities: tuple = ("list", "state", "power.start", "power.stop", "power.reboot"),
        hosts: tuple = ("api.acme.test",), extra: str = "", manifest: str | None = None,
    ) -> Connector:
        name = f"acme_{len(list(tmp_path.iterdir()))}"
        folder = tmp_path / name
        folder.mkdir()
        text = manifest if manifest is not None else MANIFEST.format(
            capabilities=json.dumps(list(capabilities)), hosts=json.dumps(list(hosts)),
            extra=extra,
        )
        (folder / "connector.toml").write_text(text, encoding="utf-8")
        module = types.ModuleType(name)
        module.__file__ = str(folder / "__init__.py")
        monkeypatch.setitem(sys.modules, name, module)
        return Connector(name)

    return make


@dataclass
class Seen:
    method: str
    path: str
    query: dict
    headers: dict
    body: bytes
    raw_query: str = ""


@dataclass
class Reply:
    status: int = 200
    data: object = None  # bytes are sent as they are
    headers: dict = field(default_factory=dict)


class Server:
    """Answers with what ``handle`` returns, and remembers each request."""

    def __init__(self) -> None:
        self.seen: list[Seen] = []
        self.handle: Callable[[Seen], Reply] = lambda request: Reply(404)
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def _serve(self) -> None:
                url = urlsplit(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                request = Seen(
                    self.command, url.path,
                    {k: v[0] for k, v in parse_qs(url.query).items()},
                    dict(self.headers), self.rfile.read(length), url.query,
                )
                server.seen.append(request)
                reply = server.handle(request)
                data = reply.data
                if not isinstance(data, bytes):
                    data = b"" if data is None else json.dumps(data).encode()
                self.send_response(reply.status)
                for name, value in {"Content-Length": str(len(data)), **reply.headers}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

        self._http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._http.daemon_threads = True
        self._http.handle_error = lambda *args: None
        self.url = f"http://127.0.0.1:{self._http.server_port}"
        threading.Thread(target=self._http.serve_forever, args=(0.05,), daemon=True).start()

    def close(self) -> None:
        self._http.shutdown()
        self._http.server_close()


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch):
    running = Server()
    monkeypatch.setenv(TEST_API, running.url)
    yield running
    running.close()


@pytest.fixture
def example(monkeypatch: pytest.MonkeyPatch):
    """Import one of the two example connectors afresh."""
    def load(name: str):
        monkeypatch.syspath_prepend(str(EXAMPLES))
        sys.modules.pop(name, None)
        return importlib.import_module(name).connector

    return load


def listing(connector: Connector) -> dict:
    """All pages of one listing, put together as the app does."""
    result: dict = {"servers": [], "complete": True, "problems": [], "pages": 0}
    cursor = None
    while True:
        page, failed = connector._call(
            "servonaut_list_servers", {} if cursor is None else {"cursor": cursor},
        )
        if failed:
            return page
        result["pages"] += 1
        result["servers"] += page["servers"]
        result["problems"] += page["problems"]
        result["complete"] = result["complete"] and page["complete"]
        cursor = page.get("next_cursor")
        if cursor is None:
            return result
