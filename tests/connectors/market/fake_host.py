"""A connectors host on this computer, that counts what it is asked."""

from __future__ import annotations

import contextlib
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator, Optional


class Answer:
    """What one path answers. ``length`` overrides the announced size; -1 announces none."""

    def __init__(
        self, body: bytes = b"", *, status: int = 200, etag: str = "", headers=None,
        length: int | None = None, delay: float = 0.0, drip: float = 0.0,
        drip_headers: float = 0.0,
    ) -> None:
        self.body, self.status, self.etag = body, status, etag
        self.headers, self.length = dict(headers or {}), length
        self.delay, self.drip, self.drip_headers = delay, drip, drip_headers


class Host:
    def __init__(self) -> None:
        self.answers: dict = {}
        self.requests: list = []  # (path, headers as sent)
        self.url = ""

    @property
    def paths(self) -> list:
        return [path for path, _ in self.requests]


class _Handler(BaseHTTPRequestHandler):
    host: Host

    def log_message(self, *args) -> None:
        pass

    def _head(self, answer: Answer) -> None:
        if answer.etag and self.headers.get("If-None-Match") == answer.etag:
            self.send_response(304)
            self.end_headers()
            return
        self.send_response(answer.status)
        for name, value in answer.headers.items():
            self.send_header(name, value)
        if answer.etag:
            self.send_header("ETag", answer.etag)
        length = len(answer.body) if answer.length is None else answer.length
        if length >= 0:
            self.send_header("Content-Length", str(length))
        self.end_headers()

    def _trickle(self, data: bytes, pause: float) -> None:
        for byte in data:
            self.wfile.write(bytes([byte]))
            self.wfile.flush()
            time.sleep(pause)

    def do_GET(self) -> None:  # noqa: N802
        self.host.requests.append((self.path, dict(self.headers.items())))
        answer = self.host.answers.get(self.path, Answer(status=404))
        time.sleep(answer.delay)
        with contextlib.suppress(OSError):  # the client gives up on purpose
            if answer.drip_headers:
                self._trickle(b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 1000, answer.drip_headers)
                return
            self._head(answer)
            if self.headers.get("If-None-Match") == answer.etag and answer.etag:
                return
            if answer.drip:
                self._trickle(answer.body, answer.drip)
            else:
                self.wfile.write(answer.body)


@contextlib.contextmanager
def serving(tls: Optional[ssl.SSLContext] = None) -> Iterator[Host]:
    host = Host()
    handler = type("Handler", (_Handler,), {"host": host})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    if tls is not None:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host.url = f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}"
    try:
        yield host
    finally:
        server.shutdown()
        server.server_close()
