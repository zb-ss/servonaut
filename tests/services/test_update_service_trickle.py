"""Update transfers from a server that sends a little at a time."""

from __future__ import annotations

import http.client
import io
import json
import socket
import threading
import time
from types import SimpleNamespace
from typing import Callable, Iterator

import pytest

from servonaut.services.update_service import UpdateService

_BODY = json.dumps({"info": {"version": "9.9.9"}, "padding": "x" * 200}).encode("utf-8")
_PIECES = 8
_DEADLINE_SECONDS = 0.5
_TRICKLE_SECONDS = 6.0  # far past the deadline, and short enough for a test
_HANG_LIMIT_SECONDS = 3.0


class _Server:
    """Answers one request: the body in pieces, with a pause after each."""

    def __init__(self, *, pause: float, chunked: bool, cut: bool) -> None:
        self._pause = pause
        self._chunked = chunked
        self._cut = cut
        self._stop = threading.Event()
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self._listener.getsockname()[1]}/file"
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        try:
            connection, _address = self._listener.accept()
            with connection:
                connection.recv(65536)
                self._send(connection)
        except OSError:
            return  # the client gave up, as it should

    def _send(self, connection: socket.socket) -> None:
        framing = (
            "Transfer-Encoding: chunked" if self._chunked else f"Content-Length: {len(_BODY)}"
        )
        connection.sendall(f"HTTP/1.1 200 OK\r\n{framing}\r\nConnection: close\r\n\r\n".encode())
        size = -(-len(_BODY) // _PIECES)
        pieces = [_BODY[start:start + size] for start in range(0, len(_BODY), size)]
        if self._cut:
            pieces = pieces[:_PIECES // 2]
        for piece in pieces:
            if self._chunked:
                piece = f"{len(piece):x}\r\n".encode() + piece + b"\r\n"
            connection.sendall(piece)
            if self._stop.wait(self._pause):
                return
        if self._chunked and not self._cut:
            connection.sendall(b"0\r\n\r\n")

    def close(self) -> None:
        self._stop.set()
        self._listener.close()
        self._thread.join(5)


@pytest.fixture
def serve() -> Iterator[Callable[..., str]]:
    servers: list[_Server] = []

    def start(*, pause: float, chunked: bool = False, cut: bool = False) -> str:
        servers.append(_Server(pause=pause, chunked=chunked, cut=cut))
        return servers[-1].url

    yield start
    for server in servers:
        server.close()


def _service(deadline: float) -> UpdateService:
    return UpdateService(
        manifest_deadline_seconds=deadline, download_deadline_seconds=deadline,
    )


def _download(service: UpdateService, url: str) -> None:
    target = SimpleNamespace(download_url=url, byte_size=len(_BODY))
    service._stream_artifact(target, io.BytesIO(), None)


_FETCHES = {
    "update file": _download,
    "manifest": lambda service, url: service._fetch_manifest(url),
    "package index": lambda service, url: service._fetch_pypi_version(url),
}


@pytest.mark.parametrize("chunked", [False, True], ids=["length", "chunked"])
@pytest.mark.parametrize("what", _FETCHES)
def test_a_trickling_transfer_ends_at_its_deadline(serve, what, chunked):
    url = serve(pause=_TRICKLE_SECONDS / _PIECES, chunked=chunked)
    began = time.monotonic()
    with pytest.raises(TimeoutError, match="deadline"):
        _FETCHES[what](_service(_DEADLINE_SECONDS), url)
    assert time.monotonic() - began < _HANG_LIMIT_SECONDS


@pytest.mark.parametrize("chunked", [False, True], ids=["length", "chunked"])
@pytest.mark.parametrize("what", _FETCHES)
def test_a_slow_transfer_within_its_deadline_is_read_whole(serve, what, chunked):
    url = serve(pause=0.02, chunked=chunked)
    result = _FETCHES[what](_service(10.0), url)
    if what == "manifest":
        assert result == _BODY
    elif what == "package index":
        assert result == "9.9.9"


@pytest.mark.parametrize("chunked", [False, True], ids=["length", "chunked"])
def test_a_package_index_answer_that_ends_early_is_incomplete(serve, chunked):
    url = serve(pause=0.0, chunked=chunked, cut=True)
    with pytest.raises(http.client.IncompleteRead):
        _service(10.0)._fetch_pypi_version(url)


def test_an_update_file_that_ends_early_has_the_wrong_size(serve):
    url = serve(pause=0.0, cut=True)
    with pytest.raises(ValueError, match="Size mismatch"):
        _download(_service(10.0), url)
