"""A transfer ends at its deadline, also while http.client reads a line itself."""

from __future__ import annotations

import contextlib
import socket
import threading
import time
import urllib.request
from collections.abc import Iterator
from types import SimpleNamespace

import pytest

from servonaut.services import voice_models
from servonaut.services.update_service import UpdateService
from servonaut.utils import transfer

_STATUS = b"HTTP/1.1 200 OK\r\n"
_CHUNKED = _STATUS + b"Transfer-Encoding: chunked\r\n\r\n"
_LIMIT = 0.3
_STEP = 0.05
_FAR = 8.0  # much more than the limit: a CI machine can stall for seconds
_TRICKLES = {
    "status line": (b"", b"HTTP/1.1 200 " + b"O" * 600),
    "headers": (_STATUS, b"X-Slow: " + b"a" * 600),
    "chunk size line": (_CHUNKED, b"0" * 600),
}


@contextlib.contextmanager
def _server(at_once: bytes, trickled: bytes = b"") -> Iterator[str]:
    """Answer every request with *at_once*, then *trickled* byte by byte."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.1)
    stop = threading.Event()

    def _answer(connection: socket.socket) -> None:
        with connection, contextlib.suppress(OSError):
            connection.recv(4096)
            connection.sendall(at_once)
            for byte in trickled:
                if stop.wait(_STEP):
                    return
                connection.sendall(bytes([byte]))

    def _serve() -> None:
        while not stop.is_set():
            with contextlib.suppress(OSError):
                _answer(listener.accept()[0])

    thread = threading.Thread(target=_serve)
    thread.start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}/file"
    finally:
        stop.set()
        thread.join()
        listener.close()


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch):
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)


def _update_service() -> UpdateService:
    return UpdateService(manifest_deadline_seconds=_LIMIT)


def _voice_asset(url: str, size: int) -> SimpleNamespace:
    # A real asset must be HTTPS; the transfer only reads these fields.
    return SimpleNamespace(url=url, filename="model.bin", expected_size=size)


def _ends_in_time(call) -> None:
    before = threading.active_count()
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        call()
    assert time.monotonic() - started < _FAR
    assert threading.active_count() <= before


@pytest.mark.parametrize("what", _TRICKLES)
@pytest.mark.parametrize("fetch", ["_fetch_manifest", "_fetch_pypi_version"])
def test_an_update_request_ends_at_its_deadline(what, fetch):
    service = _update_service()
    with _server(*_TRICKLES[what]) as url:
        _ends_in_time(lambda: getattr(service, fetch)(url))


def test_a_trickled_tls_handshake_ends_at_the_deadline():
    service = _update_service()
    record = b"\x16\x03\x03\x04\x00" + b"a" * 600  # the start of a TLS record
    with _server(b"", record) as url:
        _ends_in_time(lambda: service._fetch_manifest(url.replace("http:", "https:")))


def test_headers_cut_off_at_the_deadline_are_not_taken_as_the_whole_answer():
    service = _update_service()
    with _server(_STATUS, b"X-Slow: " + b"a" * 600) as url:
        _ends_in_time(lambda: service._fetch_manifest(url))


def test_a_body_without_a_length_cut_at_the_deadline_is_not_complete():
    service = _update_service()
    with _server(_STATUS + b"\r\n", b"{" * 600) as url:
        _ends_in_time(lambda: service._fetch_manifest(url))


def test_a_download_that_ends_normally_leaves_no_thread_or_socket(monkeypatch):
    watches = []
    original = transfer.DeadlineWatch.__enter__

    def _remember(watch):
        watches.append(watch)
        return original(watch)

    monkeypatch.setattr(transfer.DeadlineWatch, "__enter__", _remember)
    before = threading.active_count()
    with _server(_STATUS + b"Content-Length: 4\r\n\r\ndata") as url:
        assert UpdateService()._fetch_manifest(url) == b"data"

    (watch,) = watches
    assert not watch.expired
    assert [held.fileno() for held in watch._sockets] == [-1]
    assert threading.active_count() <= before
    assert transfer._active.watch is None


def test_cancel_closes_the_connection():
    cancel = threading.Event()
    with _server(_STATUS, b"X-Slow: " + b"a" * 600) as url:
        opener = transfer.build_watched_opener()
        timer = threading.Timer(_LIMIT, cancel.set)
        timer.start()
        started = time.monotonic()
        with transfer.DeadlineWatch(60, cancel=cancel) as watch:
            with contextlib.suppress(OSError):
                opener.open(url, timeout=_FAR).close()
        timer.join()

    assert watch.expired and watch.cancelled
    assert time.monotonic() - started < _FAR


def test_a_replaced_connect_is_given_the_watch():
    seen = []

    def _connect(watch, address, timeout, source_address):
        connected = socket.create_connection(address, timeout)
        watch.add(connected)
        seen.append(watch)
        return connected

    with _server(_STATUS + b"Content-Length: 0\r\n\r\n") as url:
        with transfer.DeadlineWatch(60, connect=_connect) as watch:
            urllib.request.OpenerDirector.open(
                transfer.build_watched_opener(), url, timeout=_FAR
            ).close()

    assert seen == [watch]


@pytest.mark.parametrize("what", _TRICKLES)
def test_a_voice_download_stops_waiting_after_the_stall_timeout(what, tmp_path):
    policy = voice_models.VoiceModelDownloadPolicy(stall_timeout_seconds=_LIMIT)
    downloader = voice_models.VoiceModelDownloader(policy=policy)
    progress = voice_models._ProgressTracker(8, None)
    with _server(*_TRICKLES[what]) as url:
        asset = _voice_asset(url, 8)
        _ends_in_time(lambda: downloader._transfer(asset, tmp_path / "model.bin", progress))


def test_a_slow_voice_download_that_keeps_delivering_is_not_cut(tmp_path):
    body = b"x" * 12
    stall = _STEP * 8  # the whole body takes longer than this, each byte far less
    policy = voice_models.VoiceModelDownloadPolicy(stall_timeout_seconds=stall)
    downloader = voice_models.VoiceModelDownloader(policy=policy)
    progress = voice_models._ProgressTracker(len(body), None)
    with _server(_STATUS + b"Content-Length: 12\r\n\r\n", body) as url:
        downloader._transfer(_voice_asset(url, 12), tmp_path / "model.bin", progress)

    assert (tmp_path / "model.bin").read_bytes() == body
