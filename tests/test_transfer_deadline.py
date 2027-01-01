"""A transfer ends at its deadline, also while http.client reads a line itself."""

from __future__ import annotations

import contextlib
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from servonaut.services import voice_models
from servonaut.services.update_service import UpdateService
from servonaut.utils import stepped_http, transfer
from servonaut.utils.tls import client_ssl_context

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


@pytest.fixture(scope="module")
def certificate(tmp_path_factory) -> Path:
    """A key and certificate for 127.0.0.1, in one file."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(timezone.utc)
    signed = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(1)
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False,
        )
        .sign(key, hashes.SHA256())
    )
    path = tmp_path_factory.mktemp("tls") / "both.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ) + signed.public_bytes(serialization.Encoding.PEM)
    )
    return path


@contextlib.contextmanager
def _server(
    at_once: bytes, trickled: bytes = b"", *, tls: ssl.SSLContext | None = None,
    reached: list | None = None,
) -> Iterator[str]:
    """Answer every request with *at_once*, then *trickled* byte by byte."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.1)
    stop = threading.Event()

    def _answer(connection: socket.socket) -> None:
        with contextlib.suppress(OSError), (
            tls.wrap_socket(connection, server_side=True) if tls else connection
        ) as connection:
            connection.recv(4096)
            if reached is not None:
                reached.append(True)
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
        scheme = "https" if tls else "http"
        yield f"{scheme}://127.0.0.1:{listener.getsockname()[1]}/file"
    finally:
        stop.set()
        thread.join()
        listener.close()


@pytest.fixture(autouse=True, params=["shutdown works", "shutdown does nothing"])
def _closing_may_end_no_read(request, monkeypatch):
    """On Windows another thread can't end a waiting read by shutting the socket down."""
    if request.param == "shutdown does nothing":
        monkeypatch.setattr(socket.socket, "shutdown", lambda *_: None)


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


def test_a_download_that_ends_normally_leaves_no_thread_or_watch(monkeypatch):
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
    assert threading.active_count() <= before
    assert transfer._active.watch is None


def test_cancel_ends_a_waiting_read():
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


def test_an_expired_watch_stays_expired():
    watch = transfer.DeadlineWatch(0)
    watch.restart(60)
    assert watch.expired
    with pytest.raises(TimeoutError):
        watch.check()


def _entries(*ports: int) -> list:
    return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", port)) for port in ports]


@contextlib.contextmanager
def _refusing_port() -> Iterator[int]:
    """A port that every system refuses, and that nobody else can take meanwhile.

    It is the client's end of a connection. A port that is only bound does not
    do: macOS drops what is sent to it and the caller waits.
    """
    with (
        socket.create_server(("127.0.0.1", 0)) as listener,
        socket.create_connection(listener.getsockname()) as client,
    ):
        yield client.getsockname()[1]


def test_a_refused_connection_says_so_in_the_words_of_the_system(monkeypatch):
    with _refusing_port() as port:
        monkeypatch.setattr(stepped_http, "_addresses", lambda *_: _entries(port))
        with pytest.raises(ConnectionRefusedError) as refused:
            stepped_http._connect(transfer.DeadlineWatch(_FAR), ("example.test", 443))
    assert "unknown error" not in str(refused.value).lower()


def test_no_other_address_is_asked_when_the_time_is_up(monkeypatch):
    asked = []
    watch = transfer.DeadlineWatch(_FAR)

    def _times_out(entry, _timeout, _watch):
        asked.append(entry[4][1])
        watch.deadline = 0
        raise TimeoutError("time is up")

    monkeypatch.setattr(stepped_http, "_addresses", lambda *_: _entries(1, 2, 3))
    monkeypatch.setattr(stepped_http, "_connect_one", _times_out)

    with pytest.raises(TimeoutError):
        stepped_http._connect(watch, ("example.test", 443))

    assert asked == [1]


def test_a_request_without_a_watch_uses_the_shared_context_unchanged():
    (_, https) = transfer.watched_handlers()
    assert https._context is client_ssl_context()


@pytest.mark.parametrize("what", _TRICKLES)
def test_a_trickle_over_tls_ends_at_the_deadline(what, certificate, monkeypatch):
    served_with = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    served_with.load_cert_chain(certificate)
    monkeypatch.setattr(
        transfer, "new_client_ssl_context",
        lambda: ssl.create_default_context(cafile=str(certificate)),
    )
    shared = client_ssl_context().sslsocket_class
    reached = []
    # Long enough for the handshake, so that the wait that ends is a read.
    service = UpdateService(manifest_deadline_seconds=2)
    with _server(*_TRICKLES[what], tls=served_with, reached=reached) as url:
        _ends_in_time(lambda: service._fetch_manifest(url))

    assert reached  # the handshake was done and the request read
    assert client_ssl_context().sslsocket_class is shared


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
