"""Refreshing the list and downloading a package, against a host on 127.0.0.1."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import http.client
import os
import selectors
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from servonaut import __version__
from servonaut.config.schema import AppConfig, ConnectorsConfig
from servonaut.connectors import download
from servonaut.connectors.download import (
    Cancelled,
    DownloadError,
    download_file,
    fetch_bytes,
)
from servonaut.connectors.limits import market_limits_from
from servonaut.connectors.market import fetch, index_store
from servonaut.connectors.market.fetch import fetch_package
from servonaut.connectors.market.index_store import IndexStore
from servonaut.connectors.market.refresh import MarketRefresh, Refreshed, base_url
from servonaut.utils import stepped_http
from servonaut.utils.tls import client_ssl_context

from .fake_host import Answer, serving
from .samples import version
from .test_index_store import _index, _keys
from .test_reader import _NOW, _SETTINGS, _Signer

_LIMITS = replace(
    market_limits_from(AppConfig()),
    market_fetch_timeout_seconds=5.0, market_fetch_deadline_seconds=10.0,
    package_download_seconds=10.0,
)
_SRC = Path(__file__).parents[3] / "src"


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch):
    for name in list(os.environ):
        if name.lower().endswith("_proxy"):
            monkeypatch.delenv(name)


def _tag(data: bytes) -> str:
    return f'"{hashlib.md5(data, usedforsecurity=False).hexdigest()}"'


@pytest.fixture
def host(monkeypatch):
    with serving() as served:
        served.answers["/keys.json"] = Answer(_keys())
        served.answers["/index.json"] = Answer(_index(), etag=_tag(_index()))
        monkeypatch.setenv("SERVONAUT_CONNECTORS_URL", served.url)
        yield served


@pytest.fixture
def store(tmp_path) -> IndexStore:
    return IndexStore(tmp_path / "connectors", _SETTINGS)


class _Clock:
    def __init__(self) -> None:
        self.now = float(_NOW)

    def __call__(self) -> float:
        return self.now


def _market(store, limits=_LIMITS, settings=_SETTINGS, clock=None) -> MarketRefresh:
    return MarketRefresh(store, settings, limits, clock=clock or _Clock())


def test_a_first_refresh(host, store):
    done = _market(store).refresh()

    assert (done.error, done.keys.result, done.index.result) == ("", "accepted", "accepted")
    assert done.view.sequence == 1
    assert host.paths == ["/keys.json", "/index.json"]
    attempts = store.attempts()
    assert (attempts.last_attempt_at, attempts.last_error, attempts.count) == (
        "2027-01-21T12:00:00Z", "", 1,
    )


def test_the_requests_say_nothing_about_the_user(host, store):
    _market(store).refresh()
    _market(store).refresh()

    plain = {
        "Host": host.url.removeprefix("http://"), "Connection": "close",
        "User-Agent": f"servonaut/{__version__}", "Accept-Encoding": "identity",
    }
    sent = [headers for _, headers in host.requests]
    assert sent[:3] == [plain, plain, plain]
    assert sent[3] == {**plain, "If-None-Match": _tag(_index())}


def test_a_tag_from_the_server_is_never_sent_back(host, store):
    host.answers["/index.json"] = Answer(_index(), etag='"visitor-7f3a91c2"')
    _market(store).refresh()
    _market(store).refresh()

    assert "visitor" not in str(host.requests[-1][1])
    assert "visitor" not in (store._folder / "state.json").read_text()


def test_not_modified_without_having_asked_is_an_error(host, store):
    host.answers["/index.json"] = Answer(status=304)

    assert _market(store).refresh().detail == "304"


@pytest.mark.parametrize("target, kept", [
    ("https://elsewhere.invalid/index.json", {"User-agent"}),
    ("https://here.invalid/other.json", {"User-agent", "If-none-match"}),
])
def test_another_host_learns_only_the_version(target, kept):
    request = urllib.request.Request(
        "https://here.invalid/index.json",
        headers={"User-Agent": "x", "If-None-Match": '"y"'},
    )

    following = download._Redirect().redirect_request(request, None, 302, "", {}, target)

    assert set(following.headers) == kept


def test_a_note_that_can_not_be_written_is_only_a_warning(host, store, monkeypatch):
    def _full(self, now, error=""):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(index_store.IndexWriter, "note_attempt", _full)

    done = _market(store).refresh()

    assert (done.error, done.warning, done.view.sequence) == ("", "store_failed", 1)


def test_a_state_of_a_newer_version_sends_nothing(host, store):
    _market(store).refresh()
    state = store._folder / "state.json"
    state.write_text('{"format": 2, "blocks": []}')
    asked = len(host.requests)

    assert _market(store).refresh().error == "written_by_newer_version"
    assert len(host.requests) == asked and state.read_text() == '{"format": 2, "blocks": []}'


def test_a_broken_certificate_setup_is_not_a_disk_error(host, store, monkeypatch):
    def _broken():
        raise ssl.SSLError("bad certificate bundle")

    monkeypatch.setattr(download, "new_client_ssl_context", _broken)

    assert _market(store).refresh().error == "unreachable"


def test_not_modified_reads_the_stored_copy_again(host, store):
    _market(store).refresh()
    clock = _Clock()
    clock.now += 100

    done = _market(store, clock=clock).refresh()

    assert (done.error, done.index.result, done.view.sequence) == ("", "accepted", 1)
    assert store.attempts().accepted_at == "2027-01-21T12:01:40Z"
    assert store.index_bytes() == _index()


def test_a_copy_that_can_not_be_used_is_asked_for_whole(host, store):
    _market(store).refresh()
    host.answers["/keys.json"] = Answer(_keys(2, (_Signer(9),)))

    done = _market(store).refresh()

    assert done.error == "unknown_key"
    assert "If-None-Match" not in host.requests[-1][1]


def test_an_older_index_is_refused_and_the_stored_one_stays(host, store):
    host.answers["/index.json"] = Answer(_index(5))
    _market(store).refresh()
    host.answers["/index.json"] = Answer(_index(4))

    done = _market(store).refresh()

    assert (done.error, done.keys.result, done.index.error) == ("replayed", "accepted", "replayed")
    assert store.usable(_NOW).view.sequence == 5
    assert store.attempts().last_error == "replayed"


@pytest.mark.parametrize("path, answer, error, detail", [
    ("/keys.json", Answer(status=500), "http_error", "500"),
    ("/keys.json", Answer(status=304), "http_error", "304"),
    ("/keys.json", Answer(b"x" * 65_537), "too_large", ""),
    ("/keys.json", Answer(b"nonsense"), "envelope_unreadable", ""),
    ("/keys.json", Answer(_keys(), headers={"Content-Encoding": "gzip"}), "content_encoded", ""),
    ("/keys.json", Answer(_keys(), length=10_000), "unreachable", "the transfer was cut off"),
    ("/keys.json", Answer(status=302, headers={"Location": "http://127.0.0.1:9/k"}),
     "http_error", "302"),
    ("/index.json", Answer(b"x" * (2_097_152 + 1)), "too_large", ""),
    ("/index.json", Answer(status=404), "http_error", "404"),
])
def test_what_a_server_can_do_wrong(host, store, path, answer, error, detail):
    host.answers[path] = answer

    done = _market(store).refresh()

    assert (done.error, done.detail) == (error, detail)
    assert store.usable(_NOW).view is None and store.attempts().last_error == error
    if path == "/keys.json":
        assert host.paths == ["/keys.json"]  # no key list, no index


@pytest.mark.parametrize("answer", [
    Answer(_keys(), drip=0.05), Answer(drip_headers=0.05),
], ids=["body", "headers"])
def test_a_server_that_trickles_is_cut_off(host, store, answer):
    host.answers["/keys.json"] = answer
    started = time.monotonic()

    done = _market(store, replace(_LIMITS, market_fetch_deadline_seconds=0.5)).refresh()

    assert (done.error, done.detail) == ("unreachable", "timed out")
    assert time.monotonic() - started < 4


def test_nothing_listens(monkeypatch, store):
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    monkeypatch.setenv("SERVONAUT_CONNECTORS_URL", f"http://127.0.0.1:{port}")

    done = _market(store).refresh()

    assert (done.error, done.detail) == ("unreachable", "")


@pytest.mark.parametrize("raised, detail", [
    (ssl.SSLCertVerificationError(1, "CERTIFICATE_VERIFY_FAILED"),
     "its certificate could not be verified"),
    (ssl.SSLError("WRONG_VERSION_NUMBER"), "the secure connection failed"),
    (socket.timeout("timed out"), "timed out"),
    (OSError("Tunnel connection failed: 407 Proxy Authentication Required"),
     "the proxy refused the connection"),
    (OSError(111, "Connection refused"), ""),
    (http.client.RemoteDisconnected("closed"), ""),
], ids=["certificate", "tls", "time limit", "proxy", "refused", "hung up"])
@pytest.mark.parametrize("wrapped", [False, True], ids=["raised", "in a URLError"])
def test_only_a_reason_a_person_can_act_on_is_kept(
    store, monkeypatch, caplog, raised, detail, wrapped,
):
    error = urllib.error.URLError(raised) if wrapped else raised

    def _fails(*_args, **_named):
        raise error

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", _fails)

    done = _market(store).refresh()

    assert (done.error, done.detail) == ("unreachable", detail)
    assert type(raised).__name__ in caplog.text


def test_the_proxy_of_the_user_is_used(host, monkeypatch):
    host.answers["http://connectors.invalid/keys.json"] = Answer(b"through")
    monkeypatch.setenv("http_proxy", host.url)

    got = fetch_bytes(
        "http://connectors.invalid/keys.json", max_bytes=100, deadline_seconds=5,
        socket_timeout=5,
    )

    assert got.data == b"through"


@pytest.mark.parametrize("value", [
    "http://example.test", "nonsense",
    "https://u:p@example.test",  # leak-guard:allow, a made-up address
])
def test_an_address_that_is_not_used(monkeypatch, store, value):
    monkeypatch.setenv("SERVONAUT_CONNECTORS_URL", value)
    assert _market(store).refresh() == Refreshed("bad_address")
    assert not store._root.exists()


def test_without_an_override_the_canonical_origin(monkeypatch):
    monkeypatch.delenv("SERVONAUT_CONNECTORS_URL", raising=False)
    assert base_url(_SETTINGS) == _SETTINGS.origin


@pytest.mark.parametrize("limits, settings, error", [
    (replace(_LIMITS, market_enabled=False), _SETTINGS, "disabled"),
    (_LIMITS, replace(_SETTINGS, recovery_keys={}), "not_open"),
])
def test_closed_sends_nothing(host, store, limits, settings, error):
    market = _market(store, limits, settings)

    assert market.refresh().error == error
    assert market.maybe_refresh(lambda: True) is None
    assert host.requests == [] and not store._root.exists()


def test_a_disk_that_refuses(host, store, monkeypatch):
    def _full(path, data):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(index_store, "write_file", _full)

    done = _market(store).refresh()

    assert (done.error, done.detail) == ("store_failed", "No space left on device")


# -- in the background -----------------------------------------------------------


def test_without_a_connector_from_the_index_nothing_is_sent(host, store):
    assert _market(store).maybe_refresh(lambda: False) is None
    assert host.requests == [] and not store._root.exists()


def test_only_when_the_copy_is_old(host, store):
    clock = _Clock()
    market = _market(store, clock=clock)
    market.maybe_refresh(lambda: True).join(10)
    assert len(host.requests) == 2

    clock.now += _LIMITS.market_refresh_seconds - 1
    assert market.maybe_refresh(lambda: True) is None
    clock.now += 1
    market.maybe_refresh(lambda: True).join(10)

    assert len(host.requests) == 4
    clock.now -= 10 * _LIMITS.market_refresh_seconds  # the clock was set back
    assert market.maybe_refresh(lambda: True) is not None


def test_a_failed_attempt_is_due_again_sooner(host, store):
    clock = _Clock()
    host.answers["/keys.json"] = Answer(status=500)
    _market(store, clock=clock).maybe_refresh(lambda: True).join(10)
    later = _market(store, clock=clock)  # another process: it has only the store

    clock.now += _LIMITS.market_retry_seconds - 1
    assert later.maybe_refresh(lambda: True) is None
    clock.now += 1
    host.answers["/keys.json"] = Answer(_keys())
    later.maybe_refresh(lambda: True).join(10)

    assert store.attempts().last_error == ""
    clock.now += _LIMITS.market_retry_seconds
    assert later.maybe_refresh(lambda: True) is None  # it went well: the long wait


def test_a_store_that_can_not_be_written_is_not_asked_for_again(host, store, monkeypatch):
    def _full(path, data):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(index_store, "write_file", _full)
    clock = _Clock()
    market = _market(store, clock=clock)
    market.maybe_refresh(lambda: True).join(10)
    asked = len(host.requests)

    assert store.attempts().last_attempt_at == ""  # the store knows nothing
    assert market.maybe_refresh(lambda: True) is None and len(host.requests) == asked
    clock.now += _LIMITS.market_retry_seconds
    market.maybe_refresh(lambda: True).join(10)
    assert len(host.requests) == 2 * asked


@pytest.mark.parametrize("value, used", [(1, 60), (10**9, 21_600), ("soon", 900)])
def test_the_retry_time_stays_below_the_refresh_time(value, used):
    config = AppConfig(connectors=ConnectorsConfig(market_retry_seconds=value))
    assert market_limits_from(config).market_retry_seconds == used


@pytest.mark.parametrize("status", [304, 500])
def test_an_error_answer_is_closed(host, monkeypatch, status):
    closed: list = []
    monkeypatch.setattr(
        urllib.error.HTTPError, "close", lambda error: closed.append(error.code),
        raising=False,
    )
    host.answers["/x"] = Answer(status=status)

    with contextlib.suppress(DownloadError):
        fetch_bytes(
            f"{host.url}/x", max_bytes=10, deadline_seconds=5, socket_timeout=5,
            etag='"one"',
        )

    assert closed == [status]


def test_it_does_not_wait_and_starts_one_thread(host, store):
    host.answers["/keys.json"] = Answer(_keys(), delay=1.0)
    market = _market(store)
    started = time.monotonic()

    first = market.maybe_refresh(lambda: True)
    second = market.maybe_refresh(lambda: True)

    assert time.monotonic() - started < 0.5
    assert first is second and first.daemon
    first.join(10)
    assert host.paths == ["/keys.json", "/index.json"]


def test_an_unexpected_error_stays_in_the_thread(host, store, monkeypatch, caplog):
    market = _market(store)
    monkeypatch.setattr(market, "refresh", lambda: 1 / 0)

    market.maybe_refresh(lambda: True).join(10)

    assert "Refreshing the connector list failed" in caplog.text


# -- two processes ---------------------------------------------------------------

_CHILD = """
import sys
from pathlib import Path
from servonaut.connectors.limits import market_limits_from
from servonaut.config.schema import AppConfig
from servonaut.connectors.market.index_store import IndexStore
from servonaut.connectors.market.model import ReaderSettings
from servonaut.connectors.market.refresh import MarketRefresh
from servonaut.connectors import rules

root, origin, key_id, public, now, mode = sys.argv[1:]
settings = ReaderSettings(origin, {key_id: bytes.fromhex(public)}, rules.RESERVED_FAMILIES, 0)
store = IndexStore(Path(root), settings)
if mode == "hold":
    with store.writing(5):
        print("held", flush=True)
        sys.stdin.read()
else:
    market = MarketRefresh(store, settings, market_limits_from(AppConfig()), clock=lambda: int(now))
    print(market.refresh().error or "fine")
"""


def _child(store, mode: str) -> subprocess.Popen:
    key_id, public = next(iter(_SETTINGS.recovery_keys.items()))
    environment = {**os.environ, "PYTHONPATH": str(_SRC)}
    return subprocess.Popen(
        [sys.executable, "-c", _CHILD, str(store._root), _SETTINGS.origin, key_id,
         public.hex(), str(_NOW), mode],
        env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )


def test_two_processes_fetch_once(host, store):
    host.answers["/keys.json"] = Answer(_keys(), delay=2.0)
    first = _child(store, "refresh")
    deadline = time.monotonic() + 30
    while not host.requests and time.monotonic() < deadline:
        time.sleep(0.05)
    second = _child(store, "refresh")

    said = [child.communicate(timeout=60)[0].strip() for child in (first, second)]

    assert said == ["fine", "fine"]
    assert host.paths == ["/keys.json", "/index.json"]


def test_a_process_killed_with_the_lock_blocks_nobody(host, store):
    holder = _child(store, "hold")
    try:
        assert holder.stdout.readline().strip() == "held"
        short = replace(_LIMITS, market_fetch_deadline_seconds=0.3)
        assert _market(store, short).refresh().error == "busy"
    finally:
        holder.kill()
        holder.wait(30)

    assert _market(store).refresh().error == ""


def test_a_holder_that_did_not_refresh(host, store):
    """The lock can also be held for a sweep: then the waiter fetches itself."""
    holder = _child(store, "hold")
    assert holder.stdout.readline().strip() == "held"
    market = _market(store)
    thread = market.maybe_refresh(lambda: True)
    time.sleep(0.3)
    holder.communicate("", timeout=30)

    thread.join(10)

    assert host.paths == ["/keys.json", "/index.json"]


# -- the package -------------------------------------------------------------------

_WHEEL, _LOCK = b"made-up wheel" * 100, b"made-up lock"


def _offered(host, origin="https://connectors.example.test"):
    offered = version(wheel_size=len(_WHEEL), lock_size=len(_LOCK))
    offered = replace(
        offered, wheel_sha256=hashlib.sha256(_WHEEL).hexdigest(),
        lock_sha256=hashlib.sha256(_LOCK).hexdigest(),
    )
    wheel_path = offered.release.wheel_url.removeprefix(origin)
    lock_path = offered.release.lock_url.removeprefix(origin)
    host.answers[wheel_path] = Answer(_WHEEL)
    host.answers[lock_path] = Answer(_LOCK)
    return offered, wheel_path, lock_path


def _package(host, offered, folder, limits=_LIMITS):
    return fetch_package(offered, folder, base=host.url, limits=limits)


def test_the_two_files_from_the_base_and_the_signed_path(host, tmp_path):
    offered, wheel_path, lock_path = _offered(host)

    wheel, lock = _package(host, offered, tmp_path)

    assert (wheel.read_bytes(), lock.read_bytes()) == (_WHEEL, _LOCK)
    assert wheel.name == "made_up_cloud-1.0.0-py3-none-any.whl"
    assert lock.name == "requirements.lock"
    assert host.paths == [wheel_path, lock_path]
    assert sorted(tmp_path.iterdir()) == sorted([wheel, lock])


@pytest.mark.parametrize("answer, error", [
    (Answer(_WHEEL[:-1] + b"!"), "package_changed"),
    (Answer(_WHEEL + b"more"), "package_changed"),
    (Answer(_WHEEL[:-1]), "package_changed"),
    (Answer(_WHEEL, length=len(_WHEEL) + 1), "package_changed"),
    (Answer(_WHEEL[:-5], length=len(_WHEEL)), "unreachable"),
    (Answer(_WHEEL, headers={"Content-Encoding": "gzip"}), "content_encoded"),
    (Answer(status=404), "http_error"),
    (Answer(_WHEEL, drip=0.05), "unreachable"),
])
def test_a_package_that_is_not_the_signed_one(host, tmp_path, answer, error):
    offered, wheel_path, _ = _offered(host)
    host.answers[wheel_path] = answer

    with pytest.raises(DownloadError) as caught:
        _package(host, offered, tmp_path, replace(_LIMITS, package_download_seconds=1.0))

    assert caught.value.code == error
    assert list(tmp_path.iterdir()) == []


def test_a_full_disk_while_downloading_leaves_nothing(host, tmp_path):
    offered, _, _ = _offered(host)

    with pytest.raises(OSError):
        _package(host, offered, tmp_path / "missing")


# -- the settings --------------------------------------------------------------------


def test_the_settings_are_usable_whatever_the_file_says():
    limits = market_limits_from(AppConfig(connectors=ConnectorsConfig(
        market_refresh_seconds=1, package_index_url="  ", lock_max_pins="many",
        market_enabled="yes",
    )))

    assert limits.market_refresh_seconds == 300
    assert limits.package_index_url == "https://pypi.org/simple"
    assert limits.lock_max_pins == 500
    assert limits.market_enabled is False


# -- sizes -----------------------------------------------------------------------------


def _download(host, tmp_path, body, **options):
    options = {"sha256": hashlib.sha256(body).hexdigest(), "max_bytes": 1000, **options}
    download_file(
        f"{host.url}/x", tmp_path / "x", deadline_seconds=5, socket_timeout=5, **options,
    )


def test_fewer_bytes_than_the_signed_size(host, tmp_path):
    host.answers["/x"] = Answer(b"short", length=-1)

    with pytest.raises(DownloadError) as caught:
        _download(host, tmp_path, b"short", size=6)

    assert caught.value.code == "wrong_file" and list(tmp_path.iterdir()) == []


def test_a_download_stops_when_it_is_too_large(host, tmp_path):
    host.answers["/x"] = Answer(b"x" * 100, length=-1)

    with pytest.raises(DownloadError) as caught:
        _download(host, tmp_path, b"x" * 100, max_bytes=10)

    assert caught.value.code == "too_large"


def test_a_list_file_is_not_read_past_its_limit(host):
    host.answers["/x"] = Answer(b"x" * 1000, length=-1, drip=0.02)

    got = fetch_bytes(f"{host.url}/x", max_bytes=10, deadline_seconds=3, socket_timeout=3)

    assert got.data == b"x" * 11


def test_a_file_that_changed_on_the_disk(host, tmp_path, monkeypatch):
    offered, _, _ = _offered(host)
    monkeypatch.setattr(
        fetch, "download_file", lambda url, destination, **_: destination.write_bytes(b"other"),
    )

    with pytest.raises(DownloadError) as caught:
        _package(host, offered, tmp_path)

    assert caught.value.code == "package_changed"


# -- cancel ----------------------------------------------------------------------------


def _hang_in_lookup(monkeypatch, release):
    monkeypatch.setattr(download.socket, "getaddrinfo", lambda *a, **k: release.wait(30) or [])


def _hang_in_connect(monkeypatch, release):
    class _NeverReady(selectors.DefaultSelector):
        def select(self, timeout=None):
            release.wait(timeout)
            return []

    monkeypatch.setattr(stepped_http.selectors, "DefaultSelector", _NeverReady)


@pytest.mark.parametrize("hang", [_hang_in_lookup, _hang_in_connect])
def test_cancel_before_there_is_a_connection(host, tmp_path, monkeypatch, hang):
    cancel, release = threading.Event(), threading.Event()
    hang(monkeypatch, release)
    threading.Timer(0.3, cancel.set).start()
    started = time.monotonic()

    with pytest.raises(Cancelled):
        download_file(
            f"{host.url}/x", tmp_path / "x", sha256="a" * 64, max_bytes=10,
            deadline_seconds=30, socket_timeout=30, cancel=cancel,
        )

    assert time.monotonic() - started < 2
    assert list(tmp_path.iterdir()) == []
    release.set()


# -- the end of a request, without help from the system ---------------------------------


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


@pytest.fixture
def tls_host(certificate, monkeypatch):
    served_with = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    served_with.load_cert_chain(certificate)
    monkeypatch.setattr(
        download, "new_client_ssl_context",
        lambda: ssl.create_default_context(cafile=str(certificate)),
    )
    with serving(served_with) as served:
        yield served


@pytest.fixture
def _closing_ends_no_read(monkeypatch):
    """As on Windows, where another thread can't end a waiting read this way."""
    monkeypatch.setattr(socket.socket, "shutdown", lambda *_: None)


def test_a_whole_file_over_tls(tls_host, tmp_path):
    body = os.urandom(300_000)
    tls_host.answers["/x"] = Answer(body)

    _download(tls_host, tmp_path, body, max_bytes=len(body), size=len(body))

    assert (tmp_path / "x").read_bytes() == body


@pytest.mark.parametrize("kind", ["host", "tls_host"])
@pytest.mark.parametrize("answer", [
    Answer(b"x" * 100, drip=60), Answer(b"x" * 100, delay=60), Answer(drip_headers=0.05),
], ids=["body", "no answer", "headers"])
@pytest.mark.parametrize("ends", ["cancel", "deadline"])
def test_a_waiting_read_ends(request, tmp_path, kind, answer, ends, _closing_ends_no_read):
    served, cancel = request.getfixturevalue(kind), threading.Event()
    served.answers["/x"] = answer
    timer = threading.Timer(0.5, cancel.set)
    if ends == "cancel":
        timer.start()
    started = time.monotonic()

    with pytest.raises(Cancelled if ends == "cancel" else DownloadError) as caught:
        download_file(
            f"{served.url}/x", tmp_path / "x", sha256="a" * 64, max_bytes=1000,
            deadline_seconds=30 if ends == "cancel" else 0.5, socket_timeout=30, cancel=cancel,
        )

    assert time.monotonic() - started < 10  # far below the time-out of the socket
    assert ends == "cancel" or caught.value.detail == "timed out"
    assert list(tmp_path.iterdir()) == []


def test_a_handshake_nobody_answers_ends(host, tmp_path, _closing_ends_no_read):
    with socket.create_server(("127.0.0.1", 0)) as silent:  # connects, then says nothing
        started = time.monotonic()
        with pytest.raises(DownloadError) as caught:
            fetch_bytes(
                f"https://127.0.0.1:{silent.getsockname()[1]}/x", max_bytes=10,
                deadline_seconds=0.5, socket_timeout=30,
            )

    assert time.monotonic() - started < 10 and caught.value.detail == "timed out"


def test_the_time_out_of_a_silent_server_is_kept(host):
    host.answers["/x"] = Answer(b"x", delay=60)
    started = time.monotonic()

    with pytest.raises(DownloadError) as caught:
        fetch_bytes(f"{host.url}/x", max_bytes=10, deadline_seconds=60, socket_timeout=0.5)

    assert 0.4 < time.monotonic() - started < 10 and caught.value.detail == "timed out"


def test_an_address_refused_at_once_gives_way_to_the_next(host, monkeypatch):
    host.answers["/x"] = Answer(b"there")
    real = socket.getaddrinfo
    monkeypatch.setattr(download.socket, "getaddrinfo", lambda *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.1", 9)), *real(*a, **k),
    ])
    connect = socket.socket.connect_ex

    def _no_route(connecting, address):
        if address[0] == "192.0.2.1":
            return errno.ENETUNREACH  # said at once, and never again by the socket
        return connect(connecting, address)

    monkeypatch.setattr(stepped_http._Socket, "connect_ex", _no_route, raising=False)

    got = fetch_bytes(f"{host.url}/x", max_bytes=10, deadline_seconds=30, socket_timeout=30)

    assert got.data == b"there"


def test_requests_do_not_share_their_tls_setup():
    one, two = (
        download._HTTPSHandler(download._Watch(1)) for _ in range(2)
    )

    assert one._tls is not two._tls and one._tls.sslsocket_class is not two._tls.sslsocket_class
    assert client_ssl_context().sslsocket_class is ssl.SSLSocket


@pytest.mark.skipif(sys.platform == "win32", reason="Windows sockets have no such limit")
def test_a_socket_number_above_1023(host):
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard < 2048:
        pytest.skip(f"the descriptor limit can't be raised above {hard}")
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 2048), hard))
    host.answers["/x"] = Answer(b"there")
    taken = [os.open(os.devnull, os.O_RDONLY)]
    try:
        while taken[-1] < 1024:  # every lower number is in use now
            taken.append(os.dup(taken[0]))
        got = fetch_bytes(
            f"{host.url}/x", max_bytes=10, deadline_seconds=5, socket_timeout=5,
        )
    finally:
        for descriptor in taken:
            os.close(descriptor)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))

    assert got.data == b"there"


def test_a_cancelled_download_is_not_sent(host, tmp_path):
    cancel = threading.Event()
    cancel.set()

    with pytest.raises(Cancelled):
        download_file(
            f"{host.url}/x", tmp_path / "x", sha256="a" * 64, max_bytes=10,
            deadline_seconds=30, socket_timeout=30, cancel=cancel,
        )

    assert host.requests == []
