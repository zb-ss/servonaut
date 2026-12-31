"""Downloads for connectors: the list files, packages, the installer and Python.

One request, sent with the user's proxy and certificate settings like the app's
other downloads, redirected only to HTTPS, and cut off when its time or size
runs out. Every wait looks at the deadline and the caller's cancel flag a few
times a second, so a server that trickles headers or bytes can't stretch it, and
a cancel takes effect while the name is looked up, while connecting and in the
middle. A request carries the app's version, no encoding and, when given, the ETag of the
stored copy: nothing about the user or this installation.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import http.client
import logging
import os
import selectors
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from servonaut import __version__
from servonaut.utils.tls import new_client_ssl_context
from servonaut.utils.transfer import HttpsOnlyRedirectHandler

logger = logging.getLogger(__name__)

UNREACHABLE = "unreachable"
HTTP_ERROR = "http_error"
CONTENT_ENCODED = "content_encoded"
TOO_LARGE = "too_large"
WRONG_FILE = "wrong_file"
USER_AGENT = f"servonaut/{__version__}"
_CHUNK_BYTES = 64 * 1024
_CANCEL_STEP_SECONDS = 0.2  # how often a waiting request looks at the flag
_SHORTEST_STEP_SECONDS = 0.001  # zero would mean "do not wait at all"


class Cancelled(Exception):
    """The user cancelled. Neither a ValueError nor an OSError: nothing goes on."""


class DownloadError(ValueError):
    """A download that did not give the file.

    Attributes:
        code: ``unreachable``, ``http_error``, ``content_encoded``,
            ``too_large`` or ``wrong_file``.
        detail: The HTTP status, or a reason a person can act on why it could
            not be reached, else "". The status is text from outside: clean it
            before showing it.
    """

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code} {detail!r}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Fetched:
    """A list file: ``data`` is None when the server says it has not changed."""

    data: Optional[bytes]


class _Watch:
    """Says when one request has to end: its time is up, or the user cancelled."""

    def __init__(self, seconds: float, cancel: Optional[threading.Event] = None) -> None:
        self._deadline = time.monotonic() + seconds
        self._cancel = cancel

    @property
    def step(self) -> float:
        """How long a wait may last before it looks here again."""
        left = self._deadline - time.monotonic()
        return min(max(left, _SHORTEST_STEP_SECONDS), _CANCEL_STEP_SECONDS)

    def check(self) -> None:
        if self._cancel is not None and self._cancel.is_set():
            raise Cancelled("Cancelled.")
        if time.monotonic() > self._deadline:
            raise DownloadError(UNREACHABLE, "timed out")


class _InSteps:
    """A socket that looks at its request's watch while it waits for the server.

    ``http.client`` reads the status line and the headers itself, so nothing else
    can look in between. Closing the connection from another thread instead does
    not end a waiting read on every system: Windows goes on waiting.
    """

    watch: _Watch

    def recv_into(self, *args: Any, **kwargs: Any) -> int:
        return self._in_steps(functools.partial(super().recv_into, *args, **kwargs))  # type: ignore[misc]

    def _in_steps(self, wait: Callable[[], Any]) -> Any:
        """Call *wait* again after each step, until the socket's own time-out."""
        timeout = self.gettimeout()  # type: ignore[attr-defined]
        end = time.monotonic() + timeout
        try:
            while True:
                self.watch.check()
                self.settimeout(self.watch.step)  # type: ignore[attr-defined]
                try:
                    return wait()
                except socket.timeout as exc:
                    # With a number it is the connection that timed out, not the step.
                    if exc.errno is not None or time.monotonic() >= end:
                        raise
        finally:
            self.settimeout(timeout)  # type: ignore[attr-defined]


class _Socket(_InSteps, socket.socket):
    pass


class _TLSSocket(_InSteps, ssl.SSLSocket):
    def do_handshake(self, block: bool = False) -> None:
        self._in_steps(super().do_handshake)


def _addresses(host: str, port: int, watch: _Watch) -> list:
    """``getaddrinfo`` on a thread, which is left behind when nobody waits."""
    found: list = []
    done = threading.Event()

    def _look_up() -> None:
        try:
            found.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except (OSError, UnicodeError) as exc:
            found.append(exc)
        done.set()

    threading.Thread(target=_look_up, daemon=True).start()
    while not done.wait(watch.step):
        watch.check()
    if isinstance(found[0], Exception):
        raise OSError(str(found[0])) from found[0]
    return found[0]


def _wait_until_connected(connecting: socket.socket, timeout: float, watch: _Watch) -> None:
    """Wait for a started connection, looking at the watch in between.

    A selector and not ``select.select``, which refuses a descriptor above
    1023. On Windows the selector is ``select`` and counts a refusal as ready.
    """
    end = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(connecting, selectors.EVENT_WRITE)
        while True:
            watch.check()
            if time.monotonic() >= end:
                raise socket.timeout("timed out")
            if selector.select(watch.step):
                break
    error = connecting.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    if error:
        raise OSError(error, os.strerror(error))


def _connect_one(entry: tuple, timeout: float, watch: _Watch) -> socket.socket:
    family, kind, protocol, _, address = entry
    connecting = _Socket(family, kind, protocol)
    connecting.watch = watch
    try:
        connecting.setblocking(False)
        connecting.connect_ex(address)
        _wait_until_connected(connecting, timeout, watch)
        connecting.settimeout(timeout)
    except BaseException:
        connecting.close()
        raise
    return connecting


def _connect(watch: _Watch, address: tuple, timeout: float, *_: object) -> socket.socket:
    """Like ``socket.create_connection``, but it can be cancelled."""
    refused: Optional[OSError] = None
    for entry in _addresses(*address, watch):
        try:
            return _connect_one(entry, timeout, watch)
        except OSError as exc:
            refused = exc
    raise refused or OSError("no address")


class _Watched:
    """A connection that ends when its watch says so."""

    def __init__(self, *args: object, watch: _Watch, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = functools.partial(_connect, watch)


class _HTTPConnection(_Watched, http.client.HTTPConnection):
    pass


class _HTTPSConnection(_Watched, http.client.HTTPSConnection):
    pass


class _HTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, watch: _Watch) -> None:
        super().__init__()
        self._watch = watch

    def http_open(self, request):  # type: ignore[no-untyped-def]
        return self.do_open(functools.partial(_HTTPConnection, watch=self._watch), request)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, watch: _Watch) -> None:
        self._tls = new_client_ssl_context()  # its own: the class below belongs to one request
        self._tls.sslsocket_class = type("_TLSSocket", (_TLSSocket,), {"watch": watch})
        super().__init__(context=self._tls)
        self._watch = watch

    def https_open(self, request):  # type: ignore[no-untyped-def]
        factory = functools.partial(_HTTPSConnection, watch=self._watch)
        return self.do_open(factory, request, context=self._tls)


@contextlib.contextmanager
def _network(watch: _Watch) -> Iterator[None]:
    """What the network can do wrong, as a :class:`DownloadError`.

    A request that ended because of the watch says time out or cancel, not that.
    """
    try:
        yield
    except urllib.error.HTTPError as exc:
        exc.close()  # it holds the connection until it is collected
        raise DownloadError(HTTP_ERROR, str(exc.code)) from exc
    except urllib.error.URLError as exc:
        watch.check()
        raise _unreachable(exc.reason) from exc
    except (OSError, http.client.HTTPException, ValueError) as exc:
        watch.check()
        raise _unreachable(exc) from exc


def _unreachable(reason: object) -> DownloadError:
    """Only a reason a person can act on is kept; its class goes to the log."""
    logger.warning("A download did not reach its server: %s", type(reason).__name__)
    detail = ""
    if isinstance(reason, ssl.SSLCertVerificationError):
        detail = "its certificate could not be verified"
    elif isinstance(reason, ssl.SSLError):
        detail = "the secure connection failed"
    elif isinstance(reason, (socket.timeout, TimeoutError)):
        detail = "timed out"
    elif str(reason).startswith("Tunnel connection failed"):  # a proxy's answer
        detail = "the proxy refused the connection"
    return DownloadError(UNREACHABLE, detail)


class _Redirect(HttpsOnlyRedirectHandler):
    """Another host learns the app's version and nothing else."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        following = super().redirect_request(req, fp, code, msg, headers, newurl)
        if following is not None and (
            urllib.parse.urlsplit(newurl).netloc.lower()
            != urllib.parse.urlsplit(req.full_url).netloc.lower()
        ):
            following.headers = {
                name: value for name, value in following.headers.items()
                if name.lower() == "user-agent"
            }
        return following


@contextlib.contextmanager
def _open(url: str, watch: _Watch, socket_timeout: float, etag: str = ""):
    """The response to one GET; None for "not modified"."""
    # http.client itself asks for no encoding when no header says otherwise.
    headers = {"User-Agent": USER_AGENT}
    if etag:
        headers["If-None-Match"] = etag
    response = None
    watch.check()  # a cancelled request is not sent
    try:
        with _network(watch):  # also a broken certificate bundle
            opener = urllib.request.build_opener(
                _HTTPHandler(watch), _HTTPSHandler(watch), _Redirect,
            )
            request = urllib.request.Request(url, headers=headers)
            response = opener.open(request, timeout=socket_timeout)
    except DownloadError as exc:
        watch.check()
        if not (etag and exc.code == HTTP_ERROR and exc.detail == "304"):
            raise
    try:
        if response is not None and response.headers.get("Content-Encoding"):
            raise DownloadError(CONTENT_ENCODED)
        yield response
    finally:
        if response is not None:
            response.close()


def _declared_length(response: http.client.HTTPResponse) -> Optional[int]:
    declared = response.headers.get("Content-Length")
    if declared is None:
        return None
    if not (declared.isascii() and declared.isdigit() and len(declared) < 19):
        raise DownloadError(UNREACHABLE, "invalid length")
    return int(declared)


def _chunks(response: http.client.HTTPResponse, watch: _Watch) -> Iterator[bytes]:
    """The body as it arrives; a body cut short is not the file."""
    declared, received = _declared_length(response), 0
    while True:
        with _network(watch):
            chunk = response.read1(_CHUNK_BYTES)
        watch.check()
        if not chunk:
            break
        received += len(chunk)
        yield chunk
    if declared is not None and received < declared:
        raise DownloadError(UNREACHABLE, "the transfer was cut off")


def fetch_bytes(
    url: str, *, max_bytes: int, deadline_seconds: float, socket_timeout: float,
    etag: str = "",
) -> Fetched:
    """Read a small file into memory.

    A file that is too large comes back cut one byte past *max_bytes*, for its
    reader to refuse.

    Raises:
        DownloadError: The server did not give it.
    """
    data = bytearray()
    watch = _Watch(deadline_seconds)
    with _open(url, watch, socket_timeout, etag) as response:
        if response is None:
            return Fetched(None)
        for chunk in _chunks(response, watch):
            data += chunk
            if len(data) > max_bytes:
                break
    return Fetched(bytes(data[:max_bytes + 1]))


def download_file(
    url: str, destination: Path, *, sha256: str, max_bytes: int,
    deadline_seconds: float, socket_timeout: float, size: Optional[int] = None,
    cancel: Optional[threading.Event] = None,
) -> None:
    """Write *url* to *destination*, which appears only when the file is right.

    Args:
        size: The exact size, when it is signed.

    Raises:
        DownloadError: The server did not give it, or it is another file.
        Cancelled: *cancel* was set.
        OSError: The disk refused. Nothing is left at *destination*.
    """
    partial = destination.with_name(f"{destination.name}.part")
    digest, received = hashlib.sha256(), 0
    try:
        watch = _Watch(deadline_seconds, cancel)
        with _open(url, watch, socket_timeout) as response:
            declared = _declared_length(response)
            if size is not None and declared not in (None, size):
                raise DownloadError(WRONG_FILE, url.rsplit("/", 1)[-1])
            with partial.open("wb") as stream:
                for chunk in _chunks(response, watch):
                    received += len(chunk)
                    if received > max_bytes:
                        raise DownloadError(TOO_LARGE)
                    digest.update(chunk)
                    stream.write(chunk)
        if digest.hexdigest() != sha256 or (size is not None and received != size):
            raise DownloadError(WRONG_FILE, url.rsplit("/", 1)[-1])
        os.replace(partial, destination)
    finally:
        partial.unlink(missing_ok=True)
