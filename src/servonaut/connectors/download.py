"""Downloads for connectors: the list files, packages, the installer and Python.

One request, sent with the user's proxy and certificate settings like the app's
other downloads, redirected only to HTTPS, and cut off when its time or size
runs out. The deadline closes the connection, so a server that trickles headers
or bytes can't stretch it. A request carries the app's version, no encoding and,
when given, the ETag of the stored copy: nothing about the user or this
installation.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import http.client
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, List, Optional

from servonaut import __version__
from servonaut.utils.tls import client_ssl_context
from servonaut.utils.transfer import HttpsOnlyRedirectHandler

UNREACHABLE = "unreachable"
HTTP_ERROR = "http_error"
CONTENT_ENCODED = "content_encoded"
TOO_LARGE = "too_large"
WRONG_FILE = "wrong_file"
USER_AGENT = f"servonaut/{__version__}"
_CHUNK_BYTES = 64 * 1024
_MAX_ETAG_CHARS = 256


class DownloadError(ValueError):
    """A download that did not give the file.

    Attributes:
        code: ``unreachable``, ``http_error``, ``content_encoded``,
            ``too_large`` or ``wrong_file``.
        detail: The HTTP status, or why it could not be reached. It can hold
            text from outside: clean it before showing it.
    """

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code} {detail!r}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Fetched:
    """A list file: ``data`` is None when the server says it has not changed."""

    data: Optional[bytes]
    etag: str = ""


class _Watch:
    """Closes the connections of one request when its time is up."""

    def __init__(self, seconds: float) -> None:
        self.expired = False
        self.deadline = time.monotonic() + seconds
        self._sockets: List[socket.socket] = []
        self._timer = threading.Timer(seconds, self._expire)
        self._timer.daemon = True

    def add(self, connected: socket.socket) -> None:
        self._sockets.append(connected)
        if self.expired:
            self._expire()

    def _expire(self) -> None:
        self.expired = True
        for connected in list(self._sockets):
            with contextlib.suppress(OSError):
                connected.shutdown(socket.SHUT_RDWR)

    def __enter__(self) -> "_Watch":
        self._timer.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._timer.cancel()

    def check(self) -> None:
        if self.expired or time.monotonic() > self.deadline:
            raise DownloadError(UNREACHABLE, "timed out")


class _Watched:
    """A connection that tells the watch about its socket."""

    def __init__(self, *args: object, watch: _Watch, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)
        self._watch = watch

    def connect(self) -> None:
        super().connect()
        self._watch.add(self.sock)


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
        self._tls = client_ssl_context()
        super().__init__(context=self._tls)
        self._watch = watch

    def https_open(self, request):  # type: ignore[no-untyped-def]
        factory = functools.partial(_HTTPSConnection, watch=self._watch)
        return self.do_open(factory, request, context=self._tls)


@contextlib.contextmanager
def _network() -> Iterator[None]:
    """What the network can do wrong, as a :class:`DownloadError`."""
    try:
        yield
    except urllib.error.HTTPError as exc:
        exc.close()  # it holds the connection until it is collected
        raise DownloadError(HTTP_ERROR, str(exc.code)) from exc
    except urllib.error.URLError as exc:
        raise DownloadError(UNREACHABLE, str(exc.reason)) from exc
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise DownloadError(UNREACHABLE, type(exc).__name__) from exc


@contextlib.contextmanager
def _open(url: str, watch: _Watch, socket_timeout: float, etag: str = ""):
    """The response to one GET; None for "not modified"."""
    opener = urllib.request.build_opener(
        _HTTPHandler(watch), _HTTPSHandler(watch), HttpsOnlyRedirectHandler,
    )
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    if etag:
        headers["If-None-Match"] = etag
    response = None
    try:
        with _network():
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
        with _network():
            chunk = response.read1(_CHUNK_BYTES)
        watch.check()
        if not chunk:
            break
        received += len(chunk)
        yield chunk
    if declared is not None and received < declared:
        raise DownloadError(UNREACHABLE, "the transfer was cut off")


def _clean_etag(value: Optional[str]) -> str:
    usable = value and len(value) <= _MAX_ETAG_CHARS and value.isascii() and value.isprintable()
    return value if usable else ""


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
    with _Watch(deadline_seconds) as watch:
        with _open(url, watch, socket_timeout, etag) as response:
            if response is None:
                return Fetched(None, etag)
            for chunk in _chunks(response, watch):
                data += chunk
                if len(data) > max_bytes:
                    break
            tag = _clean_etag(response.headers.get("ETag"))
    return Fetched(bytes(data[:max_bytes + 1]), tag)


def download_file(
    url: str, destination: Path, *, sha256: str, max_bytes: int,
    deadline_seconds: float, socket_timeout: float, size: Optional[int] = None,
) -> None:
    """Write *url* to *destination*, which appears only when the file is right.

    Args:
        size: The exact size, when it is signed.

    Raises:
        DownloadError: The server did not give it, or it is another file.
        OSError: The disk refused. Nothing is left at *destination*.
    """
    partial = destination.with_name(f"{destination.name}.part")
    digest, received = hashlib.sha256(), 0
    try:
        with _Watch(deadline_seconds) as watch, _open(url, watch, socket_timeout) as response:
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
