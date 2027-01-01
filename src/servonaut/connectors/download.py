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
from servonaut.utils.stepped_http import Watch, bind_context, watched_connection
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


class _Watch(Watch):
    """Says when one request has to end: its time is up, or the user cancelled."""

    def check(self) -> None:
        if self.cancelled:
            raise Cancelled("Cancelled.")
        if time.monotonic() > self.deadline:
            raise DownloadError(UNREACHABLE, "timed out")


class _HTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, watch: _Watch) -> None:
        super().__init__()
        self._watch = watch

    def http_open(self, request):  # type: ignore[no-untyped-def]
        factory = functools.partial(watched_connection, http.client.HTTPConnection, self._watch)
        return self.do_open(factory, request)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, watch: _Watch) -> None:
        self._tls = bind_context(new_client_ssl_context(), watch)  # its own, never the shared one
        super().__init__(context=self._tls)
        self._watch = watch

    def https_open(self, request):  # type: ignore[no-untyped-def]
        factory = functools.partial(watched_connection, http.client.HTTPSConnection, self._watch)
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
