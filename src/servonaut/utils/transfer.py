"""Bounded HTTPS downloads, shared by everything that fetches a file.

A redirect can never leave HTTPS. A transfer that is too large or not of the
announced size is stopped with :class:`UpdateIntegrityError`, one that is too
slow with :class:`TimeoutError`.
"""

from __future__ import annotations

import contextlib
import functools
import http.client
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from typing import Any, BinaryIO, Final, Optional

from servonaut.utils.tls import client_ssl_context

TRANSFER_CHUNK_BYTES: Final = 64 * 1024
_DEADLINE_MESSAGE: Final = "The transfer did not finish before its deadline."
_CANCEL_STEP_SECONDS: Final = 0.2  # how often a watch looks at its cancel flag
_active = threading.local()


class UpdateIntegrityError(ValueError):
    """Raised when a transfer exceeds its size limit or does not match its signed description."""


class HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to HTTPS URLs so a transfer cannot be downgraded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            raise urllib.error.HTTPError(
                req.full_url, code, "Refusing a redirect to a non-HTTPS URL.", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class DeadlineWatch:
    """Closes the connections of one request when its time is up or on cancel.

    ``http.client`` reads the status line, the headers and a chunk's size line
    itself, so a socket timeout alone lets a server that sends them a few bytes
    at a time go on for ever. Connections opened on this thread inside the
    ``with`` block, through :func:`watched_handlers`, are shut down at the
    deadline. Each is used for that one request only and is held by a
    duplicate handle, so no other request's socket can be hit.

    ``connect`` replaces ``socket.create_connection``; it is called with the
    watch, the address, the timeout and the source address, and hands every
    socket it opens to :meth:`add`.
    """

    def __init__(
        self,
        seconds: float,
        *,
        cancel: Optional[threading.Event] = None,
        connect: Optional[Callable[..., socket.socket]] = None,
    ) -> None:
        self.expired = False
        self.deadline = time.monotonic() + seconds
        self._cancel = cancel
        self._connect = connect
        self._done = threading.Event()
        self._sockets: list[socket.socket] = []
        self._thread = threading.Thread(target=self._guard, daemon=True)
        self._previous: Optional[DeadlineWatch] = None

    @property
    def cancelled(self) -> bool:
        return self._cancel is not None and self._cancel.is_set()

    def restart(self, seconds: float) -> None:
        """Give the transfer *seconds* from now; an expired watch stays expired."""
        self.deadline = time.monotonic() + seconds

    def connect(
        self,
        address: tuple[str, int],
        timeout: Optional[float] = None,
        source_address: Optional[tuple[str, int]] = None,
    ) -> socket.socket:
        if self._connect is not None:
            return self._connect(self, address, timeout, source_address)
        connected = socket.create_connection(address, timeout, source_address)
        self.add(connected)
        return connected

    def add(self, connected: socket.socket) -> None:
        # A second handle: it still reaches the connection after TLS took the first.
        self._sockets.append(connected.dup())
        if self.expired:
            self._cut()

    def _cut(self) -> None:
        self.expired = True
        for connected in list(self._sockets):
            with contextlib.suppress(OSError):
                connected.shutdown(socket.SHUT_RDWR)

    def _guard(self) -> None:
        while not self.cancelled and time.monotonic() < self.deadline:
            left = max(self.deadline - time.monotonic(), 0)
            step = left if self._cancel is None else min(left, _CANCEL_STEP_SECONDS)
            if self._done.wait(step):
                return
        self._cut()

    def __enter__(self) -> DeadlineWatch:
        self._thread.start()
        self._previous = getattr(_active, "watch", None)
        _active.watch = self
        return self

    def __exit__(self, *exc_info: object) -> None:
        _active.watch = self._previous
        self._done.set()
        self._thread.join()
        for connected in self._sockets:  # or the connection would stay open
            connected.close()


@contextlib.contextmanager
def bounded_transfer(seconds: float) -> Iterator[DeadlineWatch]:
    """One request and its response, ended after *seconds*.

    Raises:
        TimeoutError: The request failed because the deadline closed it.
    """
    with DeadlineWatch(seconds) as watch:
        try:
            yield watch
        except (OSError, http.client.HTTPException, ValueError) as exc:
            if watch.expired:
                raise TimeoutError(_DEADLINE_MESSAGE) from exc
            raise


def _watched_connection(
    http_class: Callable[..., http.client.HTTPConnection], watch: DeadlineWatch,
    host: str, **kwargs: Any,
) -> http.client.HTTPConnection:
    connection = http_class(host, **kwargs)
    connection._create_connection = watch.connect  # type: ignore[attr-defined]
    return connection


class _Watched:
    """Lets the watch of the current thread close the connection it opens."""

    def do_open(self, http_class, req, **kwargs):  # type: ignore[no-untyped-def]
        watch = getattr(_active, "watch", None)
        if watch is not None:
            http_class = functools.partial(_watched_connection, http_class, watch)
        return super().do_open(http_class, req, **kwargs)  # type: ignore[misc]


class _HTTPHandler(_Watched, urllib.request.HTTPHandler):
    pass


class _HTTPSHandler(_Watched, urllib.request.HTTPSHandler):
    pass


def watched_handlers() -> tuple[urllib.request.BaseHandler, ...]:
    """HTTP and HTTPS handlers a :class:`DeadlineWatch` can close."""
    return _HTTPHandler(), _HTTPSHandler(context=client_ssl_context())


def build_watched_opener(*handlers: object) -> urllib.request.OpenerDirector:
    """Like :func:`servonaut.utils.tls.build_opener`, for watched requests."""
    return urllib.request.build_opener(*watched_handlers(), *handlers)


def build_https_opener() -> urllib.request.OpenerDirector:
    """Return an opener whose redirects can never leave HTTPS."""
    return build_watched_opener(HttpsOnlyRedirectHandler)


def _require_time_left(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise TimeoutError(_DEADLINE_MESSAGE)


def read_limited(
    response: BinaryIO, *, max_bytes: int, deadline: float
) -> Iterator[bytes]:
    """Yield response chunks, stopping a transfer that is too large or too slow.

    Each chunk is what has arrived (``read1``): ``read`` waits for a full one,
    which a server that trickles can delay far past the deadline. A blocked
    read is bounded by the socket timeout, so the transfer ends within the
    deadline plus one of those. A connection closed at the deadline can look
    like the normal end of a body, so the time is checked after each read too.
    """
    received = 0
    while True:
        _require_time_left(deadline)
        chunk = response.read1(TRANSFER_CHUNK_BYTES)
        _require_time_left(deadline)
        if not chunk:
            return
        received += len(chunk)
        if received > max_bytes:
            raise UpdateIntegrityError(f"The transfer exceeded its {max_bytes}-byte limit.")
        yield chunk


def require_declared_length(response: http.client.HTTPResponse, expected: int) -> None:
    """Refuse a response whose Content-Length disagrees with the signed byte size."""
    declared = response.headers.get("Content-Length")
    if declared is None:
        return
    try:
        length = int(declared)
    except ValueError:
        raise UpdateIntegrityError("The server sent an invalid Content-Length.") from None
    if length != expected:
        raise UpdateIntegrityError(
            f"The server announced {length} bytes but the release declares {expected}."
        )
