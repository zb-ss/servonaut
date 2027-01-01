"""Bounded HTTPS downloads, shared by everything that fetches a file.

A redirect can never leave HTTPS. A transfer that is too large or not of the
announced size is stopped with :class:`UpdateIntegrityError`, one that is too
slow with :class:`TimeoutError`.
"""

from __future__ import annotations

import contextlib
import functools
import http.client
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from typing import Any, BinaryIO, Final, Optional

from servonaut.utils.stepped_http import Watch, bind_context, watched_connection
from servonaut.utils.tls import client_ssl_context, new_client_ssl_context

TRANSFER_CHUNK_BYTES: Final = 64 * 1024
_DEADLINE_MESSAGE: Final = "The transfer did not finish before its deadline."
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


class DeadlineWatch(Watch):
    """Ends the request of one transfer when its time is up or on cancel.

    Connections opened on this thread inside the ``with`` block, through
    :func:`watched_handlers`, wait in short steps and raise
    :class:`TimeoutError` once the watch has expired (see
    :mod:`servonaut.utils.stepped_http`).
    """

    def __init__(self, seconds: float, *, cancel: Optional[threading.Event] = None) -> None:
        super().__init__(seconds, cancel)
        self._expired = False
        self._previous: Optional[DeadlineWatch] = None

    @property
    def expired(self) -> bool:
        self._expired = self._expired or self.cancelled or time.monotonic() >= self.deadline
        return self._expired

    def restart(self, seconds: float) -> None:
        """Give the transfer *seconds* from now; an expired watch stays expired."""
        if not self.expired:
            self.deadline = time.monotonic() + seconds

    def check(self) -> None:
        if self.expired:
            raise TimeoutError(_DEADLINE_MESSAGE)

    def __enter__(self) -> DeadlineWatch:
        self._previous = getattr(_active, "watch", None)
        _active.watch = self
        return self

    def __exit__(self, *exc_info: object) -> None:
        _active.watch = self._previous


@contextlib.contextmanager
def bounded_transfer(seconds: float) -> Iterator[DeadlineWatch]:
    """One request and its response, ended after *seconds*.

    Raises:
        TimeoutError: The request failed because the deadline ended it.
    """
    with DeadlineWatch(seconds) as watch:
        try:
            yield watch
        except (OSError, http.client.HTTPException, ValueError) as exc:
            if watch.expired:
                raise TimeoutError(_DEADLINE_MESSAGE) from exc
            raise


class _Watched:
    """Gives the connection it opens the watch of the current thread."""

    def do_open(self, http_class, req, **kwargs):  # type: ignore[no-untyped-def]
        watch = getattr(_active, "watch", None)
        if watch is not None:
            http_class = functools.partial(watched_connection, http_class, watch)
            if "context" in kwargs:  # one of its own: the shared one is never changed
                kwargs["context"] = bind_context(new_client_ssl_context(), watch)
        return super().do_open(http_class, req, **kwargs)  # type: ignore[misc]


class _HTTPHandler(_Watched, urllib.request.HTTPHandler):
    pass


class _HTTPSHandler(_Watched, urllib.request.HTTPSHandler):
    pass


def watched_handlers() -> tuple[urllib.request.BaseHandler, ...]:
    """HTTP and HTTPS handlers a :class:`DeadlineWatch` can end."""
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
    which a server that trickles can delay far past the deadline. A watched
    connection ends a waiting read at the deadline; any other is bounded by the
    socket timeout, so the transfer ends within the deadline plus one of those.
    The time is checked after each read too.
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
