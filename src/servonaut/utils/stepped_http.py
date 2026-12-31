"""HTTP connections that wait in short steps and look at a watch before each.

``http.client`` reads the status line, the headers and a chunk's size line
itself, so a socket time-out alone lets a server that sends them a few bytes at
a time go on for ever. Closing the connection from another thread does not end a
waiting read on every system: Windows goes on waiting. So every wait here (name
lookup, connecting, TLS handshake, reading) is cut into steps, and the request's
:class:`Watch` raises between them when the request has to end.
"""

from __future__ import annotations

import ctypes
import errno
import functools
import http.client
import os
import selectors
import socket
import ssl
import threading
import time
from typing import Any, Callable, Optional

_CANCEL_STEP_SECONDS = 0.2  # how often a waiting request looks at its watch
_SHORTEST_STEP_SECONDS = 0.001  # zero would mean "do not wait at all"
# What a connection that has only been started answers; Windows has its own number.
_UNDER_WAY = frozenset({
    0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY,
    getattr(errno, "WSAEWOULDBLOCK", errno.EWOULDBLOCK),
})


class Watch:
    """When one request has to end: its time is up, or it was cancelled.

    A subclass says what :meth:`check` raises.
    """

    def __init__(self, seconds: float, cancel: Optional[threading.Event] = None) -> None:
        self.deadline = time.monotonic() + seconds
        self._cancel = cancel

    @property
    def cancelled(self) -> bool:
        return self._cancel is not None and self._cancel.is_set()

    @property
    def step(self) -> float:
        """How long a wait may last before it looks here again."""
        left = self.deadline - time.monotonic()
        return min(max(left, _SHORTEST_STEP_SECONDS), _CANCEL_STEP_SECONDS)

    def check(self) -> None:
        """Raise when the request has to end."""
        raise NotImplementedError


class _InSteps:
    """A socket that looks at its request's watch while it waits for the server."""

    watch: Watch

    def recv_into(self, *args: Any, **kwargs: Any) -> int:
        return self._in_steps(functools.partial(super().recv_into, *args, **kwargs))  # type: ignore[misc]

    def _in_steps(self, wait: Callable[[], Any]) -> Any:
        """Call *wait* again after each step, until the socket's own time-out."""
        timeout = self.gettimeout()  # type: ignore[attr-defined]
        end = None if timeout is None else time.monotonic() + timeout
        try:
            while True:
                self.watch.check()
                self.settimeout(self.watch.step)  # type: ignore[attr-defined]
                try:
                    return wait()
                except socket.timeout as exc:
                    # With a number it is the connection that timed out, not the step.
                    if exc.errno is not None or (end is not None and time.monotonic() >= end):
                        raise
        finally:
            self.settimeout(timeout)  # type: ignore[attr-defined]


class _Socket(_InSteps, socket.socket):
    pass


class _TLSSocket(_InSteps, ssl.SSLSocket):
    def do_handshake(self, block: bool = False) -> None:
        self._in_steps(super().do_handshake)


def bind_context(context: ssl.SSLContext, watch: Watch) -> ssl.SSLContext:
    """Make *context* wrap sockets that look at *watch*.

    This changes the context, so it must belong to this one request: never pass
    the shared one.
    """
    context.sslsocket_class = type("_TLSSocket", (_TLSSocket,), {"watch": watch})
    return context


def _addresses(host: str, port: int, watch: Watch) -> list:
    """``getaddrinfo`` on a thread, which is left behind when nobody waits."""
    found: list = []
    done = threading.Event()

    def _look_up() -> None:
        try:
            found.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except (OSError, UnicodeError) as exc:
            found.append(exc)
        done.set()

    looking = threading.Thread(target=_look_up, daemon=True)
    looking.start()
    while not done.wait(watch.step):
        watch.check()
    looking.join()
    if isinstance(found[0], OSError):
        raise found[0]
    if isinstance(found[0], Exception):
        raise OSError(str(found[0])) from found[0]
    return found[0]


def _wait_until_connected(
    connecting: socket.socket, timeout: Optional[float], watch: Watch,
) -> None:
    """Wait for a started connection, looking at the watch in between.

    A selector and not ``select.select``, which refuses a descriptor above
    1023. On Windows the selector is ``select`` and counts a refusal as ready.
    """
    end = None if timeout is None else time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(connecting, selectors.EVENT_WRITE)
        while True:
            watch.check()
            if end is not None and time.monotonic() >= end:
                raise socket.timeout("timed out")
            if selector.select(watch.step):
                break
    error = connecting.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    if error:
        raise _refusal(error)


def _refusal(number: int) -> OSError:
    """The error for a number the socket gave, of its own class and in the system's words."""
    if os.name == "nt":  # numbers of its own, which ``os.strerror`` does not know
        return ctypes.WinError(number)
    return OSError(number, os.strerror(number))


def _connect_one(entry: tuple, timeout: Optional[float], watch: Watch) -> socket.socket:
    family, kind, protocol, _, address = entry
    connecting = _Socket(family, kind, protocol)
    connecting.watch = watch
    try:
        connecting.setblocking(False)
        # A refusal known at once is not reported again by the socket: without
        # this the address would pass as connected and no other one be tried.
        started = connecting.connect_ex(address)
        if started not in _UNDER_WAY:
            raise _refusal(started)
        _wait_until_connected(connecting, timeout, watch)
        connecting.settimeout(timeout)
    except BaseException:
        connecting.close()
        raise
    return connecting


def _connect(watch: Watch, address: tuple, timeout: Any = None, *_: object) -> socket.socket:
    """Like ``socket.create_connection``, but the watch can end it."""
    if not (timeout is None or isinstance(timeout, (int, float))):
        timeout = socket.getdefaulttimeout()  # http.client's "no time-out given"
    refused: Optional[OSError] = None
    for entry in _addresses(*address, watch):
        watch.check()  # when the time is up, no other address is asked
        try:
            return _connect_one(entry, timeout, watch)
        except OSError as exc:
            refused = exc
    raise refused or OSError("no address")


def watched_connection(
    http_class: Callable[..., http.client.HTTPConnection], watch: Watch,
    host: str, **kwargs: Any,
) -> http.client.HTTPConnection:
    """An ``http_class`` connection that ends when its watch says so.

    For HTTPS, also give it a context prepared with :func:`bind_context`.
    """
    connection = http_class(host, **kwargs)
    connection._create_connection = functools.partial(_connect, watch)  # type: ignore[attr-defined]
    return connection
