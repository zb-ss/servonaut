"""One blocking sign-in, shared by every caller and run on a thread of its own.

Sign-in libraries are synchronous and can hang: on a metadata address, a
command-line tool or a proxy. A caller therefore waits only for a limited time
and leaves the sign-in running, so a hanging one holds a single thread rather
than one per call. The thread is a daemon, so it never delays quitting.

The result lives in memory only.
"""

from __future__ import annotations

import asyncio
import threading
from concurrent.futures import Future
from typing import Callable, Generic, NamedTuple, Optional, Tuple, TypeVar

SessionT = TypeVar("SessionT")

# A sign-in's result is a value, never a raised exception: a caller that gave
# up waiting would otherwise leave an exception nobody retrieves.
_Outcome = Tuple[Optional[SessionT], Optional[Exception]]


class SignInTimeout(Exception):
    """A sign-in did not finish in the time a caller waits for it."""


class SignInInterrupted(Exception):
    """A sign-in ended without a session and without an error."""


class _Flight(NamedTuple):
    """A sign-in that was started, and how often :meth:`forget` ran before."""

    future: "Future[_Outcome]"
    generation: int


class SharedSignIn(Generic[SessionT]):
    """The session of one account.

    Callers of any thread and event loop share one sign-in at a time.
    """

    def __init__(
        self, sign_in: Callable[[Optional[SessionT]], SessionT], *,
        is_valid: Callable[[SessionT], bool], timeout_seconds: float, thread_name: str,
    ) -> None:
        """Remember how to sign in; nothing runs until a session is asked for.

        Args:
            sign_in: Blocking. Gets the earlier session, or None, and returns a
                usable one. What it raises reaches every waiting caller.
            is_valid: Whether a kept session can still be used.
            timeout_seconds: How long a caller waits.
            thread_name: The name of the sign-in thread.
        """
        self._sign_in = sign_in
        self._is_valid = is_valid
        self._timeout = timeout_seconds
        self._thread_name = thread_name
        self._lock = threading.Lock()
        self._session: Optional[SessionT] = None
        self._flight: Optional[_Flight] = None
        self._generation = 0

    async def session(self) -> SessionT:
        """The kept session while it is valid, else the result of a sign-in.

        Raises:
            SignInTimeout: The sign-in did not finish in time.
            SignInInterrupted: The sign-in ended without a result.
            Exception: Whatever ``sign_in`` raised.
        """
        kept = self._session
        if kept is not None and self._is_valid(kept):
            return kept
        try:
            session, error = await asyncio.wait_for(self._outcome(), self._timeout)
        except asyncio.TimeoutError:
            raise SignInTimeout("The sign-in did not finish in time.") from None
        if error is not None:
            raise error
        assert session is not None
        return session

    def forget(self) -> None:
        """Drop the session; callers from now on get a newer sign-in."""
        with self._lock:
            self._generation += 1
            self._session = None

    async def _outcome(self) -> _Outcome:
        """The result of a sign-in that started after the last :meth:`forget`.

        An older one that is still running is waited for and passed over, so
        that two never run at once.
        """
        wanted = self._generation
        while True:
            flight = self._current_flight()
            # Cancelling this caller leaves the running future alone.
            outcome = await asyncio.wrap_future(flight.future)
            if flight.generation >= wanted:
                return outcome

    def _current_flight(self) -> _Flight:
        """The sign-in that is running, or a new one."""
        with self._lock:
            if self._flight is None or self._flight.future.done():
                future: "Future[_Outcome]" = Future()
                # A running future cannot be cancelled by a caller that leaves.
                future.set_running_or_notify_cancel()
                flight = _Flight(future, self._generation)
                threading.Thread(
                    target=self._run, args=(flight, self._session),
                    name=self._thread_name, daemon=True,
                ).start()
                self._flight = flight
            return self._flight

    def _run(self, flight: _Flight, previous: Optional[SessionT]) -> None:
        outcome: _Outcome = (None, SignInInterrupted("The sign-in stopped without a result."))
        try:
            outcome = (self._sign_in(previous), None)
        except Exception as exc:  # sign-in libraries raise more than their own errors
            outcome = (None, exc)
        finally:
            with self._lock:
                if flight.generation == self._generation:
                    # A failure drops the session, so a login the user has
                    # renewed is read again.
                    self._session = outcome[0]
            flight.future.set_result(outcome)
