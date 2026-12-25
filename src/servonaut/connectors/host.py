"""The connector processes of this app, on a thread and event loop of their own.

A caller on any loop asks :meth:`ConnectorHost.call`. There is one process per
account, started by the first call that needs it and stopped when it was idle,
when the account changed, or when the app closes. Nothing is started, and
neither a thread nor the MCP client is loaded, before that first call.

A request is sent once. After a failure the next call may start a new process;
the failed one is not tried again.
"""

from __future__ import annotations

import asyncio
import atexit
import concurrent.futures
import contextlib
import os
import signal
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import (
    TYPE_CHECKING, Any, Callable, Coroutine, Dict, List, Mapping, Optional, Set,
    Tuple,
)

from servonaut.connectors.backend import ConnectorBackend, read_first_page
from servonaut.connectors.errors import (
    ChangeStillRunning,
    ConnectorRefused,
    NoAnswer,
    NoAnswerInTime,
)
from servonaut.connectors.launch import LaunchSpec
from servonaut.connectors.limits import HostLimits
from servonaut.connectors.process import ConnectorProcess, in_use, stderr_tail
from servonaut.connectors.restart_policy import Key, RestartPolicy
from servonaut.connectors.store import ConnectorStore, StoreError, default_root
from servonaut.connectors.transport import ProcessInfo
from servonaut.providers.asked import ASKED_BY_USER
from servonaut.providers.contract import ErrorCode, ProviderError, ServerListing

if TYPE_CHECKING:  # loading the session loads the MCP client
    from servonaut.connectors.session import ToolAnswer

THREAD_NAME = "connector-host"
# Calls that only read: a caller that is cancelled can drop them. Any other
# call, once sent, is carried to its end.
_ABANDONABLE = ("servonaut_describe", "servonaut_list_servers", "servonaut_server_state")
_JOIN_SECONDS = 1.0
# Lets a request's own time limit end it, and be counted, before the caller's.
_SETTLE_SECONDS = 0.1


def _noted(task: "asyncio.Task") -> None:
    """Fetch an error whose caller has gone; asyncio reports it as lost otherwise."""
    if not task.cancelled():
        task.exception()


@dataclass(frozen=True)
class ProcessState:
    family: str
    account: str
    status: str  # ``starting``, ``running`` or ``stopping``
    pid: Optional[int]


@dataclass(frozen=True)
class ProbeReport:
    """What one test of an account found."""

    error: Optional[ProviderError]
    described: Any  # ``session.Described``; None when it did not start
    listing: Optional[ServerListing]  # the first page, or all of them
    seconds: float
    stderr_tail: tuple
    start_seconds: Optional[float] = None  # until it had described itself
    # Only seen by a full test: a page did not say whether it is complete.
    complete_unstated: bool = False


def _key(spec: LaunchSpec) -> Key:
    return spec.family, spec.account


def _only_reads(spec: LaunchSpec, tool: str, ask: str) -> bool:
    """Whether the call is sure to change nothing.

    A connector's own tool is, only when the manifest marks it ``read``.
    """
    if ask == "tool_info":
        return True
    if ask == "call":
        return tool in _ABANDONABLE
    return any(item.name == tool and item.effect == "read" for item in spec.manifest.tools)


def _unavailable(message: str) -> ProviderError:
    return ProviderError(ErrorCode.PROVIDER_UNAVAILABLE, message)


@dataclass
class _Seen:
    """What one test noticed on the way."""

    started: Optional[float] = None
    complete_unstated: bool = False


class _OpenSession:
    """A caller for a backend that has one process of its own."""

    def __init__(self, session: Any, seen: _Seen) -> None:
        self._session = session
        self._seen = seen

    async def call(
        self, spec: LaunchSpec, tool: str, arguments: Dict[str, Any], timeout: float,
    ) -> dict:
        answer = await self._session.call(tool, arguments, timeout)
        if tool == "servonaut_list_servers" and type(answer.get("complete")) is not bool:
            self._seen.complete_unstated = True
        return answer


class ConnectorHost:
    """Starts, shares and stops the connector processes."""

    def __init__(
        self, limits: HostLimits, supervisor: Callable[[], Path],
        *, clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._limits = limits
        self._supervisor = supervisor
        self._policy = RestartPolicy(limits, clock)
        self._lock = threading.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._closed = False
        # All below belongs to the host's loop.
        self._processes: Dict[Key, ConnectorProcess] = {}  # the one to use
        self._all: Set[ConnectorProcess] = set()  # every one not yet gone
        self._replacing: Dict[Key, "asyncio.Task[None]"] = {}
        self._tasks: Set["asyncio.Task[Any]"] = set()
        self._changed: Optional[asyncio.Event] = None  # a slot may be free
        # (family, account uid) -> held while a tool may be changing something
        self._changes: Dict[Tuple[str, str], asyncio.Lock] = {}

    def configure(self, limits: HostLimits) -> None:
        """Limits for what is started from now on."""
        self._limits = self._policy.limits = limits

    # -- from any thread -------------------------------------------------------

    def _running_loop(self) -> asyncio.AbstractEventLoop:
        """The host's loop, its thread started on first use; with the lock held."""
        if self._loop is None:
            loop = self._loop = asyncio.new_event_loop()
            self._thread = threading.Thread(
                target=self._run_loop, args=(loop,), name=THREAD_NAME, daemon=True,
            )
            self._thread.start()
        return self._loop

    @staticmethod
    def _run_loop(loop: asyncio.AbstractEventLoop) -> None:
        try:
            loop.run_forever()
        finally:
            loop.close()

    async def _on_host(self, work: Callable[[], Coroutine], limit: float) -> Any:
        # Checked and handed over under one lock: all that gets in is queued
        # before the closing, and so is answered.
        with self._lock:
            if self._closed:
                raise _unavailable("The app is closing.")
            loop = self._running_loop()
            if asyncio.get_running_loop() is loop:
                raise RuntimeError("The connector host can't call itself.")
            future = asyncio.run_coroutine_threadsafe(self._tracked(work()), loop)
        return await self._awaited(asyncio.wrap_future(future), limit)

    @staticmethod
    async def _awaited(answer: "asyncio.Future", limit: float) -> Any:
        """*answer*, unless the host's loop is stuck and will never give it."""
        try:
            done, _ = await asyncio.wait({answer}, timeout=limit)
        except asyncio.CancelledError:
            answer.cancel()  # which cancels the work on the host's loop too
            raise
        if not done:
            answer.cancel()
            raise NoAnswer(
                ErrorCode.PROVIDER_UNAVAILABLE,
                "The app's connector thread does not answer. Restart Servonaut.",
            )
        return answer.result()

    def _longest(self, *waits: float) -> float:
        """More than work with these waits takes on a loop that is not stuck."""
        transport = self._limits.transport
        ending = transport.stop_grace_seconds + 2 * transport.kill_grace_seconds
        return sum(waits) + ending + self._limits.shutdown_timeout_seconds

    async def call(
        self, spec: LaunchSpec, tool: str, arguments: Dict[str, Any], timeout: float,
    ) -> dict:
        """One call to the account's connector, which is started if need be.

        Raises:
            NoAnswer: The request was sent and no answer to rely on came back.
            ProviderError: Anything else; the connector reports it, or it did
                not get the request.
        """
        # Room, a slot and the answer may each take the call's own time.
        limit = self._longest(self._limits.start_timeout_seconds, 3 * timeout)
        return await self._on_host(lambda: self._call(spec, tool, arguments, timeout), limit)

    async def call_tool(
        self, spec: LaunchSpec, tool: str, arguments: Dict[str, Any], timeout: float,
    ) -> "ToolAnswer":
        """:meth:`call` for one of the connector's own tools.

        It may change things, so once sent it is carried to its end.
        """
        # The account's turn takes its own time on top of what a call takes.
        limit = self._longest(self._limits.start_timeout_seconds, 4 * timeout)
        return await self._on_host(
            lambda: self._call(spec, tool, arguments, timeout, ask="call_tool"), limit,
        )

    async def tool_info(self, spec: LaunchSpec, tool: str, timeout: float) -> dict:
        """What the connector says about one of its own tools."""
        limit = self._longest(self._limits.start_timeout_seconds, 3 * timeout)
        return await self._on_host(
            lambda: self._call(spec, tool, {}, timeout, ask="tool_info"), limit,
        )

    async def probe(
        self, spec: LaunchSpec, *, full: bool = False, describe_only: bool = False,
    ) -> ProbeReport:
        """Test an account with a process of its own, which is stopped again.

        A success ends a back-off or suspension of the account.

        Args:
            full: List every page, not only the first.
            describe_only: List nothing, which needs no sign-in.
        """
        limit = self._longest(
            self._limits.test_timeout_seconds,
            self._limits.listing_timeout_seconds if full else 0,
        )
        return await self._on_host(lambda: self._probe(spec, full, describe_only), limit)

    def states(self) -> List[ProcessState]:
        """The processes there are. Blocks: not for an event loop's thread."""
        with self._lock:
            if self._loop is None or self._closed:
                return []
            future = asyncio.run_coroutine_threadsafe(self._states(), self._loop)
        return future.result(self._limits.shutdown_timeout_seconds)

    def reconcile(self, live: Mapping[Key, str]) -> None:
        """Stop what no account asks for as it is now (family, account: fingerprint)."""
        with self._lock:
            if self._loop is not None and not self._closed:
                self._loop.call_soon_threadsafe(self._reconcile, dict(live))

    def stop_family(self, family: str) -> None:
        """Stop every process of a connector; its calls get the stop grace."""
        with self._lock:
            if self._loop is not None and not self._closed:
                self._loop.call_soon_threadsafe(self._stop_family, family)

    def shutdown(self, timeout: Optional[float] = None) -> None:
        """Stop every process within *timeout*, and the thread. Final."""
        with self._lock:
            already, self._closed = self._closed, True
        loop = self._loop
        if already or loop is None:
            return
        future = asyncio.run_coroutine_threadsafe(self._close(), loop)
        # Only then, so that a loop which was stuck still gets to close all.
        future.add_done_callback(lambda _done: loop.call_soon_threadsafe(loop.stop))
        try:
            future.result(self._limits.shutdown_timeout_seconds if timeout is None else timeout)
        except concurrent.futures.TimeoutError:
            self._signal_what_is_left()  # the loop may be stuck: from here
        else:
            self._thread.join(_JOIN_SECONDS)

    def _signal_what_is_left(self) -> None:
        """Without the loop: end each connector's processes."""
        for process in tuple(self._all):
            pid, ended = process.info.pid, process.info.returncode is not None
            if process.info.end_now is not None:
                process.info.end_now()
            elif os.name == "posix" and pid is not None and not ended:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGTERM)

    # -- on the host's loop -------------------------------------------------------

    def _spawn(self, coroutine: Coroutine) -> "asyncio.Task[Any]":
        task = asyncio.ensure_future(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def _tracked(self, coroutine: Coroutine) -> Any:
        """*coroutine*, so that closing the app answers every caller."""
        asyncio.current_task().add_done_callback(_noted)
        task = self._spawn(coroutine)
        try:
            return await task
        except asyncio.CancelledError:
            if task.cancelled() and self._closed:
                raise NoAnswer(ErrorCode.PROVIDER_UNAVAILABLE, "The app is closing.") from None
            raise

    async def _call(
        self, spec: LaunchSpec, tool: str, arguments: Dict[str, Any], timeout: float,
        *, ask: str = "call",
    ) -> Any:
        # A call that only reads has one time for everything. Any other call
        # keeps its whole time for the answer once it is sent.
        read = _only_reads(spec, tool, ask)
        deadline = time.monotonic() + timeout if read else None
        # A connector's own change holds the account until its request is over,
        # whether or not anybody still waits for it.
        turn = None
        if ask == "call_tool" and not read:
            turn = await self._change_turn(spec, timeout)
        try:
            process, session = await self._queued(spec, timeout, deadline)
        except BaseException:
            if turn is not None:
                turn.release()  # nothing was sent
            raise
        sending = self._send(process, getattr(session, ask), tool, arguments, timeout)
        request = self._spawn(sending)
        if turn is not None:
            request.add_done_callback(lambda _request: turn.release())
        if deadline is None:
            return await asyncio.shield(request)
        return await self._until(deadline, request, process.title, timeout)

    async def _queued(
        self, spec: LaunchSpec, timeout: float, deadline: Optional[float],
    ) -> Tuple[ConnectorProcess, Any]:
        """A running process and one of its slots; :meth:`_send` has to follow.

        Until then, a cancel takes the call out of the queue.
        """
        process = await self._process_for(spec, timeout)
        session = await self._session_of(process, deadline)
        if deadline is not None:
            timeout = max(deadline - time.monotonic(), _SETTLE_SECONDS)
        await self._queue_for_slot(process, timeout)
        return process, session

    async def _change_turn(self, spec: LaunchSpec, timeout: float) -> asyncio.Lock:
        """The account's turn to change something, taken."""
        lock = self._changes.setdefault((spec.family, spec.uid), asyncio.Lock())
        if not await self._acquired(lock, timeout):
            raise ChangeStillRunning(
                ErrorCode.CONFLICT,
                "An earlier change on this account is still running and may have taken "
                "effect. Nothing was sent. Look at the provider's state, then try again.",
            )
        return lock

    async def _until(
        self, deadline: float, request: "asyncio.Task", title: str, timeout: float,
    ) -> Any:
        """A read's answer by *deadline*.

        A request that is late for its caller keeps its own time, after which
        a connector that hangs is stopped.
        """
        left = max(deadline - time.monotonic(), 0) + _SETTLE_SECONDS
        try:
            done, _ = await asyncio.wait({request}, timeout=left)
        except asyncio.CancelledError:
            request.cancel()
            raise
        if done:
            return request.result()
        request.add_done_callback(_noted)
        raise NoAnswerInTime(
            ErrorCode.PROVIDER_UNAVAILABLE,
            f"{title} did not answer within {timeout:g} seconds.",
        )

    async def _process_for(self, spec: LaunchSpec, timeout: float) -> ConnectorProcess:
        key, deadline = _key(spec), time.monotonic() + timeout
        while True:
            current = self._processes.get(key)
            if current is not None and not current.stopping:
                if current.spec.fingerprint == spec.fingerprint:
                    return current
                self._replace(key, current)
            if key in self._replacing:
                # The old one has ended before the new one gets a call.
                await asyncio.wait([self._replacing[key]])
                continue
            self._policy.check(
                key, spec.fingerprint, spec.manifest.title, asked=ASKED_BY_USER.get(),
            )
            if len(self._all) < self._limits.max_running_processes:
                return self._start(spec)
            await self._make_room(deadline)

    def _start(self, spec: LaunchSpec) -> ConnectorProcess:
        if self._closed:  # a call that was under way when closing began
            raise _unavailable("The app is closing.")
        try:
            supervisor = self._supervisor()
        except StoreError as exc:
            raise ProviderError(ErrorCode.INVALID_SETTINGS, str(exc)) from None
        process = ConnectorProcess(spec, self._limits, supervisor, self._failed, self._gone)
        process.ready.add_done_callback(lambda _ready: self._started(process))
        self._processes[_key(spec)] = process
        self._all.add(process)
        return process

    def _started(self, process: ConnectorProcess) -> None:
        """What holds also when every caller has stopped waiting for the start."""
        error = process.ready.exception()
        if isinstance(error, ConnectorRefused):
            self._policy.refuse(_key(process.spec), process.spec.fingerprint, str(error))
        self._start_idle_timer(process)

    async def _session_of(
        self, process: ConnectorProcess, deadline: Optional[float],
    ) -> Any:
        """The session, once started. Past *deadline* the start goes on for others."""
        process.waiting += 1
        try:
            left = None if deadline is None else max(deadline - time.monotonic(), 0)
            # ``wait`` leaves the future alone, whatever happens to this caller.
            done, _ = await asyncio.wait({process.ready}, timeout=left)
            if not done:
                raise _unavailable(f"{process.title} is still starting. Try again.")
            return process.ready.result()
        except ConnectorRefused as exc:
            raise ProviderError(ErrorCode.INVALID_SETTINGS, str(exc)) from None
        except asyncio.CancelledError:
            if process.waiting == 1 and not process.ready.done():
                self._drop(process)  # nobody else wants this start
            raise
        finally:
            process.waiting -= 1
            # Also when the caller left and no call follows.
            self._start_idle_timer(process)

    async def _queue_for_slot(self, process: ConnectorProcess, timeout: float) -> None:
        """Count the call as under way and take one of the account's slots.

        On return :meth:`_send` has to follow at once: it gives both back.

        Raises:
            ProviderError: No slot in time, or the process is not to be used
                any more. Nothing was sent.
        """
        process.in_flight += 1
        if process.idle_timer is not None:
            process.idle_timer.cancel()
        try:
            if not await self._acquired(process.slots, timeout):
                raise _unavailable(f"{process.title} is busy. Try again.")
            refusal = self._not_to_be_sent(process)
            if refusal:
                process.slots.release()
                raise _unavailable(refusal)
        except BaseException:
            self._finished(process)
            raise

    @staticmethod
    async def _acquired(lock: Any, timeout: float) -> bool:
        """Whether *lock* (or semaphore) was taken within *timeout*."""
        # Not ``wait_for``: before Python 3.12 it can lose a cancel that comes
        # as the lock does.
        taking = asyncio.ensure_future(lock.acquire())
        try:
            await asyncio.wait({taking}, timeout=timeout)
        except asyncio.CancelledError:
            if not taking.cancel():
                lock.release()  # it had it already
            raise
        return not taking.cancel()

    def _not_to_be_sent(self, process: ConnectorProcess) -> str:
        if process.replaced:
            return "The account's settings changed. Try again."
        if process.stopping:
            return f"{process.title} stopped before the call was sent."
        return ""

    async def _send(
        self, process: ConnectorProcess, invoke: Callable[..., Coroutine], tool: str,
        arguments: Dict[str, Any], timeout: float,
    ) -> Any:
        """The request itself; the slot is held until it is over."""
        try:
            return await self._answer(process, invoke(tool, arguments, timeout))
        except NoAnswer as exc:
            if exc.stop_process and not process.stopping:
                process.fail()
            raise
        finally:
            process.slots.release()
            self._finished(process)

    async def _answer(self, process: ConnectorProcess, request: Coroutine) -> Any:
        """*request*'s answer, or NoAnswer once the process is gone without one.

        The client does not always tell a waiting call that its session ended.
        """
        call = asyncio.ensure_future(request)
        try:
            await asyncio.wait({call, process.task}, return_when=asyncio.FIRST_COMPLETED)
            if not call.done():
                await asyncio.wait({call}, timeout=self._limits.transport.exit_drain_seconds)
            if call.done():
                return call.result()
            raise NoAnswer(
                ErrorCode.PROVIDER_UNAVAILABLE, f"{process.title} stopped before it answered.",
            )
        finally:
            call.cancel()  # nothing to cancel once it is done

    def _finished(self, process: ConnectorProcess) -> None:
        process.in_flight -= 1
        process.last_used = time.monotonic()
        self._start_idle_timer(process)
        self._changed_now()

    def _start_idle_timer(self, process: ConnectorProcess) -> None:
        if not process.idle:
            return
        if process.idle_timer is not None:
            process.idle_timer.cancel()
        process.idle_timer = asyncio.get_running_loop().call_later(
            self._limits.idle_stop_seconds, self._stop_if_idle, process,
        )

    def _stop_if_idle(self, process: ConnectorProcess) -> None:
        if process.idle:
            self._drop(process)

    # -- ending processes ---------------------------------------------------------

    def _drop(self, process: ConnectorProcess) -> "asyncio.Task[None]":
        """Take *process* out of use and end it."""
        key = _key(process.spec)
        if self._processes.get(key) is process:
            del self._processes[key]
        return process.stop()

    def _replace(self, key: Key, process: ConnectorProcess) -> None:
        """End a process of an account that changed, once its calls are done."""
        if self._processes.get(key) is process:
            del self._processes[key]
        process.replaced = True
        task = self._replacing[key] = self._spawn(self._drain_and_stop(process))
        task.add_done_callback(lambda _task: self._replacing.pop(key, None))

    async def _drain_and_stop(self, process: ConnectorProcess) -> None:
        deadline = time.monotonic() + self._limits.transport.stop_grace_seconds
        while process.in_flight and time.monotonic() < deadline:
            self._changed_event().clear()
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(
                    self._changed_event().wait(), deadline - time.monotonic(),
                )
        await asyncio.wait([process.stop()])

    def _failed(self, process: ConnectorProcess) -> None:
        spec = process.spec
        suspended = self._policy.failed(_key(spec), spec.fingerprint)
        self._drop(process)
        if suspended and spec.release is not None:
            self._spawn(self._check_files(spec))

    async def _check_files(self, spec: LaunchSpec) -> None:
        """After too many failed starts: are the installed files still whole?"""
        from servonaut.connectors.install import releases

        if await asyncio.to_thread(releases.is_unchanged, spec.release):
            return
        self._policy.refuse(
            _key(spec), spec.fingerprint,
            f"The files of {spec.manifest.title} have changed since it was installed, "
            "so it is not started. Install it again: servonaut connector install "
            f"{spec.manifest.id} --reinstall",
        )

    def _gone(self, process: ConnectorProcess) -> None:
        self._all.discard(process)
        key = _key(process.spec)
        if self._processes.get(key) is process:
            del self._processes[key]
        self._changed_now()

    def _changed_event(self) -> asyncio.Event:
        if self._changed is None:
            self._changed = asyncio.Event()
        return self._changed

    def _changed_now(self) -> None:
        self._changed_event().set()

    async def _make_room(self, deadline: float) -> None:
        """Stop the longest idle process, or wait for one to become idle."""
        idle = [process for process in self._processes.values() if process.idle]
        if idle:
            await asyncio.wait([self._drop(min(idle, key=lambda item: item.last_used))])
            return
        self._changed_event().clear()
        try:
            await asyncio.wait_for(
                self._changed_event().wait(), max(deadline - time.monotonic(), 0),
            )
        except asyncio.TimeoutError:
            raise _unavailable("Too many connectors are busy. Try again.") from None

    def _reconcile(self, live: Dict[Key, str]) -> None:
        for key, process in list(self._processes.items()):
            if live.get(key) != process.spec.fingerprint:
                self._replace(key, process)
        self._policy.keep(live)

    def _stop_family(self, family: str) -> None:
        for key, process in list(self._processes.items()):
            if key[0] == family:
                self._replace(key, process)

    async def _states(self) -> List[ProcessState]:
        def status(process: ConnectorProcess) -> str:
            if process.stopping:
                return "stopping"
            return "running" if process.ready.done() else "starting"

        return [
            ProcessState(*_key(item.spec), status(item), item.info.pid) for item in self._all
        ]

    async def _close(self) -> None:
        for process in self._all:
            process.info.quitting = True
        ending = [process.stop() for process in tuple(self._all)]
        if ending:
            await asyncio.wait(ending)
        pending = {task for task in self._tasks if task is not asyncio.current_task()}
        if pending:
            # Calls that were sent see their process end and say so themselves.
            await asyncio.wait(pending, timeout=self._limits.transport.exit_drain_seconds)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.wait(pending)

    # -- the test of an account ------------------------------------------------

    async def _probe(
        self, spec: LaunchSpec, full: bool, describe_only: bool,
    ) -> ProbeReport:
        info, began = ProcessInfo(), time.monotonic()
        described = listing = error = None
        seen = _Seen()
        limit = self._limits.test_timeout_seconds
        if full:
            limit += self._limits.listing_timeout_seconds
        try:
            described, listing = await asyncio.wait_for(
                self._visit(spec, info, full, seen, describe_only), limit,
            )
        except asyncio.TimeoutError:
            error = _unavailable(f"{spec.manifest.title} did not finish the test in time.")
        except ConnectorRefused as exc:
            error = ProviderError(ErrorCode.INVALID_SETTINGS, str(exc))
        except ProviderError as exc:
            error = exc
        if error is None:
            self._policy.forget(_key(spec))
        tail = stderr_tail(info, self._limits.transport, spec.secrets)
        return ProbeReport(
            error, described, listing, time.monotonic() - began, tuple(tail),
            None if seen.started is None else seen.started - began,
            seen.complete_unstated,
        )

    async def _visit(
        self, spec: LaunchSpec, info: ProcessInfo, full: bool, seen: _Seen,
        describe_only: bool,
    ) -> tuple:
        from servonaut.connectors.session import open_session  # loads ``mcp``

        try:
            supervisor = self._supervisor()
        except StoreError as exc:
            raise ProviderError(ErrorCode.INVALID_SETTINGS, str(exc)) from None
        async with in_use(spec), open_session(
            spec, spec.manifest, self._limits, info, supervisor=supervisor,
        ) as session:
            seen.started = time.monotonic()
            if describe_only:
                return session.described, None
            return session.described, await self._listing(spec, session, full, seen)

    async def _listing(
        self, spec: LaunchSpec, session: Any, full: bool, seen: _Seen,
    ) -> Optional[ServerListing]:
        capabilities = session.described.capabilities
        if "list" not in capabilities:
            return None
        if full:
            backend = ConnectorBackend(
                spec.manifest.title, lambda: spec, capabilities, self._limits,
                _OpenSession(session, seen),
            )
            return await backend.list_servers()
        page = await session.call(
            "servonaut_list_servers", {}, self._limits.call_timeout_seconds,
        )
        return read_first_page(spec, self._limits, page)


_host: Optional[ConnectorHost] = None
_host_lock = threading.Lock()


def get_host(limits: HostLimits) -> ConnectorHost:
    """The app's host, with *limits*. Making it starts nothing."""
    global _host
    with _host_lock:
        if _host is None:
            store = ConnectorStore(default_root(), limits.transport.write_timeout_seconds)
            _host = ConnectorHost(limits, store.supervisor_file)
            atexit.register(shutdown_host)
        _host.configure(limits)
        return _host


def host_if_started() -> Optional[ConnectorHost]:
    return _host


def shutdown_host(timeout: Optional[float] = None) -> None:
    """Stop all connectors, within ``shutdown_timeout_seconds`` by default."""
    global _host
    with _host_lock:
        host, _host = _host, None
    if host is not None:
        atexit.unregister(shutdown_host)
        host.shutdown(timeout)


def reconcile(live: Mapping[Key, str]) -> None:
    """:meth:`ConnectorHost.reconcile`, when there is a host."""
    if _host is not None:
        _host.reconcile(live)
