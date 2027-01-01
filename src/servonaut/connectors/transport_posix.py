"""The connector transport for Linux and macOS; see :mod:`.transport`.

The process started is the supervisor, in its own session. It runs the
connector on the same three pipes and ends what is below it when the connector
exits, when it is signalled or when the lifeline pipe closes, which the kernel
does for us if the app dies. On macOS it can miss a detached child; see
:mod:`.supervisor`.

The handling of the pipes here is also the Windows transport's.

Only answers to the app's requests, and pings, reach the session. Anything
else is counted and dropped: the host uses no notifications, and the SDK would
write their content to the log.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import time
from pathlib import Path
from typing import (
    Any, AsyncContextManager, AsyncIterator, Awaitable, List, Optional, Set, Tuple,
)

import anyio
import mcp.types as types
from mcp.shared.message import SessionMessage

from servonaut.connectors.transport import (
    ProcessInfo,
    ProcessSpec,
    TransportLimit,
    TransportLimits,
    supervisor_command,
)

_CHUNK = 65_536
_POLL_SECONDS = 0.02
# How often an idle connection looks whether its process has ended. The end of
# the output usually says so at once; this is for one that a child holds open.
_WATCH_SECONDS = 0.5


class _PerMinute:
    """Whether more than *limit* arrived within the current minute."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._start = time.monotonic()
        self._total = 0

    def exceeded_by(self, amount: int) -> bool:
        now = time.monotonic()
        if now - self._start >= 60:
            self._start, self._total = now, 0
        self._total += amount
        return self._total > self._limit


def _supervisor_command(
    spec: ProcessSpec, limits: TransportLimits, supervisor: Path, lifeline: int,
) -> Tuple[str, ...]:
    # Half the time the supervisor has before it is killed itself, so that it
    # can still end what ignores SIGTERM.
    options = {
        "v": 1, "lifeline_fd": lifeline, "grace": limits.kill_grace_seconds / 2,
        "env": sorted(spec.env),
    }
    command = supervisor_command(spec.argv[0], supervisor)
    return (*command, json.dumps(options), "--", *spec.argv)


class _Connection:
    def __init__(
        self, process: asyncio.subprocess.Process, lifeline: int,
        limits: TransportLimits, info: ProcessInfo,
    ) -> None:
        self._process = process
        self._lifeline = lifeline
        self._limits = limits
        self._info = info
        self._pending: Set[str] = set()
        self._failed = asyncio.Event()
        self._group_killed = False
        self._unsolicited = _PerMinute(limits.max_unsolicited_messages_per_minute)
        self._stderr_rate = _PerMinute(limits.max_stderr_bytes_per_minute)
        self._to_session, self.read_stream = anyio.create_memory_object_stream(0)
        self.write_stream, self._from_session = anyio.create_memory_object_stream(0)
        self._tasks: List["asyncio.Task[None]"] = []

    @classmethod
    async def create(
        cls, spec: ProcessSpec, limits: TransportLimits, info: ProcessInfo,
        supervisor: Path,
    ) -> "_Connection":
        # Only the app holds the write end; it closes when the app is gone.
        read_end, write_end = os.pipe()
        try:
            process = await asyncio.create_subprocess_exec(
                *_supervisor_command(spec, limits, supervisor, read_end),
                env=dict(spec.env), cwd=spec.cwd, start_new_session=True,
                close_fds=True, pass_fds=(read_end,),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except BaseException:
            os.close(write_end)
            raise
        finally:
            os.close(read_end)
        info.pid = process.pid
        return cls(process, write_end, limits, info)

    def start(self) -> None:
        self._tasks = [
            asyncio.create_task(job()) for job in
            (self._read_stdout, self._read_stderr, self._write_stdin, self._watch)
        ]

    # -- what arrives --------------------------------------------------

    def _fail(self, code: str) -> None:
        if self._info.failure is None:
            self._info.failure = TransportLimit(code)
        self._failed.set()

    async def _read_stdout(self) -> None:
        assert self._process.stdout is not None
        buffer = bytearray()
        # The watcher closes the session's stream, after it has seen to the
        # process.
        try:
            while not self._failed.is_set():
                chunk = await self._process.stdout.read(_CHUNK)
                if not chunk:
                    return
                await self._take_lines(buffer, chunk)
                # A read of buffered data does not yield by itself.
                await asyncio.sleep(0)
        except (anyio.ClosedResourceError, anyio.BrokenResourceError):
            return  # the session is gone

    async def _take_lines(self, buffer: bytearray, chunk: bytes) -> None:
        """Handle each complete line of *buffer* with *chunk* added to it."""
        searched = len(buffer)
        buffer += chunk
        while not self._failed.is_set():
            end = buffer.find(b"\n", searched)
            if end < 0:
                break
            line = bytes(buffer[:end])
            del buffer[:end + 1]
            searched = 0
            await self._receive(line)
        if len(buffer) > self._limits.max_message_bytes:
            self._fail("message_too_large")

    async def _receive(self, line: bytes) -> None:
        if len(line) > self._limits.max_message_bytes:
            self._fail("message_too_large")
            return
        try:
            message = types.JSONRPCMessage.model_validate_json(line)
        except ValueError:  # not JSON, not UTF-8 or not a JSON-RPC message
            self._info.junk_lines += 1
            if self._info.junk_lines > self._limits.max_junk_lines:
                self._fail("too_much_junk")
            return
        root = message.root
        if isinstance(root, (types.JSONRPCResponse, types.JSONRPCError)):
            wanted = str(root.id) in self._pending
            self._pending.discard(str(root.id))
        else:
            wanted = False
        if not wanted:
            self._info.messages += 1
            if self._unsolicited.exceeded_by(1):
                self._fail("too_many_messages")
                return
            if not (isinstance(root, types.JSONRPCRequest) and root.method == "ping"):
                return
        await self._to_session.send(SessionMessage(message))

    async def _read_stderr(self) -> None:
        assert self._process.stderr is not None
        keep = self._limits.stderr_keep_bytes
        while chunk := await self._process.stderr.read(_CHUNK):
            self._info.stderr_bytes += len(chunk)
            ring = self._info.stderr
            ring += chunk
            del ring[:max(len(ring) - keep, 0)]
            if self._stderr_rate.exceeded_by(len(chunk)):
                self._fail("too_much_stderr")
                return
            await asyncio.sleep(0)

    # -- what is sent ----------------------------------------------------

    async def _write_stdin(self) -> None:
        stdin = self._process.stdin
        assert stdin is not None
        try:
            async for item in self._from_session:
                root = item.message.root
                if isinstance(root, types.JSONRPCRequest):
                    self._pending.add(str(root.id))
                text = item.message.model_dump_json(by_alias=True, exclude_none=True)
                stdin.write(text.encode("utf-8") + b"\n")
                await asyncio.wait_for(stdin.drain(), self._limits.write_timeout_seconds)
        except asyncio.TimeoutError:
            self._fail("write_timeout")
        except ConnectionError:
            self._fail("input_closed")
        finally:
            # So that a later send fails at once instead of waiting.
            self._from_session.close()

    # -- ending ------------------------------------------------------------

    async def _exited(self, timeout: float) -> bool:
        # Not ``process.wait()``: it also waits for the pipes to close, which
        # a child of the connector can hold open.
        deadline = time.monotonic() + timeout
        while self._process.returncode is None and time.monotonic() < deadline:
            await asyncio.sleep(_POLL_SECONDS)
        return self._process.returncode is not None

    def _kill_group(self) -> None:
        """Kill what is left in the supervisor's group, once.

        Only called while the supervisor runs or right after its end was seen:
        later its number may belong to another process group of the user. It is
        needed after that end too: a killed supervisor leaves the connector in
        the group, and while the group has a member its number is not reused.
        """
        if self._group_killed:
            return
        self._group_killed = True
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(self._process.pid, signal.SIGKILL)

    async def _terminate(self) -> None:
        """Have the supervisor end everything; kill its group if it can't."""
        if self._process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                self._process.send_signal(signal.SIGTERM)
            if not await self._exited(self._limits.kill_grace_seconds):
                self._kill_group()
                await self._exited(self._limits.kill_grace_seconds)

    async def _wait_for_end(self, *others: "asyncio.Task[None]") -> None:
        """Until a limit broke, the process ended or one of *others* is done."""
        failed = asyncio.ensure_future(self._failed.wait())
        waited = (failed, *others)
        try:
            while self._process.returncode is None and not any(t.done() for t in waited):
                await asyncio.wait(
                    waited, timeout=_WATCH_SECONDS, return_when=asyncio.FIRST_COMPLETED,
                )
        finally:
            failed.cancel()

    async def _watch(self) -> None:
        """End what is left and close the session, when the connection ends."""
        reader = self._tasks[0]
        drain = self._limits.exit_drain_seconds
        await self._wait_for_end(reader)
        if not self._failed.is_set() and not await self._exited(drain):
            self._to_session.close()  # the output ended, the process did not
            await self._wait_for_end()
        if self._failed.is_set():
            await self._terminate()
        self._kill_group()  # what a killed supervisor left behind
        if not self._failed.is_set():
            await asyncio.wait([reader], timeout=drain)
        reader.cancel()
        self._to_session.close()
        # From here on the process id may be another program's.
        self._info.returncode = self._process.returncode
        if self._info.on_end is not None:
            self._info.on_end()

    async def stop(self) -> None:
        self._tasks[-1].cancel()
        self.read_stream.close()
        self.write_stream.close()
        stdin = self._process.stdin
        assert stdin is not None
        stdin.close()
        if not self._failed.is_set():
            limits = self._limits
            await self._exited(
                limits.quit_grace_seconds if self._info.quitting else limits.stop_grace_seconds
            )
        await self._terminate()
        self._kill_group()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._to_session.close()
        self._from_session.close()
        self._release()
        self._info.returncode = self._process.returncode
        # Pipes that something outside our reach still holds are dropped, so
        # that they don't stay open for the life of the app.
        transport = getattr(self._process, "_transport", None)
        if transport is not None:
            transport.close()

    def _release(self) -> None:
        """Give up what ties the processes to the app, once they are ended."""
        os.close(self._lifeline)


async def _complete(work: Awaitable[Any]) -> None:
    """Run *work* to its end even when the caller is cancelled meanwhile."""
    task = asyncio.ensure_future(work)
    cancelled = False
    with anyio.CancelScope(shield=True):
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                cancelled = True
    task.result()
    if cancelled:
        raise asyncio.CancelledError


async def _discard(starting: "asyncio.Task[_Connection]") -> None:
    try:
        connection = await starting
    except OSError:
        return
    connection.start()
    await connection.stop()


async def _start(creating: Awaitable[_Connection]) -> _Connection:
    # Cancelling a half-made subprocess would kill the supervisor before it
    # could end the connector, so creation is always finished first.
    starting = asyncio.ensure_future(creating)
    try:
        return await asyncio.shield(starting)
    except asyncio.CancelledError:
        await _complete(_discard(starting))
        raise


@contextlib.asynccontextmanager
async def serve(creating: Awaitable[_Connection]) -> AsyncIterator[Tuple[Any, Any]]:
    """The session's streams of the connection *creating* makes."""
    connection = await _start(creating)
    connection.start()
    try:
        yield connection.read_stream, connection.write_stream
    finally:
        await _complete(connection.stop())


def open_posix(
    spec: ProcessSpec, limits: TransportLimits, info: ProcessInfo, supervisor: Path,
) -> AsyncContextManager[Tuple[Any, Any]]:
    return serve(_Connection.create(spec, limits, info, supervisor))
