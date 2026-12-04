"""Streams one archive from a source server to a destination server.

Two local ssh processes are joined through this computer: the source writes
a tar stream, the bytes are counted and passed on, and the destination reads
them. Nothing is written to a local file, and neither server ever gets the
other server's credentials. The destination only gets end-of-file after the
source exited cleanly, so a cut archive can not look complete.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, List, Optional, Tuple

from servonaut.services import relay_commands, remote_file_ops, transfer_commands
from servonaut.services.ssh_host_keys import SSH_FAILURE_EXIT_CODE
from servonaut.utils.demo_display import connection_instance

RELAY_CHUNK_BYTES = 65536
STDERR_KEEP_BYTES = 65536
# How long to wait for killed processes and their stderr after a relay ended.
REAP_TIMEOUT_SECONDS = 10.0
# Named in the timeout message; repeated here to avoid an import cycle with
# transfer_queue.
TRANSFER_TIMEOUT_SETTING = "mcp.transfer_timeout_seconds"

# Stands in for "no limit" when a connection insists on a number: a configured
# transfer timeout of None means the commit may take as long as the merge needs.
COMMIT_NO_LIMIT_SECONDS = 7 * 24 * 3600.0

_PIPE_ERRORS = (BrokenPipeError, ConnectionResetError)


@dataclass
class RelayResult:
    """How both ends of a relay finished."""

    source_returncode: int
    destination_returncode: int
    source_stderr: str
    destination_stderr: str
    failed_leg: Optional[str]  # 'source' | 'destination' | None
    timed_out: bool = False


async def _collect_stderr(stream: Any) -> bytes:
    """Read a stream to its end, keeping only the last STDERR_KEEP_BYTES."""
    kept = b""
    while True:
        chunk = await stream.read(RELAY_CHUNK_BYTES)
        if not chunk:
            return kept
        kept = (kept + chunk)[-STDERR_KEEP_BYTES:]


def _kill(proc: Any) -> None:
    if proc is None or proc.returncode is not None:
        return
    try:
        proc.kill()
    except ProcessLookupError:
        pass  # exited between the check and the kill


def _code(proc: Any) -> int:
    return proc.returncode if proc.returncode is not None else 1


class SubprocessRelayRunner:
    """Runs a source and a destination ssh command joined through this computer."""

    def __init__(
        self,
        timeout: Optional[float] = None,
        *,
        spawn: Callable[..., Awaitable[Any]] = asyncio.create_subprocess_exec,
    ) -> None:
        self._timeout = timeout
        self._spawn = spawn
        self._source: Any = None
        self._destination: Any = None
        self._terminate_requested = False
        self._bytes_relayed = 0

    @property
    def bytes_relayed(self) -> int:
        return self._bytes_relayed

    async def run(self, source_command: List[str], destination_command: List[str]) -> RelayResult:
        from servonaut.utils.ssh_utils import SshLog

        source_log, destination_log = SshLog(), SshLog()
        tasks: List[Any] = []
        try:
            self._source = await self._start(
                source_log, source_command, asyncio.subprocess.DEVNULL, asyncio.subprocess.PIPE,
            )
            self._destination = await self._start(
                destination_log, destination_command, asyncio.subprocess.PIPE,
                asyncio.subprocess.DEVNULL,
            )
            if self._terminate_requested:
                self.terminate()  # asked to stop while the processes were starting
            source_err = asyncio.ensure_future(_collect_stderr(self._source.stderr))
            destination_err = asyncio.ensure_future(_collect_stderr(self._destination.stderr))
            tasks += [source_err, destination_err]
            try:
                failed_leg = await asyncio.wait_for(self._relay(), timeout=self._timeout)
            except asyncio.TimeoutError:
                return await self._timed_out()
            except asyncio.CancelledError:
                self.terminate()
                raise
            await self._reap()
            return RelayResult(
                source_returncode=_code(self._source),
                destination_returncode=_code(self._destination),
                source_stderr=self._text(source_log, await self._bounded(source_err)),
                destination_stderr=self._text(destination_log, await self._bounded(destination_err)),
                failed_leg=failed_leg,
            )
        finally:
            for task in tasks:
                task.cancel()
            _kill(self._source)
            _kill(self._destination)
            source_log.close()
            destination_log.close()

    async def _start(self, log: Any, command: List[str], stdin: Any, stdout: Any) -> Any:
        from servonaut.utils.ssh_utils import background_process_kwargs, track_background_process

        proc = await self._spawn(
            *log.command(command),
            stdin=stdin, stdout=stdout, stderr=asyncio.subprocess.PIPE,
            env=log.environment(), **background_process_kwargs(),
        )
        track_background_process(proc)
        return proc

    @staticmethod
    def _text(log: Any, err: bytes) -> str:
        from servonaut.utils.ssh_utils import with_diagnostics

        merged = with_diagnostics(log.read(), err)
        if isinstance(merged, bytes):
            return merged.decode(errors="replace")
        return str(merged or "")

    async def _drain_source(self) -> None:
        """Read the source's unread output to its end.

        A killed process whose stdout still holds data is never reported as
        exited until that data is read, so the wait below would hang.
        """
        stdout = self._source.stdout
        while stdout is not None and await stdout.read(RELAY_CHUNK_BYTES):
            pass

    async def _reap(self) -> None:
        """Wait for both processes to be gone, without ever waiting forever."""
        try:
            await asyncio.wait_for(
                asyncio.gather(
                    self._drain_source(), self._source.wait(), self._destination.wait(),
                ),
                timeout=REAP_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError:
            self.terminate()

    @staticmethod
    async def _bounded(stderr_task: Any) -> bytes:
        """The collected stderr, or nothing when its stream never ends."""
        try:
            return await asyncio.wait_for(asyncio.shield(stderr_task), REAP_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            return b""

    async def _timed_out(self) -> RelayResult:
        self.terminate()
        await self._reap()
        return RelayResult(
            source_returncode=1,
            destination_returncode=1,
            source_stderr="",
            destination_stderr=(
                f"Transfer timed out after {self._timeout}s "
                f"(raise {TRANSFER_TIMEOUT_SETTING} for large files)"
            ),
            failed_leg="destination",
            timed_out=True,
        )

    async def _relay(self) -> Optional[str]:
        """Move the stream across and name the leg that failed, if any."""
        pump = asyncio.ensure_future(self._pump())
        destination_exit = asyncio.ensure_future(self._destination.wait())
        try:
            await asyncio.wait({pump, destination_exit}, return_when=asyncio.FIRST_COMPLETED)
            if not pump.done():  # the destination quit before the stream ended
                _kill(self._source)
                return "destination"
            failed_leg = pump.result()
            if failed_leg == "destination":
                _kill(self._source)
            elif failed_leg == "source":
                _kill(self._destination)
            else:
                await destination_exit
                if _code(self._destination) != 0:
                    return "destination"
            return failed_leg
        finally:
            pump.cancel()
            destination_exit.cancel()

    async def _pump(self) -> Optional[str]:
        stdin = self._destination.stdin
        try:
            while True:
                chunk = await self._source.stdout.read(RELAY_CHUNK_BYTES)
                if not chunk:
                    break
                stdin.write(chunk)
                await stdin.drain()
                self._bytes_relayed += len(chunk)
            await self._source.wait()
            if _code(self._source) != 0:
                return "source"  # never give the destination a cut archive's end-of-file
            stdin.close()
        except _PIPE_ERRORS:
            return "destination"
        return None

    def terminate(self) -> None:
        self._terminate_requested = True
        _kill(self._source)
        _kill(self._destination)


# -- running one queue item ----------------------------------------------------

NO_CONNECTION_TEXT = "no connection to the server"
UNVERIFIED_TEXT = "the copy could not be verified"
FILE_CHANGED_TEXT = (
    "a file changed while it was being copied; try again when it is not being written"
)
ORIGINAL_KEPT = "Copied, but the original could not be removed"


class _ServerJob:
    """Shared steps of an item that works on its destination server."""

    def __init__(self, queue: Any, item: Any) -> None:
        self.queue, self.item, self.app = queue, item, queue._app
        self.partial = relay_commands.partial_name()
        self.dst_conn: Any = None
        self.dst: Any = None  # the destination's TransferOptions

    @property
    def destination_name(self) -> str:
        return self.item.server_name

    def _fail(self, server: str, text: str, details: str, leftover: bool = False) -> None:
        line = transfer_commands.last_error_line(text)
        self._fail_with(f"{server}: {line}", details or text, leftover)

    def _fail_with(self, line: str, details: str, leftover: bool = False) -> None:
        """Fail the item; *leftover* adds that the hidden partial folder may remain."""
        if leftover:
            details = f"{details}\n{self._leftover_text()}"
        self.queue._fail(self.item, line, details)

    def _leftover_text(self) -> str:
        return (
            f"A hidden folder {self.partial} may remain in {self.item.destination_dir} "
            f"on {self.destination_name} and can be deleted."
        )

    async def _resolve(self, instance: dict, server: str) -> Any:
        """The server's own connection options; None (item failed) when they can not be built."""
        real = connection_instance(self.app, instance) or instance
        try:
            return await transfer_commands.resolved_transfer_options(self.app, real)
        except Exception as exc:  # noqa: BLE001 - named to the user, never leaked
            text = transfer_commands.describe_exception(self.app, None, exc)
            self._fail(server, text, str(exc))
            return None

    async def _leg(self, conn: Any, options: dict, remote_command: str) -> List[str]:
        """The ssh argv for one server, joined to that server's open connection."""
        ensure = getattr(conn, "ensure_master", None)
        if callable(ensure):
            await ensure()
        shared = getattr(conn, "shared_command_options", None)
        return transfer_commands.relay_leg_command(
            self.app, options, remote_command, shared() if callable(shared) else (),
        )

    async def _run_on_destination(
        self, command: str, timeout: Optional[float] = None,
    ) -> Optional[str]:
        """Run a remote command on the destination; the error text, or None."""
        if timeout is None:
            _stdout, error = await self.dst_conn.run(command)
        else:
            _stdout, error = await self.dst_conn.run(command, timeout=timeout)
        return str(error) if error else None

    async def _discard(self) -> bool:
        """Remove the partial folder; False when that failed. Survives a cancel."""
        command = relay_commands.discard_command(self.item.destination_dir, self.partial)
        try:
            return not await asyncio.shield(self._run_on_destination(command))
        except Exception:  # noqa: BLE001 - a failed clean-up is reported, not raised
            return False

    async def _cancelled(self) -> None:
        cleaned = await self._discard()
        item = self.item
        if cleaned:
            item.error_details = (
                f"Cancelled while copying. Nothing was put in place on {self.destination_name}."
            )
        else:
            item.error_details = (
                f"Cancelled while copying. A hidden folder {self.partial} may remain in "
                f"{item.destination_dir} on {self.destination_name}."
            )

    async def _commit(self) -> bool:
        """Move the finished entry into place; False (item failed) when that went wrong."""
        item = self.item
        item.state = "finishing"
        item.speed_bps = 0.0
        self.queue._notify()
        # A merge copies the data again on the server, so it gets the transfer
        # allowance, not the short listing one. With none configured it has no
        # limit, as an scp transfer has (a None timeout would mean the listing one).
        timeout = self.queue._transfer_timeout() or COMMIT_NO_LIMIT_SECONDS
        error = await self._run_on_destination(
            relay_commands.commit_command(item.destination_dir, self.partial, item.name),
            timeout,
        )
        if error is None:
            return True
        cleaned = await self._discard()
        self._fail(self.destination_name, error, error, leftover=not cleaned)
        return False

    def _done(self) -> None:
        item = self.item
        if item.total_bytes is not None:
            item.bytes_done = item.total_bytes
        item.state = "done"
        item.speed_bps = 0.0

    async def _measure(self, conn: Any) -> None:
        item = self.item
        if item.total_bytes is None or item.is_dir:
            item.total_bytes = await remote_file_ops.current_size(conn, item.source, item.is_dir)


class RelayJob(_ServerJob):
    """A copy or move from one fleet entry to another, streamed through this computer."""

    def __init__(self, queue: Any, item: Any) -> None:
        super().__init__(queue, item)
        self.src_conn: Any = None
        self.src: Any = None

    @property
    def source_name(self) -> str:
        return self.item.source_server_name

    async def run(self) -> None:
        item, queue = self.item, self.queue
        self.dst_conn = await queue._connection(queue._key(item), item.instance)
        source_key = item.source_server_key or str(item.source_instance.get("id", ""))
        self.src_conn = await queue._connection(source_key, item.source_instance)
        for conn, name in ((self.src_conn, self.source_name), (self.dst_conn, self.destination_name)):
            if conn is None:
                self._fail(name, NO_CONNECTION_TEXT, NO_CONNECTION_TEXT)
                return
        await self._measure(self.src_conn)
        queue._notify()
        self.src = await self._resolve(item.source_instance, self.source_name)
        self.dst = self.src and await self._resolve(item.instance, self.destination_name)
        if not self.dst or item.state == "cancelled":
            return
        await self._copy_and_commit()

    async def _argvs(self) -> Tuple[List[str], List[str]]:
        item = self.item
        source = await self._leg(
            self.src_conn, self.src.options, relay_commands.pack_command(item.source),
        )
        destination = await self._leg(
            self.dst_conn, self.dst.options,
            relay_commands.receive_command(item.destination_dir, self.partial),
        )
        return source, destination

    async def _copy_and_commit(self) -> None:
        item, queue = self.item, self.queue
        try:
            if not await self._preflight():
                return
            source_argv, destination_argv = await self._argvs()
            runner = queue._relay_runner_factory()
            queue._runners[item.id] = runner
            queue.track_progress(item, lambda: self._relayed(runner))
            result = await runner.run(source_argv, destination_argv)
            if item.state == "cancelled":
                await self._cancelled()
            elif result.failed_leg:
                await self._leg_failed(result)
            elif await self._verified_and_committed():
                await self._finish_move()
        except asyncio.CancelledError:
            await self._discard()
            raise

    async def _verified_and_committed(self) -> bool:
        """Probe, count (moves) and commit; False when the item ended instead.

        A cancel that arrives while a check runs ends the item as cancelled:
        nothing is committed and nothing is deleted.
        """
        item = self.item
        steps = [self._is_separate_storage]
        if item.delete_source_after and item.is_dir:
            steps.append(self._counts_match)
        for step in steps:
            ok = await step()
            if item.state == "cancelled":
                await self._cancelled()  # discards the partial folder
                return False
            if not ok:
                return False
        return await self._commit()

    async def _preflight(self) -> bool:
        """Before anything is streamed: is the target folder in or beside the source?

        A marker folder (the partial folder itself) is made on the target and
        looked for from the source. Two fleet entries on one disk would
        otherwise stream a folder into itself, and a move would then delete
        the source together with the copy.
        """
        item = self.item
        try:
            error = await self._run_on_destination(
                relay_commands.preflight_mark_command(item.destination_dir, self.partial),
            )
        except Exception as exc:  # noqa: BLE001 - reported, nothing was streamed
            error = str(exc) or type(exc).__name__
        if error:
            self._fail(self.destination_name, error, error)
            return False
        refusal = await self._probe_refusal()
        unmarked = await self._remove_marker()
        if item.state == "cancelled":
            await self._cancelled()
            return False
        if refusal is not None:
            self._refuse(refusal, leftover=unmarked is not None)
        elif unmarked is not None:
            self._fail(self.destination_name, unmarked, unmarked, leftover=True)
        return refusal is None and unmarked is None

    async def _remove_marker(self) -> Optional[str]:
        """Remove the pre-flight marker; the error text when that failed."""
        command = relay_commands.preflight_unmark_command(self.item.destination_dir, self.partial)
        try:
            return await asyncio.shield(self._run_on_destination(command))
        except Exception as exc:  # noqa: BLE001 - a failed clean-up is reported
            return str(exc) or type(exc).__name__

    async def _probe_refusal(self) -> Optional[Tuple[Optional[str], str, str]]:
        """Why the source's view of the partial folder refuses the item; None when clear.

        Anything but exactly 'absent' refuses: errors, time-outs and odd output
        never let a copy go on. The tuple is (server or None, text, details).
        """
        item = self.item
        probe = relay_commands.same_folder_probe_command(item.source, self.partial, item.is_dir)
        # A folder probe walks the whole source tree, which can outlast the
        # default command limit on a large tree; it gets the transfer's limit.
        timeout = self.queue._transfer_timeout() or COMMIT_NO_LIMIT_SECONDS
        try:
            stdout, error = await self.src_conn.run(probe, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - reported, never committed
            stdout, error = "", str(exc) or type(exc).__name__
        if error:
            return self.source_name, str(error), str(error)
        answer = str(stdout).strip()
        if answer == relay_commands.PROBE_ABSENT:
            return None
        text = {
            relay_commands.PROBE_EXISTS: relay_commands.SAME_FOLDER_TEXT,
            relay_commands.PROBE_INSIDE: relay_commands.INSIDE_SOURCE_TEXT,
        }.get(answer)
        if text is None:
            unclear = relay_commands.PROBE_UNCLEAR_TEXT
            return self.source_name, unclear, unclear
        return None, text, text

    def _refuse(self, refusal: Tuple[Optional[str], str, str], leftover: bool) -> None:
        server, text, details = refusal
        if server:
            self._fail(server, text, details, leftover)
        else:
            self._fail_with(text, details, leftover)

    async def _is_separate_storage(self) -> bool:
        """False (item failed, partial folder removed) when source and target share storage.

        The second look, after the stream: the partial folder just written on
        the target must not be visible beside or inside the source;
        committing would replace the entry with itself and a move would
        delete the only copy.
        """
        refusal = await self._probe_refusal()
        if refusal is None:
            return True
        if self.item.state == "cancelled":
            return False  # the caller ends the item as cancelled
        cleaned = await self._discard()
        self._refuse(refusal, leftover=not cleaned)
        return False

    async def _counts_match(self) -> bool:
        """Before a move deletes a folder: as many entries arrived as the source holds.

        tar can exit 0 after skipping a socket or other special file; the
        exit codes alone would then lose it. A count that fails refuses too.
        """
        item = self.item
        staged = relay_commands.staged_path(item.destination_dir, self.partial, item.name)
        failure = None
        timeout = self.queue._transfer_timeout() or COMMIT_NO_LIMIT_SECONDS
        try:
            source_out, source_err = await self.src_conn.run(
                relay_commands.count_command(item.source), timeout=timeout,
            )
            staged_out, staged_err = await self.dst_conn.run(
                relay_commands.count_command(staged), timeout=timeout,
            )
            if source_err:
                failure = (self.source_name, str(source_err))
            elif staged_err:
                failure = (self.destination_name, str(staged_err))
            else:
                arrived, held = int(str(staged_out).strip()), int(str(source_out).strip())
        except ValueError:
            failure = (self.source_name, relay_commands.COUNT_FAILED_TEXT)
        except Exception as exc:  # noqa: BLE001 - reported, never deleted
            failure = (self.source_name, str(exc) or type(exc).__name__)
        if failure is None and arrived == held:
            return True
        if item.state == "cancelled":
            return False  # the caller ends the item as cancelled
        cleaned = await self._discard()
        if failure is not None:
            self._fail(failure[0], failure[1], failure[1], leftover=not cleaned)
        else:
            text = (
                f"Only {arrived} of {held} entries arrived (a socket or other special file "
                f"cannot be copied); the originals are kept"
            )
            self._fail_with(text, text, leftover=not cleaned)
        return False

    @staticmethod
    async def _relayed(runner: Any) -> int:
        return runner.bytes_relayed

    async def _leg_failed(self, result: RelayResult) -> None:
        leftover = not await self._discard()
        if result.failed_leg == "source":
            name, options = self.source_name, self.src
            code, stderr = result.source_returncode, result.source_stderr
        else:
            name, options = self.destination_name, self.dst
            code, stderr = result.destination_returncode, result.destination_stderr
        missing = relay_commands.missing_tool_text(code)
        if missing:
            self._fail(name, missing, stderr, leftover)
            return
        if result.failed_leg == "source" and relay_commands.FILE_CHANGED_MARKER in stderr:
            self._fail(name, FILE_CHANGED_TEXT, stderr, leftover)
            return
        text = transfer_commands.describe_failure(
            self.app, options, code, "", stderr, exit_codes=(SSH_FAILURE_EXIT_CODE,),
        )
        self._fail(name, text, stderr, leftover)

    async def _finish_move(self) -> None:
        if self.item.delete_source_after and not await self._remove_source():
            return
        self._done()

    async def _remove_source(self) -> bool:
        """Delete the source once the copy checks out; False (item failed) when not."""
        item = self.item
        if not item.is_dir and not await self._sizes_match():
            self.queue._fail(item, f"{ORIGINAL_KEPT}: {UNVERIFIED_TEXT}", UNVERIFIED_TEXT)
            return False
        try:
            await remote_file_ops.delete(self.src_conn, [item.source], self.queue._delete_timeout())
        except remote_file_ops.RemoteDeleteTimeout:
            item.note = "removing original"  # the server carries on: the copy itself is done
        except (remote_file_ops.RemoteOpError, OSError, ValueError) as exc:
            reason = f"{self.source_name}: {str(exc) or type(exc).__name__}"
            self.queue._fail(item, f"{ORIGINAL_KEPT}: {reason}", reason)
            return False
        return True

    async def _sizes_match(self) -> bool:
        item = self.item
        copied = await remote_file_ops.current_size(self.dst_conn, item.destination_path, False)
        original = await remote_file_ops.current_size(self.src_conn, item.source, False)
        return copied is not None and original is not None and copied == original


class InPlaceJob(_ServerJob):
    """A copy or move inside one fleet entry: the server does it, nothing is relayed."""

    async def run(self) -> None:
        item, queue = self.item, self.queue
        self.dst_conn = await queue._connection(queue._key(item), item.instance)
        if self.dst_conn is None:
            self._fail(self.destination_name, NO_CONNECTION_TEXT, NO_CONNECTION_TEXT)
            return
        if not item.delete_source_after:
            await self._measure(self.dst_conn)
        self.dst = await self._resolve(item.instance, self.destination_name)
        if self.dst is None or item.state == "cancelled":
            return
        if item.delete_source_after:
            await self._move()
        else:
            await self._copy()

    async def _execute(self, remote_command: str) -> Tuple[int, str]:
        """Run *remote_command* on the server with the queue's runner: (exit code, stderr)."""
        item, queue = self.item, self.queue
        argv = await self._leg(self.dst_conn, self.dst.options, remote_command)
        runner = queue._runner_factory()
        queue._runners[item.id] = runner
        code, _stdout, stderr = await runner.run(argv)
        return code, stderr

    def _failed(self, code: int, stderr: str, leftover: bool = False) -> None:
        text = transfer_commands.describe_failure(
            self.app, self.dst, code, "", stderr, exit_codes=(SSH_FAILURE_EXIT_CODE,),
        )
        self._fail(self.destination_name, text, stderr, leftover)

    async def _copy(self) -> None:
        item, queue = self.item, self.queue
        item.staging_path = relay_commands.staged_path(item.destination_dir, self.partial, item.name)
        queue.track_progress(
            item, lambda: remote_file_ops.current_size(self.dst_conn, item.staging_path, item.is_dir),
        )
        try:
            code, stderr = await self._execute(
                relay_commands.stage_copy_command(item.source, item.destination_dir, self.partial),
            )
            if item.state == "cancelled":
                await self._cancelled()
            elif code != 0:
                cleaned = await self._discard()
                self._failed(code, stderr, leftover=not cleaned)
            elif await self._commit():
                self._done()
        except asyncio.CancelledError:
            await self._discard()
            raise

    async def _move(self) -> None:
        item = self.item
        code, stderr = await self._execute(
            relay_commands.move_in_place_command(item.source, item.destination_dir),
        )
        if item.state == "cancelled":
            item.error_details = (
                f"Cancelled while moving. The move may be partly done on {self.destination_name}."
            )
        elif code != 0:
            self._failed(code, stderr)
        else:
            self._done()
