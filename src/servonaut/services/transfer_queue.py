"""The app-level queue of file transfers.

Transfers run in app workers, so they keep going when the user leaves the
Files screen. Progress never comes from scp's own output: while an item runs,
the size of its destination is read about once a second (through the shared
SSH connection for a remote destination, with ``os.stat`` for a local one).
Success or failure comes only from scp's exit code.
"""
from __future__ import annotations

import asyncio
import logging
import os
import posixpath
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from servonaut.utils.demo_display import connection_instance, display_text
from servonaut.services import local_files, remote_file_ops, transfer_commands
from servonaut.services.transfer_conflicts import ConflictAnswer
from servonaut.services.transfer_relay import InPlaceJob, RelayJob, SubprocessRelayRunner
from servonaut.utils.markup import single_line_text
from servonaut.utils.scp_client import remote_path_value

logger = logging.getLogger(__name__)

WORKER_GROUP = "transfers"
_ACTIVE = ("queued", "running", "finishing")
# Named in the timeout message so the user knows which setting to raise.
TRANSFER_TIMEOUT_SETTING = "mcp.transfer_timeout_seconds"
SPEED_SMOOTHING = 0.5
STILL_REMOVING = "the server is still removing the original"


@dataclass
class TransferRequest:
    """What the caller wants copied: one source into a destination folder."""

    # 'upload' | 'download' | 'relay' | 'in_place'. For the last two, instance
    # and server_name are the DESTINATION server.
    direction: str
    instance: dict
    server_name: str
    source: str
    destination_dir: str
    name: str
    is_dir: bool = False
    size: Optional[int] = None
    delete_source_after: bool = False
    source_instance: Optional[dict] = None
    source_server_name: str = ''


@dataclass
class TransferItem:
    id: str
    direction: str
    instance: dict
    server_name: str
    source: str
    destination_dir: str
    name: str
    is_dir: bool
    total_bytes: Optional[int] = None
    # queued | running | finishing | done | failed | cancelled.
    # "finishing": scp exited 0 and the copy is being verified (and, for a
    # move, the original removed); it can no longer be cancelled.
    state: str = "queued"
    bytes_done: int = 0
    speed_bps: float = 0.0
    error: str = ""
    error_details: str = ""
    delete_source_after: bool = False
    # The real server id, fixed at enqueue: demo mode redacts the row's own id in place.
    server_key: str = ""
    note: str = ""
    source_instance: Optional[dict] = None
    source_server_name: str = ""
    source_server_key: str = ""
    # An on-server copy builds in a hidden folder first; this is the entry inside it.
    staging_path: str = ""

    @property
    def destination_path(self) -> str:
        if self.direction != "download":
            return posixpath.join(self.destination_dir.rstrip("/") or "/", self.name)
        return os.path.join(self.destination_dir, self.name)

    @property
    def percent(self) -> Optional[int]:
        if not self.total_bytes:
            return 100 if self.state == "done" else None
        return min(100, int(self.bytes_done * 100 / self.total_bytes))


@dataclass(frozen=True)
class TransferSummary:
    running: int
    queued: int
    done: int
    failed: int
    percent: Optional[int]
    direction: Optional[str]  # 'upload' | 'download' | 'relay' | 'in_place' | 'mixed' | None
    cancelled: int = 0
    paused: bool = False  # Pause all holds the queued rows; running ones finish


class SubprocessScpRunner:
    """Runs one scp command as a child process that can be ended from outside."""

    def __init__(self, timeout: Optional[float] = None) -> None:
        self._timeout = timeout
        self._proc: Any = None
        self._terminate_requested = False

    async def run(self, command: List[str]) -> Tuple[int, str, str]:
        from servonaut.utils.ssh_utils import (
            SshLog, background_process_kwargs, track_background_process, with_diagnostics,
        )

        log = SshLog()
        try:
            self._proc = proc = await asyncio.create_subprocess_exec(
                *log.command(command),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=log.environment(),
                **background_process_kwargs(),
            )
            track_background_process(proc)
            if self._terminate_requested:
                self.terminate()  # asked to stop while the process was being started
            try:
                out, err = await asyncio.wait_for(proc.communicate(), timeout=self._timeout)
            except asyncio.TimeoutError:
                self.terminate()
                await proc.wait()
                return 1, "", (
                    f"Transfer timed out after {self._timeout}s "
                    f"(raise {TRANSFER_TIMEOUT_SETTING} for large files)"
                )
            except asyncio.CancelledError:
                self.terminate()
                raise
            err = with_diagnostics(log.read(), err)
            return (
                proc.returncode if proc.returncode is not None else 1,
                (out or b"").decode(errors="replace"),
                (err or b"").decode(errors="replace") if isinstance(err, bytes) else str(err or ""),
            )
        finally:
            log.close()

    def terminate(self) -> None:
        self._terminate_requested = True
        proc = self._proc
        if proc is None or proc.returncode is not None:
            return
        try:
            proc.kill()
        except ProcessLookupError:
            pass  # exited between the check and the kill


class _RunState:
    """What the failure text of a scp item needs from its run."""

    def __init__(self) -> None:
        self.resolved: Any = None


class _Progress:
    """Smoothed speed from successive destination sizes."""

    def __init__(self, started: float, size: int = 0) -> None:
        self.last_time = started
        self.last_size = size


class TransferManager:
    """Queue, run and report file transfers for the whole app."""

    def __init__(
        self, app: Any, *, clock: Callable[[], float] = time.monotonic,
        runner_factory: Optional[Callable[[], Any]] = None,
        relay_runner_factory: Optional[Callable[[], Any]] = None,
    ) -> None:
        self._app = app
        self._clock = clock
        self._runner_factory = runner_factory or self._default_runner
        self._relay_runner_factory = relay_runner_factory or self._default_relay_runner
        self._items: List[TransferItem] = []
        self._counter = 0
        self._paused = False
        self._closed = False
        self._subscribers: List[Callable[[], None]] = []
        self._runners: Dict[str, Any] = {}
        self._tasks: Dict[str, Any] = {}
        self._workers: Dict[str, Any] = {}
        # Servers this manager holds a pool reference for, and how many
        # unfinished items use each.
        self._held: Dict[str, Any] = {}
        self._connection_locks: Dict[str, asyncio.Lock] = {}
        self._active_per_server: Dict[str, int] = {}
        self.remembered_conflict_answer: Optional[ConflictAnswer] = None
        self._failure_burst: List[TransferItem] = []
        self._failure_timer: Optional[asyncio.TimerHandle] = None

    # -- state ---------------------------------------------------------

    @property
    def items(self) -> List[TransferItem]:
        return list(self._items)

    @property
    def paused(self) -> bool:
        return self._paused

    def has_active(self) -> bool:
        return any(item.state in _ACTIVE for item in self._items)

    def summary(self) -> TransferSummary:
        counts = {"running": 0, "queued": 0, "done": 0, "failed": 0, "cancelled": 0}
        active = [i for i in self._items if i.state in _ACTIVE]
        for item in self._items:
            counts["running" if item.state == "finishing" else item.state] += 1
        measured = [i for i in active if i.total_bytes]
        total = sum(i.total_bytes for i in measured)
        percent = None
        if measured and total:
            percent = min(100, int(sum(min(i.bytes_done, i.total_bytes) for i in measured) * 100 / total))
        directions = {i.direction for i in active}
        direction = None
        if directions:
            direction = directions.pop() if len(directions) == 1 else "mixed"
        return TransferSummary(percent=percent, direction=direction, paused=self._paused, **counts)

    def latest_active_instance(self) -> Optional[dict]:
        for item in reversed(self._items):
            if item.state in _ACTIVE:
                return item.instance
        return None

    def subscribe(self, callback: Callable[[], None]) -> Callable[[], None]:
        self._subscribers.append(callback)

        def unsubscribe() -> None:
            if callback in self._subscribers:
                self._subscribers.remove(callback)

        return unsubscribe

    def _notify(self) -> None:
        for callback in list(self._subscribers):
            try:
                callback()
            except Exception:  # noqa: BLE001 - one bad listener must not stop a transfer
                logger.exception("Transfer listener failed")

    # -- commands from the UI -------------------------------------------

    def enqueue(self, requests: List[TransferRequest]) -> List[TransferItem]:
        created: List[TransferItem] = []
        for request in requests:
            self._counter += 1
            item = TransferItem(
                id=f"transfer-{self._counter}",
                direction=request.direction,
                instance=request.instance,
                server_name=request.server_name,
                source=request.source,
                destination_dir=request.destination_dir,
                name=request.name,
                is_dir=request.is_dir,
                total_bytes=None if request.is_dir else request.size,
                delete_source_after=request.delete_source_after,
                server_key=self._real_server_key(request.instance),
                source_instance=request.source_instance,
                source_server_name=request.source_server_name,
                source_server_key=(
                    self._real_server_key(request.source_instance)
                    if request.direction == "relay" and request.source_instance else ""
                ),
            )
            self._items.append(item)
            self._count_server(item, +1)
            created.append(item)
        self._notify()
        self._pump()
        return created

    def _real_server_key(self, instance: Optional[dict]) -> str:
        if not instance:
            return ""
        real = connection_instance(self._app, instance) or instance
        return str(real.get("id", ""))

    @staticmethod
    def _key(item: TransferItem) -> str:
        return item.server_key or str(item.instance.get("id", ""))

    def _servers(self, item: TransferItem) -> List[Tuple[str, dict]]:
        """The (key, instance) pairs an item holds a pool reference for."""
        pairs = [(self._key(item), item.instance)]
        if item.direction == "relay" and item.source_instance:
            source_key = item.source_server_key or str(item.source_instance.get("id", ""))
            if source_key != pairs[0][0]:
                pairs.append((source_key, item.source_instance))
        return pairs

    def retry(self, item_id: str) -> None:
        item = self._find(item_id)
        if item is None or item.state not in ("failed", "cancelled"):
            return
        if item_id in self._workers:
            return  # its worker has not ended yet: never start a second one
        item.state = "queued"
        item.bytes_done = 0
        item.speed_bps = 0.0
        item.error = item.error_details = ""
        item.staging_path = ""
        self._count_server(item, +1)
        self._notify()
        self._pump()

    def pause_all(self) -> None:
        self._paused = True
        self._notify()

    def resume_all(self) -> None:
        self._paused = False
        self._notify()
        self._pump()

    def clear_done(self) -> None:
        """Drop every finished row: done, failed and cancelled."""
        self._items = [i for i in self._items if i.state in _ACTIVE]
        self._notify()

    def cancel(self, item_id: str) -> None:
        """Stop a queued or running transfer; a partly copied file is left as it is."""
        item = self._find(item_id)
        if item is None or item.state not in ("queued", "running"):
            return
        was_running = item.state == "running"
        item.state = "cancelled"
        item.speed_bps = 0.0
        item.error = "Cancelled"
        item.error_details = "Cancelled before it started."
        if was_running:
            item.error_details = "Cancelled while copying."
            if item.direction in ("upload", "download"):
                item.error_details = (
                    f"Cancelled while copying. A partly copied file may remain at {item.destination_path}."
                )
            # The worker's cleanup counts the item down once the process has ended.
            runner = self._runners.get(item.id)
            if runner is not None:
                runner.terminate()
            task = self._tasks.get(item.id)
            if task is not None:
                task.cancel()
            worker = self._workers.get(item.id)
            if runner is None and worker is not None:
                worker.cancel()  # still preparing: there is no process to end
        else:
            self._count_server(item, -1)
            self._app.run_worker(
                self._release_if_idle(item), name=f"release:{item.id}", group=WORKER_GROUP,
                exclusive=False, exit_on_error=False,
            )
        self._notify()

    def _find(self, item_id: str) -> Optional[TransferItem]:
        return next((i for i in self._items if i.id == item_id), None)

    # -- scheduling -------------------------------------------------------

    def _concurrency(self) -> int:
        try:
            return max(1, int(self._app.config_manager.get().ssh.transfer_concurrency))
        except (AttributeError, TypeError, ValueError):
            return 1

    def _delete_timeout(self) -> Optional[float]:
        try:
            return float(self._app.config_manager.get().ssh.remote_delete_timeout_seconds)
        except (AttributeError, TypeError, ValueError):
            return None

    def _poll_seconds(self) -> float:
        try:
            return float(self._app.config_manager.get().ssh.transfer_poll_seconds)
        except (AttributeError, TypeError, ValueError):
            return 1.0

    def _transfer_timeout(self) -> Optional[float]:
        try:
            timeout = self._app.config_manager.get().mcp.transfer_timeout_seconds
        except AttributeError:
            timeout = None
        valid = isinstance(timeout, (int, float)) and not isinstance(timeout, bool) and timeout > 0
        return timeout if valid else None

    def _default_runner(self) -> SubprocessScpRunner:
        return SubprocessScpRunner(self._transfer_timeout())

    def _default_relay_runner(self) -> SubprocessRelayRunner:
        return SubprocessRelayRunner(self._transfer_timeout())

    def _pump(self) -> None:
        if self._closed or self._paused:
            return
        running = sum(1 for i in self._items if i.state in ("running", "finishing"))
        for item in self._items:
            if running >= self._concurrency():
                break
            if item.state != "queued":
                continue
            item.state = "running"
            running += 1
            self._workers[item.id] = self._app.run_worker(
                self._run_item(item), name=f"transfer:{item.id}", group=WORKER_GROUP,
                exclusive=False, exit_on_error=False,
            )
            self._notify()

    def _count_server(self, item: TransferItem, delta: int) -> None:
        for key, _instance in self._servers(item):
            self._active_per_server[key] = self._active_per_server.get(key, 0) + delta

    # -- the pool reference ------------------------------------------------

    async def _connection(self, key: str, instance: dict) -> Any:
        """The server's shared connection, held while it has unfinished items."""
        lock = self._connection_locks.setdefault(key, asyncio.Lock())
        # One acquire per server at a time: two items starting together would
        # both acquire and only one release would follow.
        async with lock:
            if key in self._held:
                return self._held[key]
            pool = getattr(self._app, "server_connections", None)
            if pool is None:
                return None
            try:
                conn = await pool.acquire(instance)
            except Exception as exc:  # noqa: BLE001 - transfers also work without progress
                logger.debug("No shared connection for a transfer (%s)", type(exc).__name__)
                return None
            self._held[key] = conn
            return conn

    async def _release_if_idle(self, item: TransferItem) -> None:
        for key, _instance in self._servers(item):
            await self._release_key_if_idle(key)

    async def _release_key_if_idle(self, key: str) -> None:
        if self._active_per_server.get(key, 0) > 0 or key not in self._held:
            return
        self._held.pop(key, None)
        try:
            await self._app.server_connections.release(key)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Releasing a shared connection failed (%s)", type(exc).__name__)

    # -- running one item ---------------------------------------------------

    async def _run_item(self, item: TransferItem) -> None:
        state = _RunState()
        try:
            if item.direction == "relay":
                await RelayJob(self, item).run()
            elif item.direction == "in_place":
                await InPlaceJob(self, item).run()
            else:
                await self._run_scp(item, state)
        except asyncio.CancelledError:
            if item.state in ("running", "finishing"):
                self._fail(item, "Interrupted", "The transfer was stopped before it finished.")
            raise
        except Exception as exc:  # noqa: BLE001 - one item's failure must not stop the queue
            logger.warning("Transfer failed: %s", type(exc).__name__)
            self._fail(item, transfer_commands.describe_exception(self._app, state.resolved, exc), str(exc))
        finally:
            task = self._tasks.pop(item.id, None)
            if task is not None:
                task.cancel()
            self._runners.pop(item.id, None)
            self._workers.pop(item.id, None)
            if item.state in ("done", "failed", "cancelled"):
                self._count_server(item, -1)
            await self._release_if_idle(item)
            self._notify()
            self._pump()

    async def _run_scp(self, item: TransferItem, state: "_RunState") -> None:
        conn = await self._connection(self._key(item), item.instance)
        await self._measure_total(item, conn)
        self._notify()
        real = connection_instance(self._app, item.instance) or item.instance
        state.resolved = resolved = await transfer_commands.resolved_transfer_options(self._app, real)
        if item.state == "cancelled":
            return
        command = self._command(item, resolved)
        runner = self._runner_factory()
        self._runners[item.id] = runner
        if conn is not None:
            self.track_progress(
                item, lambda: self._read_destination(item, conn), lambda: self._poll_factor(item, conn),
            )
        returncode, stdout, stderr = await runner.run(command)
        await self._finish(item, conn, resolved, returncode, stdout, stderr)

    def _command(self, item: TransferItem, resolved: Any) -> List[str]:
        if item.direction == "upload":
            return transfer_commands.command_for(
                self._app, "upload", resolved.options, item.source,
                remote_path_value(item.destination_dir), recursive=item.is_dir,
            )
        return transfer_commands.command_for(
            self._app, "download", resolved.options, item.destination_dir,
            remote_path_value(item.source), recursive=item.is_dir,
        )

    async def _measure_total(self, item: TransferItem, conn: Any) -> None:
        if item.total_bytes is not None and not item.is_dir:
            return
        if item.direction == "upload":
            total = await asyncio.to_thread(local_files.current_size, item.source, item.is_dir)
        elif conn is not None:
            total = await remote_file_ops.current_size(conn, item.source, item.is_dir)
        else:
            total = None
        item.total_bytes = total

    async def _read_destination(self, item: TransferItem, conn: Any) -> Optional[int]:
        if item.direction == "upload":
            return await remote_file_ops.current_size(conn, item.destination_path, item.is_dir)
        return await asyncio.to_thread(local_files.current_size, item.destination_path, item.is_dir)

    def track_progress(
        self, item: TransferItem, read: Callable[[], Any], factor: Callable[[], int] = lambda: 1,
    ) -> None:
        """Follow *item*'s progress: *read* gives the bytes done so far, about once a poll."""
        self._tasks[item.id] = asyncio.ensure_future(self._poll_loop(item, read, factor))

    async def _poll_loop(
        self, item: TransferItem, read: Callable[[], Any], factor: Callable[[], int],
    ) -> None:
        progress = _Progress(self._clock())
        while True:
            await asyncio.sleep(self._poll_seconds() * factor())
            self._record_progress(item, await read(), progress)

    def _poll_factor(self, item: TransferItem, conn: Any) -> int:
        """Remote polls without a shared connection are full logins: poll far less often."""
        if item.direction == "upload" and conn is not None and not getattr(conn, "shared", True):
            try:
                return max(1, int(self._app.config_manager.get().ssh.transfer_unshared_poll_factor))
            except (AttributeError, TypeError, ValueError):
                return 10
        return 1

    async def _poll_once(self, item: TransferItem, conn: Any, progress: _Progress) -> None:
        """Read the destination size once and update bytes and speed."""
        self._record_progress(item, await self._read_destination(item, conn), progress)

    def _record_progress(self, item: TransferItem, size: Optional[int], progress: _Progress) -> None:
        """Apply one reading of the bytes done: cap it, smooth the speed, tell the listeners."""
        if size is None or item.state != "running":
            return
        if item.total_bytes:
            size = min(size, item.total_bytes)
        now = self._clock()
        elapsed = now - progress.last_time
        if elapsed > 0:
            instant = max(0, size - progress.last_size) / elapsed
            item.speed_bps = instant if item.speed_bps <= 0 else (
                SPEED_SMOOTHING * item.speed_bps + (1 - SPEED_SMOOTHING) * instant
            )
        progress.last_time, progress.last_size = now, size
        item.bytes_done = size
        self._notify()

    async def _finish(
        self, item: TransferItem, conn: Any, resolved: Any,
        returncode: int, stdout: str, stderr: str,
    ) -> None:
        if item.state == "cancelled":
            return  # the user ended it: the exit code is theirs, not a failure
        if returncode != 0:
            text = transfer_commands.describe_failure(self._app, resolved, returncode, stdout, stderr)
            self._fail(item, transfer_commands.last_error_line(text), stderr or text)
            return
        # From here the copy is complete: verifying and removing a moved
        # original must not be cancelled half way (there is no await before this).
        item.state = "finishing"
        item.speed_bps = 0.0
        self._notify()
        if item.total_bytes is not None:
            item.bytes_done = item.total_bytes
        if item.delete_source_after:
            reason = await self._remove_source(item, conn)
            if reason == STILL_REMOVING:
                item.note = "removing original"
            elif reason:
                self._fail(item, f"Copied, but the original could not be removed: {reason}", reason)
                return
        item.state = "done"
        item.speed_bps = 0.0

    async def _remove_source(self, item: TransferItem, conn: Any) -> Optional[str]:
        """Delete the source of a moved item once the copy checks out; the reason when not."""
        try:
            if not item.is_dir:
                copied = await self._read_destination(item, conn) if (
                    item.direction == "download" or conn is not None
                ) else None
                original = await self._source_size(item, conn)
                if copied is None or original is None or copied != original:
                    return "the copy could not be verified"
            if item.direction == "upload":
                await asyncio.to_thread(local_files.delete, [item.source])
            elif conn is None:
                return "no connection to the server"
            else:
                await remote_file_ops.delete(conn, [item.source], self._delete_timeout())
        except remote_file_ops.RemoteDeleteTimeout:
            return STILL_REMOVING  # the server carries on: the copy itself is done
        except (local_files.LocalOpError, remote_file_ops.RemoteOpError, OSError, ValueError) as exc:
            return str(exc) or type(exc).__name__
        return None

    async def _source_size(self, item: TransferItem, conn: Any) -> Optional[int]:
        if item.direction == "upload":
            return await asyncio.to_thread(local_files.current_size, item.source, False)
        if conn is None:
            return None
        return await remote_file_ops.current_size(conn, item.source, False)

    def _fail(self, item: TransferItem, line: str, details: str) -> None:
        item.state = "failed"
        item.speed_bps = 0.0
        item.error = transfer_commands.last_error_line(line)
        item.error_details = details or line
        self._announce_failure(item)

    def _announce_failure(self, item: TransferItem) -> None:
        """Tell the user about a failure; it may have happened away from Files.

        A queue that fails as a whole would raise one toast per file, so the
        failures of one burst (``ssh.transfer_failure_toast_window_seconds``)
        share a single toast.
        """
        if self._closed:
            return
        self._failure_burst.append(item)
        if self._failure_timer is not None:
            return
        window = self._failure_window()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self._flush_failures()
            return
        if window <= 0:
            self._flush_failures()
            return
        self._failure_timer = loop.call_later(window, self._flush_failures)

    def _failure_window(self) -> float:
        try:
            return max(0.0, float(self._app.config_manager.get().ssh.transfer_failure_toast_window_seconds))
        except (AttributeError, TypeError, ValueError):
            return 1.0

    def _flush_failures(self) -> None:
        failed, self._failure_burst = self._failure_burst, []
        self._failure_timer = None
        notify = getattr(self._app, "notify", None)
        if self._closed or not failed or not callable(notify):
            return
        if len(failed) == 1:
            message = f"Transfer failed: {failed[0].name}: {failed[0].error}"
        else:
            message = f"{len(failed)} transfers failed — see the queue"
        try:
            notify(single_line_text(display_text(self._app, message)), severity="error", timeout=10, markup=False)
        except Exception:  # noqa: BLE001 - a toast must never break the queue
            logger.debug("Transfer failure notice failed", exc_info=True)

    # -- shutdown ------------------------------------------------------------

    async def shutdown(self) -> None:
        """End running scp processes and pollers and release connections. Never raises."""
        self._closed = True
        if self._failure_timer is not None:
            self._failure_timer.cancel()
            self._failure_timer = None
        for runner in list(self._runners.values()):
            try:
                runner.terminate()
            except Exception:  # noqa: BLE001
                logger.debug("Ending a transfer process failed")
        for task in list(self._tasks.values()):
            task.cancel()
        for worker in list(self._workers.values()):
            try:
                worker.cancel()
            except Exception:  # noqa: BLE001
                logger.debug("Cancelling a transfer worker failed")
        pool = getattr(self._app, "server_connections", None)
        for key in list(self._held):
            self._held.pop(key, None)
            try:
                await pool.release(key)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Releasing a shared connection failed (%s)", type(exc).__name__)
        self._runners.clear()
        self._tasks.clear()
        self._workers.clear()
        self._notify()
