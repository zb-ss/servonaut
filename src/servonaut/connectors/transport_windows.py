"""The connector transport for Windows; see :mod:`.transport`.

There is no supervisor. The connector is created suspended, put into a Job
Object that kills its processes when its handle closes and lets none leave,
and only then resumed, so nothing it starts can be outside the job. The job
handle stays with the app: when the app dies, Windows closes it.

The handling of the pipes, the limits and the stop order are those of
:mod:`.transport_posix`; only how a process is started and ended differs.
"""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
from typing import Any, AsyncContextManager, Dict, Protocol, Tuple

from servonaut.connectors.transport import ProcessInfo, ProcessSpec, TransportLimits
from servonaut.connectors.transport_posix import _Connection, serve
from servonaut.utils.windows_job import ProcessTreeError, create_kill_on_close_job

# Process creation flags of the Win32 API.
CREATE_SUSPENDED = 0x00000004
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000
_PROCESS_SUSPEND_RESUME = 0x0800


class _Job(Protocol):
    """What holds one connector and everything it starts."""

    def adopt(self, pid: int) -> None:
        """Take in the suspended process *pid* and let it run."""

    def terminate(self) -> None:
        """Kill every process in the job."""

    def close(self) -> None:
        """Give up the handle, which kills what is left."""


def _resume(pid: int) -> None:
    """Let a process created suspended run."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    ntdll = ctypes.WinDLL("ntdll")  # type: ignore[attr-defined]
    kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_bool, ctypes.c_ulong]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]
    ntdll.NtResumeProcess.restype = ctypes.c_long
    handle = kernel32.OpenProcess(_PROCESS_SUSPEND_RESUME, False, pid)
    if not handle:
        raise OSError(f"The connector could not be resumed ({ctypes.get_last_error()}).")
    try:
        if ntdll.NtResumeProcess(handle) < 0:  # an NTSTATUS error
            raise OSError("The connector could not be resumed.")
    finally:
        kernel32.CloseHandle(handle)


class _WindowsJob:
    def __init__(self) -> None:
        self._job = create_kill_on_close_job(allow_breakaway=False)

    def adopt(self, pid: int) -> None:
        self._job.assign(pid)
        _resume(pid)

    def terminate(self) -> None:
        self._job.terminate()

    def close(self) -> None:
        self._job.close()


def new_job() -> _Job:
    """A job that holds a suspended process and all it starts, and dies with us."""
    return _WindowsJob()


def _spawn_options() -> Dict[str, Any]:
    return {
        "creationflags": CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
    }


class _JobConnection(_Connection):
    """A connection whose processes a job holds."""

    def __init__(
        self, process: asyncio.subprocess.Process, job: _Job,
        limits: TransportLimits, info: ProcessInfo,
    ) -> None:
        # There is no lifeline pipe: the job handle does that work.
        super().__init__(process, -1, limits, info)
        self._job = job

    @classmethod
    async def start_in_job(
        cls, spec: ProcessSpec, limits: TransportLimits, info: ProcessInfo,
    ) -> "_JobConnection":
        try:
            job = new_job()
        except ProcessTreeError as exc:
            raise OSError(f"The connector's job could not be made: {exc}.") from exc
        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                *spec.argv, env=dict(spec.env), cwd=spec.cwd, close_fds=True,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, **_spawn_options(),
            )
            job.adopt(process.pid)
        except BaseException as exc:
            await _abandon(process, job, limits)
            if isinstance(exc, ProcessTreeError):
                raise OSError(f"The connector could not be put in its job: {exc}.") from exc
            raise
        info.pid, info.end_now = process.pid, job.terminate
        return cls(process, job, limits, info)

    def _kill_group(self) -> None:
        # By the job's handle, so this can't reach another program's processes.
        if not self._group_killed:
            self._group_killed = True
            self._job.terminate()

    async def _terminate(self) -> None:
        if self._process.returncode is None:
            self._job.terminate()
            await self._exited(self._limits.kill_grace_seconds)

    def _release(self) -> None:
        self._job.close()


async def _abandon(
    process: "asyncio.subprocess.Process | None", job: _Job, limits: TransportLimits,
) -> None:
    """End a process that never got into its job, and the job."""
    try:
        if process is not None:
            # Gone already is fine; so is one that won't die within the grace.
            with contextlib.suppress(ProcessLookupError, asyncio.TimeoutError):
                process.kill()
                await asyncio.wait_for(process.communicate(), limits.kill_grace_seconds)
    finally:
        job.close()


def open_windows(
    spec: ProcessSpec, limits: TransportLimits, info: ProcessInfo,
) -> AsyncContextManager[Tuple[Any, Any]]:
    return serve(_JobConnection.start_in_job(spec, limits, info))
