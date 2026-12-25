"""Windows Job Objects: processes that end with the handle that holds them.

Used by the desktop shell and by the connector host. It stands outside the
desktop package, which the standalone command line build leaves out.
"""

from __future__ import annotations

import contextlib
import ctypes
import sys
from typing import Final

_PROCESS_SET_QUOTA: Final = 0x0100
_PROCESS_TERMINATE: Final = 0x0001
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Final = 0x2000
_JOB_OBJECT_LIMIT_BREAKAWAY_OK: Final = 0x0800
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: Final = 9
_JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION: Final = 1


class ProcessTreeError(RuntimeError):
    """Raised when process spawning, job assignment, or tree lifecycle fails."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.code = message


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryLimit", ctypes.c_size_t),
        ("PeakJobMemoryLimit", ctypes.c_size_t),
    ]


class _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", ctypes.c_int64),
        ("TotalKernelTime", ctypes.c_int64),
        ("ThisPeriodTotalUserTime", ctypes.c_int64),
        ("ThisPeriodTotalKernelTime", ctypes.c_int64),
        ("TotalPageFaultCount", ctypes.c_uint32),
        ("TotalProcesses", ctypes.c_uint32),
        ("ActiveProcesses", ctypes.c_uint32),
        ("TotalTerminatedProcesses", ctypes.c_uint32),
    ]


def _kernel32() -> object:
    if sys.platform != "win32":
        raise OSError("Win32 API is unavailable on this platform")
    return ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]


def _create_job_object() -> ctypes.c_void_p:
    kernel32 = _kernel32()
    create_job = kernel32.CreateJobObjectW
    create_job.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    create_job.restype = ctypes.c_void_p
    handle = create_job(None, None)
    if not handle:
        raise ProcessTreeError(f"create-job-failed:{ctypes.get_last_error()}")
    return handle


def _set_job_limits(job_handle: ctypes.c_void_p, *, allow_breakaway: bool = True) -> None:
    kernel32 = _kernel32()
    set_info = kernel32.SetInformationJobObject
    set_info.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    set_info.restype = ctypes.c_bool

    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if allow_breakaway:
        info.BasicLimitInformation.LimitFlags |= _JOB_OBJECT_LIMIT_BREAKAWAY_OK

    success = set_info(
        job_handle,
        _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        ctypes.byref(info),
        ctypes.sizeof(info),
    )
    if not success:
        raise ProcessTreeError(f"set-job-limits-failed:{ctypes.get_last_error()}")


def _assign_process_to_job(job_handle: ctypes.c_void_p, pid: int) -> None:
    kernel32 = _kernel32()
    open_proc = kernel32.OpenProcess
    open_proc.argtypes = [ctypes.c_ulong, ctypes.c_bool, ctypes.c_ulong]
    open_proc.restype = ctypes.c_void_p

    proc_handle = open_proc(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid)
    if not proc_handle:
        raise ProcessTreeError(f"open-process-failed:{ctypes.get_last_error()}")

    try:
        assign_proc = kernel32.AssignProcessToJobObject
        assign_proc.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        assign_proc.restype = ctypes.c_bool
        success = assign_proc(job_handle, proc_handle)
        if not success:
            raise ProcessTreeError(f"assign-job-failed:{ctypes.get_last_error()}")
    finally:
        _close_handle(proc_handle)


def _terminate_job(job_handle: ctypes.c_void_p, exit_code: int = 1) -> None:
    kernel32 = _kernel32()
    term_job = kernel32.TerminateJobObject
    term_job.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    term_job.restype = ctypes.c_bool
    term_job(job_handle, exit_code)


def _job_active_processes(job_handle: ctypes.c_void_p) -> int:
    kernel32 = _kernel32()
    query = kernel32.QueryInformationJobObject
    query.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    query.restype = ctypes.c_bool
    info = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
    if not query(
        job_handle,
        _JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
        ctypes.byref(info),
        ctypes.sizeof(info),
        None,
    ):
        raise ProcessTreeError(f"query-job-failed:{ctypes.get_last_error()}")
    return int(info.ActiveProcesses)


def _close_handle(handle: ctypes.c_void_p) -> None:
    if not handle:
        return
    with contextlib.suppress(OSError, ValueError, AttributeError):
        kernel32 = _kernel32()
        close_h = kernel32.CloseHandle
        close_h.argtypes = [ctypes.c_void_p]
        close_h.restype = ctypes.c_bool
        close_h(handle)


class KillOnCloseJob:
    """A Job Object whose processes end when its handle closes."""

    def __init__(self, handle: ctypes.c_void_p) -> None:
        self._handle: ctypes.c_void_p | None = handle

    def assign(self, pid: int) -> None:
        """Put the running or suspended process *pid* into the job.

        Raises:
            ProcessTreeError: Windows refused, or the job is closed.
        """
        if self._handle is None:
            raise ProcessTreeError("job-closed")
        _assign_process_to_job(self._handle, pid)

    def terminate(self) -> None:
        """Kill every process in the job; nothing once it is closed."""
        if self._handle is not None:
            _terminate_job(self._handle)

    def close(self) -> None:
        """Close the handle, once."""
        handle, self._handle = self._handle, None
        if handle is not None:
            _close_handle(handle)


def create_kill_on_close_job(*, allow_breakaway: bool) -> KillOnCloseJob:
    """A new kill-on-close job.

    Args:
        allow_breakaway: Whether a process of the job may start one outside it.

    Raises:
        ProcessTreeError: Windows refused.
        OSError: This is not Windows.
    """
    handle = _create_job_object()
    try:
        _set_job_limits(handle, allow_breakaway=allow_breakaway)
    except BaseException:
        _close_handle(handle)
        raise
    return KillOnCloseJob(handle)
