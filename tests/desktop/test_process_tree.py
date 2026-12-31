"""Contract tests for owned desktop child process trees and platform containment."""

from __future__ import annotations

import contextlib
import logging
import os
import signal
import socket
import subprocess
import sys
import time
from unittest.mock import MagicMock

import pytest

from servonaut.desktop import process_tree
from servonaut.desktop.model import SecretToken
from servonaut.desktop.process_tree import (
    _JOB_OBJECT_LIMIT_BREAKAWAY_OK,
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    PosixProcessTree,
    ProcessTreeError,
    WindowsJobProcessTree,
    launch_and_handshake_desktop_child,
    spawn_desktop_child,
)
from servonaut.utils import windows_job


def _bind_loopback() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    return sock


def _handshake_child_script(after_ready: str) -> str:
    """A child that completes the startup handshake, then runs ``after_ready``."""
    return (
        "import os, sys\n"
        "from servonaut.desktop.control import encode_control_frame, read_parent_frame\n"
        "from servonaut.desktop.model import ReadyResponse\n"
        "req = read_parent_frame(sys.stdin.buffer, platform_name='posix')\n"
        "sys.stdout.buffer.write(encode_control_frame(ReadyResponse(origin=req.origin)))\n"
        "sys.stdout.buffer.flush()\n"
        f"{after_ready}\n"
    )


def _wait_until_gone(pid: int, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def test_spawn_desktop_child_validates_argv() -> None:
    with pytest.raises(ProcessTreeError, match="argv-empty"):
        spawn_desktop_child([])

    with pytest.raises(ProcessTreeError, match="invalid-argv-arg"):
        spawn_desktop_child([""])

    with pytest.raises(ProcessTreeError, match="invalid-argv-arg"):
        spawn_desktop_child(["valid", ""])  # type: ignore[list-item]


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_posix_spawn_creates_owned_tree_with_new_session() -> None:
    sock = _bind_loopback()
    try:
        cmd = [sys.executable, "-c", "import time; time.sleep(10)"]
        tree = spawn_desktop_child(cmd, listener=sock, platform_name="posix")
        try:
            assert isinstance(tree, PosixProcessTree)
            assert tree.pid > 0
            assert tree.poll() is None

            # Verify the child is in its own session / process group
            child_pgid = os.getpgid(tree.pid)
            assert child_pgid == tree.pid
        finally:
            tree.close()

        assert tree.poll() is not None
    finally:
        sock.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_posix_process_tree_graceful_terminate() -> None:
    cmd = [
        sys.executable,
        "-c",
        "import sys, time; sys.stdin.read(); sys.exit(0)",
    ]
    tree = spawn_desktop_child(cmd, platform_name="posix")
    try:
        assert tree.poll() is None
        # Terminating should close stdin, allowing the child to exit cleanly
        tree.terminate(grace_seconds=1.0)
        assert tree.poll() == 0
    finally:
        tree.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_posix_process_tree_forces_sigkill_on_stubborn_child() -> None:
    # Child ignores SIGTERM, reports that it does, and sleeps
    cmd = [
        sys.executable,
        "-c",
        (
            "import signal, sys, time; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            "sys.stdout.write('ready\\n'); sys.stdout.flush(); "
            "time.sleep(30)"
        ),
    ]
    tree = spawn_desktop_child(cmd, platform_name="posix")
    try:
        assert tree.stdout is not None
        # Terminating before the handler is installed would end a slow-starting
        # child with SIGTERM, never reaching the SIGKILL path under test.
        assert tree.stdout.readline() == b"ready\n"
        assert tree.poll() is None
        start_time = time.monotonic()
        # Should escalate to SIGKILL after grace_seconds
        tree.terminate(grace_seconds=0.1)
        duration = time.monotonic() - start_time
        assert duration < 2.0
        assert tree.poll() is not None
        # On POSIX, killed by SIGKILL produces negative signal code -9
        assert tree.poll() in {-9, 137}
    finally:
        tree.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_posix_process_tree_close_is_idempotent() -> None:
    cmd = [sys.executable, "-c", "import time; time.sleep(10)"]
    tree = spawn_desktop_child(cmd, platform_name="posix")

    tree.close()
    assert tree.poll() is not None

    # Subsequent close calls should be harmless no-ops
    tree.close()
    tree.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_posix_process_tree_reclaims_grandchildren() -> None:
    # Child spawns a grandchild in the same process group, writes grandchild PID, and sleeps
    script = (
        "import subprocess, sys, time\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "sys.stdout.write(f'{gc.pid}\\n')\n"
        "sys.stdout.flush()\n"
        "time.sleep(60)\n"
    )
    tree = spawn_desktop_child(
        [sys.executable, "-c", script],
        platform_name="posix",
    )
    try:
        assert tree.stdout is not None
        gc_pid_line = tree.stdout.readline().decode().strip()
        gc_pid = int(gc_pid_line)

        # Verify grandchild is alive
        os.kill(gc_pid, 0)

        # Terminating the tree must kill both child and grandchild
        tree.close()

        # Check grandchild is terminated
        time.sleep(0.1)
        with pytest.raises(ProcessLookupError):
            os.kill(gc_pid, 0)
    finally:
        tree.close()


def test_launch_and_handshake_success() -> None:
    sock = _bind_loopback()
    port = sock.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    token = SecretToken.generate()

    cmd = [sys.executable, "-m", "servonaut.desktop.child_process"]

    tree, ready = launch_and_handshake_desktop_child(
        cmd,
        origin=origin,
        token=token,
        listener=sock,
        startup_timeout=5.0,
        platform_name="posix" if sys.platform != "win32" else "win32",
    )
    try:
        assert ready.origin == origin
        assert tree.poll() is None
    finally:
        tree.close()
        sock.close()

    assert tree.poll() is not None


def test_launch_and_handshake_child_crash_before_start() -> None:
    sock = _bind_loopback()
    port = sock.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    token = SecretToken.generate()

    cmd = [
        sys.executable,
        "-m",
        "servonaut.desktop.child_process",
        "--crash-before-start",
    ]

    with pytest.raises(ProcessTreeError, match="child-exited-early:42"):
        launch_and_handshake_desktop_child(
            cmd,
            origin=origin,
            token=token,
            listener=sock,
            startup_timeout=5.0,
            platform_name="posix" if sys.platform != "win32" else "win32",
        )

    sock.close()


def test_a_child_gone_before_its_start_frame_is_reported_by_its_exit_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A child that exits before the start frame is written closes the pipe: same early exit."""
    sock = _bind_loopback()
    origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
    spawn = process_tree.spawn_desktop_child

    def spawn_and_let_it_exit(*args: object, **kwargs: object) -> object:
        tree = spawn(*args, **kwargs)
        tree.process.wait(timeout=10)  # the start frame now meets a closed pipe
        return tree

    monkeypatch.setattr(process_tree, "spawn_desktop_child", spawn_and_let_it_exit)

    with pytest.raises(ProcessTreeError, match="child-exited-early:42"):
        launch_and_handshake_desktop_child(
            [sys.executable, "-m", "servonaut.desktop.child_process", "--crash-before-start"],
            origin=origin,
            token=SecretToken.generate(),
            listener=sock,
            startup_timeout=5.0,
            platform_name="posix" if sys.platform != "win32" else "win32",
        )

    sock.close()


def test_launch_and_handshake_startup_timeout() -> None:
    sock = _bind_loopback()
    port = sock.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    token = SecretToken.generate()

    # Child delays ready response by 5.0 seconds
    cmd = [
        sys.executable,
        "-m",
        "servonaut.desktop.child_process",
        "--delay-ready",
        "5.0",
    ]

    # Handshake timeout is 0.2 seconds
    with pytest.raises(ProcessTreeError, match="startup-timeout"):
        launch_and_handshake_desktop_child(
            cmd,
            origin=origin,
            token=token,
            listener=sock,
            startup_timeout=0.2,
            platform_name="posix" if sys.platform != "win32" else "win32",
        )

    sock.close()


def test_windows_job_object_constants_and_limits() -> None:
    assert _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0x2000
    assert _JOB_OBJECT_LIMIT_BREAKAWAY_OK == 0x0800
    expected_flags = (
        _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | _JOB_OBJECT_LIMIT_BREAKAWAY_OK
    )
    assert expected_flags == 0x2800


def test_windows_job_process_tree_idempotent_close() -> None:
    mock_proc = MagicMock(spec=subprocess.Popen)
    mock_proc.poll.return_value = 0
    mock_proc.stdin = None
    mock_proc.stdout = None
    mock_proc.stderr = None

    tree = WindowsJobProcessTree(mock_proc, job_handle=None)
    tree.close()
    tree.close()
    assert tree.poll() == 0


@pytest.mark.skipif(
    sys.platform != "win32", reason="Native Windows Job Object execution"
)
def test_windows_native_job_object_reclaims_child_and_grandchild(tmp_path) -> None:
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.TerminateProcess.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    synchronize, terminate = 0x00100000, 0x0001  # Win32 process access rights
    wait_object_0, wait_timeout = 0, 0x102  # Win32 wait result constants
    # Spawn only after assignment to the job. The parent exits on stdin EOF
    # without cleaning up its descendant: only the job can reclaim that child.
    script = (
        "import subprocess, sys\n"
        "from pathlib import Path\n"
        "assert sys.stdin.buffer.read(1) == b'g'\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "pid_file = Path(sys.argv[1])\n"
        "pid_file.write_text(str(gc.pid), encoding='ascii')\n"
        "pid_file.replace(pid_file.with_suffix('.ready'))\n"
        "sys.stdin.buffer.read()\n"
    )
    pid_file = tmp_path / 'grandchild.pid'
    ready_file = pid_file.with_suffix('.ready')
    tree = spawn_desktop_child([sys.executable, '-c', script, str(pid_file)], platform_name='win32')
    grandchild_handle = None
    try:
        assert isinstance(tree, WindowsJobProcessTree)
        assert tree.stdin is not None and tree.stdout is not None
        tree.stdin.write(b'g')
        tree.stdin.flush()
        deadline = time.monotonic() + 5.0
        while not ready_file.exists() and tree.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ready_file.exists(), 'child did not report its grandchild'
        grandchild_pid = int(ready_file.read_text(encoding='ascii'))
        # Retaining a process handle observes this exact process, even if its
        # PID is reused, and lets cleanup reclaim it when containment regresses.
        grandchild_handle = kernel.OpenProcess(synchronize | terminate, False, grandchild_pid)
        if not grandchild_handle:
            raise ctypes.WinError(ctypes.get_last_error())
        assert tree.poll() is None
        assert kernel.WaitForSingleObject(grandchild_handle, 0) == wait_timeout

        tree.close()

        assert tree.poll() is not None
        assert kernel.WaitForSingleObject(grandchild_handle, 5000) == wait_object_0, 'grandchild outlived job closure'
    finally:
        tree.close()
        if grandchild_handle:
            if kernel.WaitForSingleObject(grandchild_handle, 0) == wait_timeout:
                kernel.TerminateProcess(grandchild_handle, 1)
                kernel.WaitForSingleObject(grandchild_handle, 5000)
            kernel.CloseHandle(grandchild_handle)


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_posix_process_tree_reclaims_group_after_leader_exits() -> None:
    """Descendants keep the group alive after the child exits; close must end them."""
    script = (
        "import subprocess, sys\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],"
        " stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "sys.stdout.write(f'{gc.pid}\\n')\n"
        "sys.stdout.flush()\n"
        "sys.exit(3)\n"
    )
    tree = spawn_desktop_child([sys.executable, "-c", script], platform_name="posix")
    assert tree.stdout is not None
    grandchild_pid = int(tree.stdout.readline().decode().strip())
    try:
        assert tree.wait(timeout=5.0) == 3

        tree.close()

        assert _wait_until_gone(grandchild_pid), "grandchild outlived the tree"
    finally:
        tree.close()
        with contextlib.suppress(ProcessLookupError):
            os.kill(grandchild_pid, signal.SIGKILL)


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_posix_kill_all_ends_a_running_group_and_reports_it_empty() -> None:
    script = (
        "import subprocess, sys, time\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],"
        " stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "sys.stdout.write(f'{gc.pid}\\n')\n"
        "sys.stdout.flush()\n"
        "time.sleep(60)\n"
    )
    tree = spawn_desktop_child([sys.executable, "-c", script], platform_name="posix")
    assert tree.stdout is not None
    grandchild_pid = int(tree.stdout.readline().decode().strip())
    try:
        assert tree.kill_all(5.0) is True
        assert tree.poll() is not None
        assert _wait_until_gone(grandchild_pid)
    finally:
        tree.close()
        with contextlib.suppress(ProcessLookupError):
            os.kill(grandchild_pid, signal.SIGKILL)


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
@pytest.mark.parametrize(("ends", "is_empty"), [(True, True), (False, False)])
def test_posix_kill_all_collects_a_child_that_can_no_longer_be_signalled(
    monkeypatch: pytest.MonkeyPatch, ends: bool, is_empty: bool,
) -> None:
    proc = MagicMock(spec=subprocess.Popen, pid=12345)
    proc.poll.return_value = None

    def wait(timeout: float) -> int:
        if not ends:
            raise subprocess.TimeoutExpired("child", timeout)
        proc.poll.return_value = -9
        return -9

    proc.wait.side_effect = wait
    tree = PosixProcessTree(proc)
    monkeypatch.setattr(tree, "_signal_group", lambda sig: False)

    assert tree.kill_all(0.05) is is_empty


def test_windows_kill_all_without_a_job_reports_empty() -> None:
    mock_proc = MagicMock(spec=subprocess.Popen)
    mock_proc.poll.return_value = 0

    assert WindowsJobProcessTree(mock_proc, job_handle=None).kill_all(1.0) is True


def test_windows_kill_all_waits_until_the_job_is_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    counts = iter([2, 1, 0])
    terminated: list[object] = []
    monkeypatch.setattr(process_tree, "_terminate_job", lambda handle, code: terminated.append(handle))
    monkeypatch.setattr(process_tree, "_job_active_processes", lambda handle: next(counts))
    tree = WindowsJobProcessTree(MagicMock(spec=subprocess.Popen), job_handle=object())

    assert tree.kill_all(5.0) is True
    assert len(terminated) == 1


def test_windows_kill_all_gives_up_after_the_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(process_tree, "_terminate_job", lambda handle, code: None)
    monkeypatch.setattr(process_tree, "_job_active_processes", lambda handle: 1)
    tree = WindowsJobProcessTree(MagicMock(spec=subprocess.Popen), job_handle=object())

    assert tree.kill_all(0.05) is False


@pytest.mark.skipif(os.name == "nt", reason="POSIX descriptor passing")
def test_launch_drains_child_output_after_ready(caplog: pytest.LogCaptureFixture) -> None:
    """Output written after the handshake must not fill the pipes and block the child."""
    script = _handshake_child_script(
        "line = b'x' * 1023 + b'\\n'\n"
        "for _ in range(256):\n"
        "    os.write(2, line)\n"
        "    os.write(1, line)\n"
        "os.write(2, b'child diagnostics end\\n')"
    )
    sock = _bind_loopback()
    origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
    caplog.set_level(logging.WARNING, logger=process_tree.__name__)

    tree, _ready = launch_and_handshake_desktop_child(
        [sys.executable, "-c", script],
        origin=origin,
        token=SecretToken.generate(),
        listener=sock,
        startup_timeout=5.0,
        platform_name="posix",
    )
    try:
        # The parent keeps the control pipe open for the whole session.
        assert tree.wait(timeout=5.0) == 0
    finally:
        tree.close()
        sock.close()

    deadline = time.monotonic() + 3.0
    while "child diagnostics end" not in caplog.text and time.monotonic() < deadline:
        time.sleep(0.05)
    assert "child diagnostics end" in caplog.text


@pytest.mark.skipif(os.name == "nt", reason="POSIX descriptor passing")
def test_launch_logs_child_stderr_when_handshake_fails(
    caplog: pytest.LogCaptureFixture,
) -> None:
    script = (
        "import sys\n"
        "sys.stderr.write('frontend assets are missing\\n')\n"
        "sys.exit(1)\n"
    )
    sock = _bind_loopback()
    origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
    caplog.set_level(logging.WARNING, logger=process_tree.__name__)

    with pytest.raises(ProcessTreeError, match="child-exited-early:1"):
        launch_and_handshake_desktop_child(
            [sys.executable, "-c", script],
            origin=origin,
            token=SecretToken.generate(),
            listener=sock,
            startup_timeout=5.0,
            platform_name="posix",
        )
    sock.close()

    assert "frontend assets are missing" in caplog.text


def _partial_frame_child_script(after_close: str) -> str:
    """A child that reads the start request, then sends half a frame and closes stdout.

    Closing stdout before ``after_close`` runs forces the order a loaded
    machine produces by chance: the parent sees end of stream while the
    child is still running.
    """
    return (
        "import os, struct, sys, time\n"
        "from servonaut.desktop.control import read_parent_frame\n"
        "read_parent_frame(sys.stdin.buffer, platform_name='posix')\n"
        "os.write(1, struct.pack('>I', 64) + b'{\"version\":1')\n"
        "os.close(1)\n"
        f"{after_close}\n"
    )


def _launch_posix(script: str) -> None:
    sock = _bind_loopback()
    try:
        launch_and_handshake_desktop_child(
            [sys.executable, "-c", script],
            origin=f"http://127.0.0.1:{sock.getsockname()[1]}",
            token=SecretToken.generate(),
            listener=sock,
            startup_timeout=5.0,
            platform_name="posix",
        )
    finally:
        sock.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX pipe semantics")
def test_launch_reports_exit_when_child_dies_mid_frame(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A frame cut short by the child exiting is reported as the exit, not as framing."""
    # Generous, so a loaded machine cannot stretch the pause past the grace.
    monkeypatch.setattr(process_tree, "_CHILD_EXIT_GRACE_SECONDS", 10.0)
    script = _partial_frame_child_script("time.sleep(0.5)\nos._exit(7)")

    with pytest.raises(ProcessTreeError, match="^child-exited-early:7$"):
        _launch_posix(script)


@pytest.mark.skipif(os.name == "nt", reason="POSIX pipe semantics")
def test_launch_reports_truncated_frame_when_child_keeps_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The exit grace is bounded: a child that stays up still gets a framing error."""
    monkeypatch.setattr(process_tree, "_CHILD_EXIT_GRACE_SECONDS", 0.2)
    # The child only exits once the parent closes its stdin during cleanup.
    script = _partial_frame_child_script("sys.stdin.buffer.read()\nos._exit(0)")

    with pytest.raises(
        ProcessTreeError, match="^control-protocol-error:truncated-frame$"
    ):
        _launch_posix(script)


class _FakeStartupInfo:
    def __init__(self, *, dwFlags: int = 0, wShowWindow: int = 0) -> None:  # noqa: N803
        self.dwFlags = dwFlags
        self.wShowWindow = wShowWindow


def test_windows_spawn_hides_the_child_console(monkeypatch: pytest.MonkeyPatch) -> None:
    """A console child of the windowless GUI must get a hidden console of its own.

    Exercised with mocks; the Win32 calls themselves only run on Windows.
    """
    popen = MagicMock()
    monkeypatch.setattr(process_tree, "_create_job_object", lambda: 1)
    monkeypatch.setattr(process_tree, "_set_job_limits", lambda _handle: None)
    monkeypatch.setattr(process_tree, "_assign_process_to_job", lambda _h, _pid: None)
    monkeypatch.setattr(process_tree.subprocess, "Popen", popen)
    monkeypatch.setattr(
        process_tree.subprocess, "STARTUPINFO", _FakeStartupInfo, raising=False
    )

    spawn_desktop_child(["child.exe"], platform_name="nt")

    kwargs = popen.call_args.kwargs
    create_new_console = 0x00000010
    create_new_process_group = 0x00000200
    create_breakaway_from_job = 0x01000000
    flags = kwargs["creationflags"]
    assert flags & create_new_console
    assert flags & create_new_process_group
    assert not flags & create_breakaway_from_job
    startupinfo = kwargs["startupinfo"]
    startf_useshowwindow = 0x00000001
    sw_hide = 0
    assert startupinfo.dwFlags & startf_useshowwindow
    assert startupinfo.wShowWindow == sw_hide


@pytest.mark.parametrize(("allow_breakaway", "flags"), [(False, 0x2000), (True, 0x2800)])
def test_kill_on_close_job_sets_its_limits(
    monkeypatch: pytest.MonkeyPatch, allow_breakaway: bool, flags: int,
) -> None:
    seen: list[int] = []
    kernel = MagicMock()
    kernel.SetInformationJobObject.side_effect = lambda _job, _class, info, _size: (
        seen.append(info._obj.BasicLimitInformation.LimitFlags) or True
    )
    monkeypatch.setattr(windows_job, "_kernel32", lambda: kernel)
    monkeypatch.setattr(windows_job, "_create_job_object", lambda: 7)

    windows_job.create_kill_on_close_job(allow_breakaway=allow_breakaway)

    assert seen == [flags]


def test_kill_on_close_job_is_used_and_closed_once(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple] = []
    monkeypatch.setattr(windows_job, "_create_job_object", lambda: 7)
    monkeypatch.setattr(windows_job, "_set_job_limits", lambda _handle, **_: None)
    monkeypatch.setattr(
        windows_job, "_assign_process_to_job", lambda handle, pid: calls.append(("assign", pid)),
    )
    monkeypatch.setattr(windows_job, "_terminate_job", lambda handle: calls.append(("terminate",)))
    monkeypatch.setattr(windows_job, "_close_handle", lambda handle: calls.append(("close",)))
    job = windows_job.create_kill_on_close_job(allow_breakaway=False)

    job.assign(41)
    job.terminate()
    job.close()
    job.close()
    job.terminate()

    assert calls == [("assign", 41), ("terminate",), ("close",)]
    with pytest.raises(ProcessTreeError, match="job-closed"):
        job.assign(42)


def test_kill_on_close_job_closes_its_handle_when_the_limits_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed: list[int] = []

    def refuse(_handle: object, **_: object) -> None:
        raise ProcessTreeError("set-job-limits-failed:5")

    monkeypatch.setattr(windows_job, "_create_job_object", lambda: 7)
    monkeypatch.setattr(windows_job, "_set_job_limits", refuse)
    monkeypatch.setattr(windows_job, "_close_handle", closed.append)

    with pytest.raises(ProcessTreeError, match="set-job-limits-failed"):
        windows_job.create_kill_on_close_job(allow_breakaway=False)
    assert closed == [7]


# Run inside the desktop job: a second job nested in it, without breakaway.
_NESTED_JOB_SCRIPT = r"""
import subprocess, sys
from servonaut.utils.windows_job import create_kill_on_close_job

assert sys.stdin.buffer.read(1) == b'g'
job = create_kill_on_close_job(allow_breakaway=False)
child = subprocess.Popen(
    [sys.executable, '-c',
     "import subprocess, sys, time\n"
     "sys.stdin.read(1)\n"
     "try:\n"
     "    subprocess.Popen([sys.executable, '-c', ''], creationflags=0x01000000)\n"
     "except OSError:\n"
     "    print('refused', flush=True)\n"
     "else:\n"
     "    print('escaped', flush=True)\n"
     "time.sleep(60)\n"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
)
job.assign(child.pid)
child.stdin.write(b'g')
child.stdin.flush()
breakaway = child.stdout.readline().decode().strip()
job.close()
child.wait(timeout=10)
print(breakaway, flush=True)
"""


@pytest.mark.skipif(sys.platform != "win32", reason="Native Windows Job Object execution")
def test_windows_native_nested_job_keeps_its_processes_and_ends_them() -> None:
    tree = spawn_desktop_child([sys.executable, "-c", _NESTED_JOB_SCRIPT], platform_name="win32")
    try:
        assert tree.stdin is not None and tree.stdout is not None
        tree.stdin.write(b"g")
        tree.stdin.flush()
        assert tree.stdout.readline().decode().strip() == "refused"
        assert tree.wait(timeout=20) == 0
    finally:
        tree.close()

