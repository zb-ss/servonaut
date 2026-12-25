"""The supervisor between the app and a connector."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time

import pytest

from servonaut.connectors import supervisor
from servonaut.connectors.supervisor import Process
from servonaut.connectors.transport import (
    SUPERVISOR_PATH,
    start_command,
    supervisor_command,
)

if sys.platform == "win32":
    # Not a mark: the lists of cases below name signals Windows does not have.
    pytest.skip(
        "the supervisor is POSIX; Windows uses a job object", allow_module_level=True,
    )

# As ``/bin/ps -axo pid=,ppid=,pgid=`` prints it on macOS.
_PS_OUTPUT = """\
    1     0     1
  312     1   312
40011   312 40011
40012 40011 40011
40013 40012 40013
40014     1 40011
40020     1 40020

"""


def test_ps_output_is_read():
    processes = supervisor.parse_ps(_PS_OUTPUT)
    assert len(processes) == 7
    assert processes[2] == Process(40011, 312, 40011)


def test_victims_are_the_descendants_and_the_group_led():
    processes = supervisor.parse_ps(_PS_OUTPUT)
    # 40014 left the tree but not the group.
    assert supervisor.select_victims(processes, 40011, True) == [40012, 40013, 40014]
    assert supervisor.select_victims(processes, 40011, False) == [40012, 40013]


def test_stat_line_with_brackets_in_the_name():
    line = b"41 (a) name ) S 7 9 9 0 -1 4194560"
    assert supervisor.parse_stat(41, line) == Process(41, 7, 9)


def test_ps_list_does_not_hold_ps_itself():
    mine = Process(os.getpid(), os.getppid(), os.getpgrp())
    listed = supervisor._list_ps()
    assert mine in listed
    assert [row for row in listed if row.ppid == os.getpid()] == []


@pytest.mark.parametrize("arguments", [
    [],
    ["{}", "x", "cmd"],
    ["not json", "--", "cmd"],
    ["[]", "--", "cmd"],
    ['{"v": 2, "lifeline_fd": 3, "grace": 1, "env": []}', "--", "cmd"],
    ['{"v": 1, "grace": 1, "env": []}', "--", "cmd"],
])
def test_wrong_arguments(arguments, capsys):
    assert supervisor.main(arguments) == 2
    assert "wrong arguments" in capsys.readouterr().err


class _Run:
    """A supervisor started as the app would, with a lifeline held here."""

    def __init__(self, command, env=None, keep=None, grace=0.2):
        read_end, self.lifeline = os.pipe()
        env = env or {}
        options = {"v": 1, "lifeline_fd": read_end, "grace": grace,
                   "env": sorted(env) if keep is None else keep}
        argv = (*supervisor_command(sys.executable, SUPERVISOR_PATH),
                json.dumps(options), "--", *command)
        self.process = subprocess.Popen(
            argv, env=env, pass_fds=(read_end,), start_new_session=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        os.close(read_end)

    def close(self):
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)
        self.process.communicate(timeout=10)
        if self.lifeline is not None:
            os.close(self.lifeline)

    def drop_lifeline(self):
        os.close(self.lifeline)
        self.lifeline = None


@pytest.fixture
def run():
    runs = []

    def start(command, **options):
        runs.append(_Run(command, **options))
        return runs[-1]

    yield start
    for started in runs:
        started.close()


def _python(code):
    return (sys.executable, "-I", "-c", code)


@pytest.mark.parametrize(("code", "expected"), [
    ("raise SystemExit(0)", 0),
    ("raise SystemExit(7)", 7),
    ("import os, signal; os.kill(os.getpid(), signal.SIGKILL)", 128 + signal.SIGKILL),
])
def test_exit_code_is_passed_on(run, code, expected):
    assert run(_python(code)).process.wait(timeout=10) == expected


def test_connector_that_cannot_start(run):
    started = run(("/nonexistent/connector",))
    _, errors = started.process.communicate(timeout=10)
    assert started.process.returncode == 127
    assert b"could not be started" in errors


def test_only_the_named_variables_reach_the_connector(run):
    code = "import os; print(sorted(k for k in os.environ if k.startswith('X_')))"
    started = run(_python(code), env={"X_KEPT": "1", "X_DROPPED": "2"}, keep=["X_KEPT"])
    output, _ = started.process.communicate(timeout=10)
    assert output.strip() == b"['X_KEPT']"


_STUBBORN = (
    "import signal, time, os; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
    "print(os.getpid(), flush=True); time.sleep(60)"
)


def _gone(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def _wait_gone(pid):
    deadline = time.monotonic() + 10
    while not _gone(pid):
        assert time.monotonic() < deadline, f"process {pid} is still there"
        time.sleep(0.01)


@pytest.mark.parametrize("stop", [
    lambda started: started.process.send_signal(signal.SIGTERM),
    lambda started: started.process.send_signal(signal.SIGINT),
    lambda started: started.process.send_signal(signal.SIGHUP),
    _Run.drop_lifeline,
], ids=["sigterm", "sigint", "sighup", "lifeline"])
def test_a_stop_ends_a_connector_that_ignores_sigterm(run, stop):
    started = run(_python(_STUBBORN))
    pid = int(started.process.stdout.readline())
    stop(started)
    started.process.wait(timeout=10)
    _wait_gone(pid)


_WITH_PS = """
import sys
sys.path.insert(0, sys.argv[1])
import supervisor
supervisor.list_processes = supervisor._list_ps
sys.exit(supervisor.main(sys.argv[2:]))
"""


def test_the_tree_is_ended_when_it_is_listed_with_ps(tmp_path):
    """The way macOS lists processes, run for real."""
    code = (
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'],"
        " start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "print(child.pid, flush=True); time.sleep(60)\n"
    )
    read_end, lifeline = os.pipe()
    options = {"v": 1, "lifeline_fd": read_end, "grace": 0.2, "env": []}
    started = subprocess.Popen(
        (*start_command(sys.executable, "-S", "-c", _WITH_PS), str(SUPERVISOR_PATH.parent),
         json.dumps(options), "--", *_python(code)),
        pass_fds=(read_end,), start_new_session=True, stdout=subprocess.PIPE,
    )
    os.close(read_end)
    try:
        child = int(started.stdout.readline())
        os.close(lifeline)
        started.wait(timeout=10)
        _wait_gone(child)
    finally:
        if started.poll() is None:
            os.killpg(started.pid, signal.SIGKILL)
            started.wait(timeout=10)
        started.stdout.close()


def test_processes_get_time_to_end_before_they_are_killed(run):
    code = (
        "import signal, sys, time\n"
        "def end(*_):\n"
        "    time.sleep(0.2); print('saved', flush=True); sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, end)\n"
        "print('ready', flush=True); time.sleep(60)\n"
    )
    started = run(_python(code), grace=5.0)
    assert started.process.stdout.readline() == b"ready\n"
    started.process.send_signal(signal.SIGTERM)
    output, _ = started.process.communicate(timeout=10)
    assert output == b"saved\n"
