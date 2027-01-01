"""Install the journeys' connector, and watch its processes.

The connector runs in a virtual environment of its own, made inside the test
root without installing anything: a ``.pth`` file adds the connector's source
and this run's packages (for the MCP SDK). The app starts a connector with an
environment built from nothing and with ``-I``, which would leave it outside
the e2e guard, so the same ``.pth`` file arms the guard from settings written
next to it.
"""

from __future__ import annotations

import json
import sys
import sysconfig
import time
import venv
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

import pytest

from e2e.harness.processes import armed_records, belongs_to_sandbox, stop_sandbox_pid
from e2e.harness.terminal import TerminalRun, run_in_terminal

FAMILY = "journeycloud"
TITLE = "Journey Cloud"
MODULE = "journey_cloud_connector"
_HERE = Path(__file__).resolve().parent
FOLDER = _HERE / MODULE
_SITECUSTOMIZE = _HERE.parent / "child_site" / "sitecustomize.py"
_ARM_MODULE = "journey_cloud_arm"
_GONE_TIMEOUT_SECONDS = 15.0
_GUARD_SETTINGS = tuple(f"SERVONAUT_E2E_{name}" for name in (
    "GUARD_LOG", "ARMED_LOG", "PROTECTED_DIRS", "ALLOWED_DIRS", "WRITE_ROOTS",
    "SPAWN_DIRS", "OWNER_PID", "OWNER_ROOT",
))

_ARM = """\
import importlib.util
import os

os.environ.update({settings})
_spec = importlib.util.spec_from_file_location("sitecustomize_e2e", {path!r})
_spec.loader.exec_module(importlib.util.module_from_spec(_spec))
"""


def arm_files(child_env: Mapping[str, str]) -> tuple[str, str]:
    """The two files that put an environment of its own inside the journey.

    Returns:
        A module that arms the e2e guard from the children's settings, and a
        ``.pth`` file that adds this run's packages and imports that module.

    The guard only: a connector talks to the address in its settings, so it
    needs none of the redirects of the app's own client libraries.
    """
    settings = {name: child_env[name] for name in _GUARD_SETTINGS}
    arm = _ARM.format(settings=json.dumps(settings), path=str(_SITECUSTOMIZE))
    # Every package folder of this run: a shared environment can add a second
    # one, and a ``.pth`` file in an added folder is not read again.
    shared = [entry for entry in sys.path if entry.endswith("site-packages")]
    return arm, "\n".join([*shared, f"import {_ARM_MODULE}"]) + "\n"


def install(directory: Path, child_env: Mapping[str, str], folder: Path = FOLDER) -> Path:
    """Make the connector's interpreter below *directory* and return its path.

    Args:
        child_env: The environment of the journey's children, whose guard
            settings the connector gets too.
        folder: The connector's package.
    """
    root = directory / "connector-venv"
    venv.EnvBuilder(symlinks=True, with_pip=False).create(root)
    packages = Path(sysconfig.get_path("purelib", vars={"base": str(root)}))
    arm, pth = arm_files(child_env)
    (packages / f"{_ARM_MODULE}.py").write_text(arm, encoding="utf-8")
    (packages / "journey_cloud.pth").write_text(f"{folder.parent}\n{pth}", encoding="utf-8")
    return root / "bin" / "python"


def add_account(
    command: Sequence[str], journey: Any, sandbox: Any, python: Path, api_url: str,
    account: Any, *settings: str, folder: Path = FOLDER,
) -> TerminalRun:
    """``connector run --keep`` for one account of the fake provider.

    The token is given as ``file:/path`` and the connector's name is typed, on a
    terminal, at the question whether to trust it.
    """
    token = sandbox.home / f"{account.label}.token"
    token.write_text(account.token, encoding="utf-8")
    values = [f"api_url={api_url}", f"token=file:{token}", *settings]
    result = run_in_terminal(
        [*command, "connector", "run", str(folder), "--python", str(python),
         *[word for value in values for word in ("--set", value)],
         "--keep", "--label", account.label],
        env=journey.child_env(sandbox), cwd=sandbox.base,
        until=lambda output: "to continue: " in output, keys=f"{FAMILY}\n".encode(),
        description=f"Add {account.label} of the connector",
    )
    assert result.returncode == 0, result.text
    return result


@pytest.fixture
def forget_connectors(journey: Any) -> Iterator[None]:
    """What an in-process app registered must not reach the next journey."""
    yield
    from servonaut.config.schema import AppConfig
    from servonaut.connectors import registration

    registration.shutdown()
    off = AppConfig()
    off.connectors.enabled = False
    registration.sync(off)


@dataclass(frozen=True)
class Started:
    """One start of the connector, and the supervisor it ran under."""

    pid: int
    supervisor: int


def started(armed_log: Path) -> list[Started]:
    """Every connector process that has run so far, ended or not."""
    return [
        Started(record["pid"], record["ppid"])
        for record in armed_records(armed_log)
        if MODULE in record.get("cmdline", [])
    ]


def running(processes: list[Started], sandbox_root: Path) -> list[int]:
    pids = [pid for item in processes for pid in (item.pid, item.supervisor)]
    return [pid for pid in pids if belongs_to_sandbox(pid, sandbox_root)]


def wait_until(predicate: Callable[[], Any], what: str,
               timeout: float = _GONE_TIMEOUT_SECONDS) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {timeout:.0f}s waiting for {what}")
        time.sleep(0.05)


def wait_until_gone(armed_log: Path, sandbox_root: Path) -> None:
    """Fail unless every connector and supervisor ends; stop what is left."""
    processes = started(armed_log)
    assert processes, "no connector process ever ran"
    try:
        wait_until(lambda: not running(processes, sandbox_root), "the connector to end")
    finally:
        for pid in running(processes, sandbox_root):
            stop_sandbox_pid(pid, sandbox_root=sandbox_root)
