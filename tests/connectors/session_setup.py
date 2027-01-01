"""A started hostile connector, as the session and backend tests use it."""

from __future__ import annotations

import contextlib
import os
import sys
import sysconfig
import venv
from dataclasses import replace
from pathlib import Path
from typing import Sequence

import pytest

from servonaut.config.schema import AppConfig
from servonaut.connectors.launch import LaunchSpec
from servonaut.connectors.limits import HostLimits, limits_from
from servonaut.connectors.manifest import Manifest
from servonaut.connectors.session import open_session
from servonaut.connectors.transport import (
    SUPERVISOR_PATH,
    ProcessInfo,
    TransportLimits,
    start_command,
)

HOSTILE = Path(__file__).with_name("hostile_connector.py")
CAPABILITIES = frozenset(("list", "state", "power.start", "power.stop", "power.reboot"))
# Generous, so that a loaded machine does not fail a passing run.
BOUND = 20.0

MANIFEST = Manifest(
    contract=1, id="acme/hostile", family="hostile", title="Hostile", version="1.0.0",
    summary="Misbehaves.", license="MIT", source="https://example.test/x",
    capabilities=CAPABILITIES, python_requires=">=3.10", module="hostile",
    settings=(), tools=(), hosts=("example.test",),
)


def limits(**changes) -> HostLimits:
    transport = changes.pop(
        "transport", TransportLimits(stop_grace_seconds=1.0, kill_grace_seconds=2.0),
    )
    return replace(
        limits_from(AppConfig()), transport=transport,
        **{"start_timeout_seconds": BOUND, **changes},
    )


def _system() -> dict:
    """What Python on Windows can't start without."""
    name = "SYSTEMROOT"
    return {name: os.environ[name]} if name in os.environ else {}


def spec(case: str, folder: Path, *, secrets=(), notices=(), **env: str) -> LaunchSpec:
    return LaunchSpec(
        family="hostile", account="lab", uid="0" * 32,
        argv=start_command(sys.executable, str(HOSTILE), case),
        env={**_system(), "PATH": os.defpath, "HOSTILE_STARTS": "1", **env}, cwd=folder,
        secrets=secrets, hosts=(), fingerprint="made-up", manifest=MANIFEST,
        notices=notices,
    )


_HOSTILE_MODULE = """\
import os
import runpy
import sys

os.environ["HOSTILE_STARTS"] = "1"
if {starts!r}:
    with open({starts!r}, "a", encoding="utf-8") as handle:
        handle.write("started\\n")
sys.argv = [{script!r}, {case!r}]
runpy.run_path({script!r}, run_name="__main__")
"""


def hostile_environment(root: Path, case: str = "good", starts: str = "") -> str:
    """An environment whose module ``hostile`` is the connector, and its Python.

    A real environment, so that it is started the same way on every system.

    Args:
        starts: A file that gets a line each time the connector starts.
    """
    venv.EnvBuilder(with_pip=False, symlinks=os.name != "nt").create(root)
    paths = {"base": str(root), "platbase": str(root)}
    module = Path(sysconfig.get_path("purelib", vars=paths)) / "hostile.py"
    module.write_text(
        _HOSTILE_MODULE.format(starts=starts, script=str(HOSTILE), case=case),
        encoding="utf-8",
    )
    folder, name = ("Scripts", "python.exe") if os.name == "nt" else ("bin", "python")
    return str(root / folder / name)


def borrow_libraries(root: Path, folders: Sequence[Path], names: Sequence[str]) -> None:
    """Put *folders* and the packages *names* of the tests on the path of an environment.

    Nothing is downloaded. Skips the test when one of the packages is missing.
    """
    paths = {"base": str(root), "platbase": str(root)}
    libraries = [pytest.importorskip(name) for name in names]
    found = dict.fromkeys(str(Path(item.__file__).parents[1]) for item in libraries)
    if os.name == "nt":  # pywin32, which mcp needs, has a path file of its own
        lines = [f"import site; site.addsitedir({path!r})" for path in found]
    else:
        lines = list(found)
    site = Path(sysconfig.get_path("purelib", vars=paths))
    (site / "borrowed.pth").write_text(
        "\n".join([*map(str, folders), *lines]) + "\n", encoding="utf-8",
    )


def child_environment(home: Path, *python_path: Path) -> dict:
    """The environment of a Python a test starts, with a home of its own."""
    return {
        **_system(), "PATH": os.defpath, "HOME": str(home), "USERPROFILE": str(home),
        "PYTHONPATH": os.pathsep.join(map(str, python_path)),
    }


@contextlib.asynccontextmanager
async def started(launch: LaunchSpec, host_limits=None, info=None):
    """The session; its process has ended when the block is left."""
    info = info if info is not None else ProcessInfo()
    async with open_session(
        launch, MANIFEST, host_limits or limits(), info, supervisor=SUPERVISOR_PATH,
    ) as session:
        try:
            yield session, info
        finally:
            pid = info.pid
    assert info.returncode is not None, f"process {pid} is still running"


class SessionCaller:
    """What the host does for a backend, without its pool: one open session."""

    def __init__(self, session) -> None:
        self._session = session

    async def call(self, launch, tool, arguments, timeout):
        return await self._session.call(tool, arguments, timeout)
