"""A started hostile connector, as the session and backend tests use it."""

from __future__ import annotations

import contextlib
import os
import sys
from dataclasses import replace
from pathlib import Path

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
