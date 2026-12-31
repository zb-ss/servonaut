"""What a connector sends must not reach the log through the MCP library."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

from servonaut.connectors import log_privacy

_ROOT = Path(__file__).resolve().parents[2]
_WRAPPER = Path(__file__).with_name("log_connector.py")
# One session against the wrapper, logged as the app logs. A process of its
# own: the log setup replaces the handlers of the whole interpreter.
_SESSION = """
import asyncio, contextlib, sys
from dataclasses import replace
from pathlib import Path
from servonaut.utils.logging_setup import configure_rotating_log
from servonaut.connectors import log_privacy
from servonaut.connectors.transport import start_command
from tests.connectors.session_setup import spec, started

folder, wrapper, debug, guarded = sys.argv[1:]
configure_rotating_log(Path(folder), debug=debug == "debug")
if guarded != "guarded":
    log_privacy.connector_records = contextlib.nullcontext
    from servonaut.connectors import session
    session.connector_records = contextlib.nullcontext

async def main():
    launch = replace(
        spec("log", Path(folder)),
        argv=start_command(sys.executable, wrapper, "log"),
    )
    async with started(launch) as (session, _):
        await session.call("servonaut_list_servers", {}, 20)

asyncio.run(main())
"""


def _log_of(tmp_path: Path, debug: str, guarded: str) -> str:
    env = {
        **os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path),
        "PYTHONPATH": os.pathsep.join((str(_ROOT / "src"), str(_ROOT))),
    }
    done = subprocess.run(
        [sys.executable, "-c", _SESSION, str(tmp_path), str(_WRAPPER), debug, guarded],
        env=env, cwd=_ROOT, capture_output=True, encoding="utf-8", errors="replace",
        timeout=90,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    log = (tmp_path / "servonaut.log").read_text(encoding="utf-8")
    return log + done.stderr + done.stdout


@pytest.mark.parametrize("debug", ["plain", "debug"])
def test_the_log_holds_nothing_a_connector_sent(tmp_path: Path, debug: str) -> None:
    log = _log_of(tmp_path, debug, "guarded")

    assert "ZQMARK" not in log
    assert "The MCP library had a problem with a connector (session:" in log


@pytest.mark.parametrize("debug", ["plain", "debug"])
def test_without_the_guard_the_library_logs_it(tmp_path: Path, debug: str) -> None:
    """Shows the test above can fail; if this fails, the library changed."""
    assert "ZQMARK" in _log_of(tmp_path, debug, "unguarded")


def _record(path: str) -> logging.LogRecord:
    return logging.getLogger("x").makeRecord(
        "x", logging.WARNING, path, 7, "said %s", ("ZQMARK",), None,
    )


def test_only_library_records_of_a_connector_session_are_changed() -> None:
    library = f"{log_privacy._library_folder()}shared{os.sep}session.py"
    ours = str(_ROOT / "src" / "servonaut" / "mcp" / "server.py")

    with log_privacy.connector_records():
        with log_privacy.connector_records():  # twice does no harm
            inside, own = _record(library), _record(ours)
    outside = _record(library)

    assert "ZQMARK" not in inside.getMessage()
    assert own.getMessage() == outside.getMessage() == "said ZQMARK"
