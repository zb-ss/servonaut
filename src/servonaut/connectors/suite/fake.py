"""The stand-in for the provider: ``tests/fake_api.py``, run as a process.

Its first line of output is ``{"url": ..., "accounts": [{variable: value}]}``;
it ends when its input closes.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import signal
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List
from urllib.parse import urlsplit

from servonaut.connectors.text import outside_text

_STOP_SECONDS = 2.0
_LINE_MAX = 1 << 20
_LAST_LINES = 5
_MISSING_MODULE = re.compile(r"ModuleNotFoundError: No module named '([\w.]{1,100})'")
# Values with these are read from the computer's variables or files.
_REFERENCES = ("$", "file:")


class FakeError(Exception):
    """The stand-in could not be used; not a finding about the connector."""


@dataclass(frozen=True)
class Fake:
    url: str
    accounts: List[Dict[str, str]]


def _environment(home: Path) -> Dict[str, str]:
    env = {"PATH": os.defpath, "HOME": str(home), "USERPROFILE": str(home)}
    if os.name == "nt":
        env.update({
            name: os.environ[name] for name in ("SYSTEMROOT", "TEMP", "TMP")
            if name in os.environ
        })
    return env


def _parsed(line: bytes) -> Fake:
    try:
        told: Any = json.loads(line)
        url, accounts = told["url"], told["accounts"]
        address = urlsplit(url)
        local = address.scheme == "http" and address.hostname == "127.0.0.1"
    except (ValueError, TypeError, KeyError, AttributeError):
        raise FakeError(
            'Its first line is not {"url": ..., "accounts": [...]}.'
        ) from None
    if not local:
        raise FakeError("Its address is not http://127.0.0.1:<port>.")
    if not (isinstance(accounts, list) and accounts and all(map(_is_account, accounts))):
        raise FakeError(
            "Its accounts are not lists of variables with plain values; a value may "
            "not begin with $ or file:."
        )
    return Fake(url, accounts)


def _is_account(account: object) -> bool:
    return isinstance(account, dict) and all(
        isinstance(value, str) and not value.startswith(_REFERENCES)
        for value in account.values()
    )


def end_group(process: asyncio.subprocess.Process) -> None:
    """Kill the process and what it started, if anything of it is still there.

    Once it was waited for and its group is empty, the number may be another
    program's, so nothing is sent then.
    """
    with contextlib.suppress(ProcessLookupError, PermissionError):
        if os.name != "posix":
            if process.returncode is None:
                process.kill()
            return
        if process.returncode is not None:
            os.killpg(process.pid, 0)  # raises when nobody is left
        os.killpg(process.pid, signal.SIGKILL)


async def _end(process: asyncio.subprocess.Process) -> None:
    assert process.stdin is not None
    process.stdin.close()
    try:
        await asyncio.wait_for(process.wait(), _STOP_SECONDS)
    except asyncio.TimeoutError:
        pass
    finally:
        # Also its children, and also when this is being cancelled.
        end_group(process)


def _last_lines(errors: Any) -> str:
    errors.seek(0)
    lines = errors.read()[-4000:].decode("utf-8", "replace").splitlines()
    kept = [outside_text(line, 200) for line in lines if line.strip()][-_LAST_LINES:]
    return " Its last lines: " + " | ".join(kept) if kept else ""


@contextlib.asynccontextmanager
async def started_fake(
    python: str, script: Path, home: Path, timeout: float, install: str = "",
) -> AsyncIterator[Fake]:
    """Run the stand-in while the block lasts.

    *install* is the command named when a package of the project is missing.

    Raises:
        FakeError: It is not there, did not start or said something else.
    """
    if not script.is_file():
        raise FakeError(
            f"There is no {script}. It is the stand-in for the provider that the "
            "checks run against."
        )
    with tempfile.TemporaryFile() as errors:
        try:
            process = await asyncio.create_subprocess_exec(
                python, "-E", "-s", "-X", "utf8", "-u", "-B", str(script),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=errors, env=_environment(home), cwd=home, limit=_LINE_MAX,
                start_new_session=os.name == "posix",
            )
        except OSError as exc:
            raise FakeError(f"{script.name} could not be run: {exc.strerror}.") from None
        try:
            yield await _first_line(process, script, errors, timeout, install)
        finally:
            await _end(process)


async def _first_line(
    process: asyncio.subprocess.Process, script: Path, errors: Any, timeout: float, install: str,
) -> Fake:
    assert process.stdout is not None
    try:
        line = await asyncio.wait_for(process.stdout.readline(), timeout)
        if line:
            return _parsed(line)
        reason = "It ended without saying where it listens."
    except asyncio.TimeoutError:
        reason = f"It said nothing within {timeout:g} seconds."
    except (ValueError, FakeError) as exc:
        reason = str(exc)
    last = _last_lines(errors)
    missing = _MISSING_MODULE.search(last) if install else None
    if missing:  # the usual reason: the project was not installed, or not completely
        raise FakeError(
            f"{script.name} did not start: Python does not find the module {missing.group(1)}. Install the "
            f"project's packages with `{install}` in the connector's folder, then try again.")
    raise FakeError(f"{script.name} did not start. {reason}{last}")
