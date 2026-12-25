"""How the connector behaves as a process."""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any, Optional

from servonaut.connectors.errors import ConnectorRefused
from servonaut.connectors.launch import LaunchSpec
from servonaut.connectors.suite.bench import Bench, Listed
from servonaut.connectors.suite.checks.base import (
    FAKE, LIVE, Check, Outcome, failed, passed, skipped,
)
from servonaut.connectors.suite.fake import end_group
from servonaut.connectors.transport import ProcessInfo
from servonaut.providers.contract import ErrorCode, ProviderError

# How long a child of an ended connector is waited for.
_CHILD_SECONDS = 1.0
_POLL_SECONDS = 0.05
_NO_LISTING = "It does not list without this, so it can't be judged."


async def package(bench: Bench) -> Outcome:
    visit = await bench.visit()
    if not visit.started:
        return skipped("It did not start.")
    written = bench.written()
    if written:
        return failed(f"It wrote {bench.clean(written[0], 200)} into its own package folder.")
    return passed()


async def twice(bench: Bench) -> Outcome:
    visit = await bench.visit()
    if visit.listed is None or visit.listed.listing is None:
        return skipped(_NO_LISTING)
    home = bench.folder()
    spec = await bench.spec(home=home)
    try:
        async with bench.connector(spec) as first, bench.connector(spec) as second:
            for _round in range(2):
                both = await asyncio.gather(
                    bench.list_in(spec, first, Listed(ProcessInfo())),
                    bench.list_in(spec, second, Listed(ProcessInfo())),
                )
                for listed in both:
                    if listed.listing is None:
                        raise ProviderError(ErrorCode.INTERNAL, listed.error)
    except (ConnectorRefused, ProviderError) as exc:
        return failed(
            "Two copies ran at the same time and one failed afterwards: "
            f"{bench.clean(str(exc), 200)}"
        )
    return passed()


def _hello(number: Optional[int], method: str, params: dict) -> bytes:
    message: Any = {"jsonrpc": "2.0", "method": method, "params": params}
    if number is not None:
        message["id"] = number
    return json.dumps(message).encode("utf-8") + b"\n"


async def _greet(process: asyncio.subprocess.Process) -> None:
    """The start of a session, by hand: the process must stay ours to watch."""
    assert process.stdin is not None and process.stdout is not None
    start = {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "servonaut", "version": "1"},
    }
    process.stdin.write(_hello(0, "initialize", start))
    while json.loads(await process.stdout.readline() or b"null").get("id") != 0:
        pass
    process.stdin.write(_hello(None, "notifications/initialized", {}))
    await process.stdin.drain()


async def _group_is_left(group: int) -> bool:
    deadline = asyncio.get_running_loop().time() + _CHILD_SECONDS
    while asyncio.get_running_loop().time() < deadline:
        try:
            os.killpg(group, 0)
        except ProcessLookupError:
            return False
        await asyncio.sleep(_POLL_SECONDS)
    return True


async def _close(process: asyncio.subprocess.Process, seconds: float) -> Outcome:
    """Close the connection and see what is left."""
    assert process.stdin is not None and process.stdout is not None
    process.stdin.close()
    try:
        # Its output is read on, so that a full pipe does not hold it.
        await asyncio.wait_for(
            asyncio.gather(process.stdout.read(), process.wait()), seconds,
        )
    except asyncio.TimeoutError:
        if process.returncode is None:
            return failed(
                f"It was still running {seconds:g} s after the app closed the connection."
            )
    if os.name == "posix" and await _group_is_left(process.pid):
        return failed("A program it had started was still running after it ended.")
    return passed()


async def _watched_end(spec: LaunchSpec, start: float, stop: float) -> Outcome:
    process = await asyncio.create_subprocess_exec(
        *spec.argv, env=dict(spec.env), cwd=spec.cwd, limit=16 << 20,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL, start_new_session=os.name == "posix",
    )
    try:
        await asyncio.wait_for(_greet(process), start)
        return await _close(process, stop)
    except (asyncio.TimeoutError, ValueError, AttributeError, ConnectionError):
        return skipped("It did not answer the start of a session.")
    finally:
        end_group(process)
        await process.wait()


async def ends(bench: Bench) -> Outcome:
    if not (await bench.visit()).started:
        return skipped("It did not start.")
    return await _watched_end(
        await bench.spec(), bench.limits.start_timeout_seconds,
        bench.limits.transport.stop_grace_seconds,
    )


CHECKS = (
    Check(
        "process.package", "A file written into the package folder.",
        "An update replaces that folder, and it may be read only.",
        "Write only below HOME and the temporary folder.", package, FAKE + LIVE,
    ),
    Check(
        "process.twice", "Two processes of one account that break each other's files.",
        "The app and a command can run the same account at the same time.",
        "Write files in the private folder to a temporary name, then rename them.", twice,
    ),
    Check(
        "process.ends", "A connector, or a program it started, that stays running.",
        "The app ends it by force, and what it was doing is cut off.",
        "End when standard input closes, and stop the programs you started.", ends,
        FAKE + LIVE,
    ),
)
