"""A connector written with the MCP SDK, as a third party would write one.

It serves the accounts of the fake provider's HTTP API (see
``e2e/harness/fake_providers/contract.py``). The app starts it with the
account's settings as environment variables and speaks MCP over stdio.

With ``JOURNEY_CLOUD_LINGER`` set to ``true`` it does not end when the app
closes the connection, so that only the app's own cleanup can end it.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Optional

from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult

VERSION = "1.0.0"
CAPABILITIES = ["list", "state", "power.start", "power.stop", "power.reboot", "tools"]
_TIMEOUT_SECONDS = 10
# Longer than any journey waits, and still not for ever.
_LINGER_SECONDS = 120
_CODES = {401: "auth_failed", 404: "not_found", 503: "provider_unavailable"}

server = FastMCP("journeycloud", log_level="WARNING")


class _Failed(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _request(method: str, path: str) -> dict[str, Any]:
    request = urllib.request.Request(
        os.environ["JOURNEY_CLOUD_URL"] + path, method=method,
        headers={"Authorization": f"Bearer {os.environ['JOURNEY_CLOUD_TOKEN']}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        raise _Failed(_CODES.get(exc.code, "internal"), f"The API answered {exc.code}.") from None
    except (urllib.error.URLError, TimeoutError):
        raise _Failed("provider_unavailable", "The API did not answer.") from None


def _answer(data: dict[str, Any]) -> CallToolResult:
    return CallToolResult(content=[], structuredContent=data)


async def _ask(method: str, path: str) -> dict[str, Any]:
    return await asyncio.to_thread(_request, method, path)


def _failure(exc: _Failed) -> CallToolResult:
    return CallToolResult(
        content=[], isError=True,
        structuredContent={"error": {"code": exc.code, "message": str(exc)}},
    )


@server.tool(name="servonaut_describe")
async def describe() -> CallToolResult:
    return _answer({
        "contract": 1, "family": "journeycloud", "version": VERSION,
        "capabilities": CAPABILITIES,
    })


@server.tool(name="servonaut_list_servers")
async def list_servers(cursor: Optional[str] = None) -> CallToolResult:
    try:
        return _answer(await _ask("GET", "/servers"))
    except _Failed as exc:
        return _failure(exc)


@server.tool(name="servonaut_server_state")
async def server_state(id: str) -> CallToolResult:  # noqa: A002 - the contract's name
    try:
        return _answer(await _ask("GET", f"/servers/{id}"))
    except _Failed as exc:
        return _failure(exc)


@server.tool(name="servonaut_power")
async def power(id: str, action: str) -> CallToolResult:  # noqa: A002
    try:
        await _ask("POST", f"/servers/{id}/actions/{action}")
    except _Failed as exc:
        return _failure(exc)
    return _answer({"accepted": True})


@server.tool(name="hard_restart", description="Restart a server without asking it.")
async def hard_restart(id: str) -> CallToolResult:  # noqa: A002 - as the API names it
    """A tool of this connector's own, beside the contract's."""
    try:
        await _ask("POST", f"/servers/{id}/actions/reboot")
    except _Failed as exc:
        return _failure(exc)
    return _answer({"restarted": id})


def main() -> None:
    server.run("stdio")
    if os.environ.get("JOURNEY_CLOUD_LINGER") == "true":
        time.sleep(_LINGER_SECONDS)


if __name__ == "__main__":
    main()
