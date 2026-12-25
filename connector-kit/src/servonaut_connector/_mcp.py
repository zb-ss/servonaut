"""All of MCP: a low-level server on standard input and output."""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
from io import TextIOWrapper
from typing import TYPE_CHECKING, Any, BinaryIO

import anyio
import mcp
import mcp.server.stdio
import mcp.types as types
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.models import InitializationOptions

from servonaut_connector import _stdio

if TYPE_CHECKING:
    from servonaut_connector._connector import Connector

_LIBRARY = os.path.dirname(mcp.__file__) + os.sep


def _quiet_libraries() -> None:
    """The libraries log messages and headers. Nothing of that may be written."""
    for name in ("mcp", "httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.CRITICAL + 1)
    # Parts of the SDK log on the root logger.
    logging.getLogger().addFilter(lambda record: not record.pathname.startswith(_LIBRARY))


def _tool(name: str, description: str, schema: dict, effect: str | None) -> types.Tool:
    hints = types.ToolAnnotations(
        readOnlyHint=effect == "read", destructiveHint=effect == "write",
    )
    return types.Tool(name=name, description=description, inputSchema=schema, annotations=hints)


def _result(data: dict, failed: bool) -> types.CallToolResult:
    text = types.TextContent(type="text", text=json.dumps(data, ensure_ascii=False))
    return types.CallToolResult(content=[text], structuredContent=data, isError=failed)


def build(connector: "Connector") -> Server:
    """The server of one connector."""
    manifest = connector._manifest
    server: Server = Server(manifest.family, version=manifest.version)

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return [_tool(name, *described) for name, described in connector._tool_list().items()]

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        if name == "servonaut_describe":  # at once, even while another call runs
            return _result(*connector._call(name, {}))
        gone = threading.Event()
        try:
            answer = await anyio.to_thread.run_sync(
                connector._call, name, arguments or {}, gone, abandon_on_cancel=True,
            )
        except anyio.get_cancelled_exc_class():
            gone.set()
            raise
        return _result(*answer)

    return server


async def _serve(connector: "Connector", streams: tuple[BinaryIO, BinaryIO]) -> None:
    server = build(connector)
    manifest = connector._manifest
    stdin = anyio.wrap_file(TextIOWrapper(streams[0], encoding="utf-8", errors="replace"))
    stdout = anyio.wrap_file(TextIOWrapper(streams[1], encoding="utf-8", newline="\n"))
    async with mcp.server.stdio.stdio_server(stdin, stdout) as (read, write):
        options = InitializationOptions(
            server_name=manifest.family, server_version=manifest.version,
            capabilities=server.get_capabilities(NotificationOptions(), {}),
        )
        await server.run(read, write, options)


def serve(connector: "Connector", streams: tuple[BinaryIO, BinaryIO]) -> None:
    """Serve until standard input closes."""
    _quiet_libraries()
    anyio.run(_serve, connector, streams)
    # A thread of the author's, or a call that still hangs, would keep the
    # process alive although the app has gone.
    if _stdio.threads_left() or connector._busy():
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(0)
