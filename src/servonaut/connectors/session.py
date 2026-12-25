"""One running connector: its start checks and its calls.

Everything a connector answers is checked here before it goes on. An error the
MCP client raises is turned into the app's own words, because its text can
quote what the connector sent.
"""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import (
    Any, AsyncIterator, Dict, FrozenSet, Iterator, Mapping, NoReturn, Optional, Tuple,
)

import anyio
import mcp.types as types
from mcp import ClientSession, McpError

from servonaut.connectors import rules
from servonaut.connectors.errors import (
    ConnectorRefused,
    NoAnswer,
    NoAnswerInTime,
    error_code,
    shown,
)
from servonaut.connectors.launch import LaunchSpec
from servonaut.connectors.limits import HostLimits
from servonaut.connectors.log_privacy import connector_records
from servonaut.connectors.manifest import Manifest
from servonaut.connectors.text import outside_text
from servonaut.connectors.transport import ProcessInfo, open_transport
from servonaut.providers.contract import CONTRACT_VERSION, ErrorCode, ProviderError

DESCRIBE = "servonaut_describe"
LIST_SERVERS = "servonaut_list_servers"
SERVER_STATE = "servonaut_server_state"
POWER = "servonaut_power"
CONTRACT_TOOLS = (DESCRIBE, LIST_SERVERS, SERVER_STATE, POWER)
OUTPUT_SCHEMA_WARNING = "It declares an output schema, which it should not."
# What the client reports when no answer arrived, its own deadline included.
_LOST_CODES = (types.CONNECTION_CLOSED, 408)
_CLOSED = (anyio.ClosedResourceError, anyio.BrokenResourceError, anyio.EndOfStream)
_VERSION_MAX = 32
# More capabilities than there are; the rest of a longer list is not read.
_DESCRIBED_MAX = 64


@dataclass(frozen=True)
class ToolAnswer:
    """What one of a connector's own tools answered, as it came."""

    data: Optional[dict]
    texts: Tuple[str, ...]
    dropped: int  # parts that are not text


@dataclass(frozen=True)
class Described:
    """What a started connector turned out to be."""

    protocol: str
    version: str
    capabilities: FrozenSet[str]  # in the manifest, described, and known
    tools: FrozenSet[str]
    warnings: Tuple[str, ...]  # for a check report


def _capability_of(tool: str, arguments: Mapping[str, Any]) -> Optional[str]:
    """The capability a contract call needs; None for every other tool."""
    if tool == POWER:
        return f"power.{arguments.get('action')}"
    return {LIST_SERVERS: "list", SERVER_STATE: "state"}.get(tool)


def _needed_tools(capabilities: FrozenSet[str]) -> FrozenSet[str]:
    needed = {DESCRIBE}
    for capability, tool in (("list", LIST_SERVERS), ("state", SERVER_STATE)):
        if capability in capabilities:
            needed.add(tool)
    if any(name.startswith("power.") for name in capabilities):
        needed.add(POWER)
    return frozenset(needed)


class ConnectorSession:
    """Calls to one connector process. Made by :func:`open_session`."""

    described: Described

    def __init__(
        self, client: ClientSession, spec: LaunchSpec, manifest: Manifest,
        limits: HostLimits, info: ProcessInfo,
    ) -> None:
        self._client = client
        self._spec = spec
        self._manifest = manifest
        self._limits = limits
        self._info = info
        self._declared: Dict[str, dict] = {}  # tool -> what it says about itself

    # -- start -------------------------------------------------------------

    async def start(self) -> Described:
        """Run the start checks within ``start_timeout_seconds``.

        Raises:
            ConnectorRefused: The connector is not the one it has to be.
            ProviderError: It did not start. Never a ``NoAnswer``: nothing
                that was asked for has been sent yet.
        """
        seconds = self._limits.start_timeout_seconds
        try:
            self.described = await asyncio.wait_for(self._checks(), seconds)
        except asyncio.TimeoutError:
            raise ProviderError(
                ErrorCode.PROVIDER_UNAVAILABLE,
                f"{self._manifest.title} did not start within {seconds:g} seconds.",
            ) from None
        except ProviderError as exc:
            raise _not_started(self._manifest, exc) from None
        return self.described

    async def _checks(self) -> Described:
        try:
            initialized = await self._client.initialize()
            tools, declared_schema = await self._tool_names()
        except RuntimeError:  # the client refuses a protocol it does not know
            raise self._refused("protocol", "speaks an MCP version the app does not") from None
        except (McpError, ValueError, *_CLOSED) as exc:
            self._lost(exc)
        missing = _needed_tools(self._manifest.capabilities) - tools
        if missing:
            raise self._refused("tools", "does not offer the tools its manifest needs")
        answer = await self._request(DESCRIBE, {}, self._limits.start_timeout_seconds)
        warnings = [OUTPUT_SCHEMA_WARNING] * declared_schema
        return self._checked(
            answer, str(initialized.protocolVersion), tools, warnings,
        )

    async def _tool_names(self) -> Tuple[FrozenSet[str], bool]:
        """The connector's tools, and whether one declares an output schema."""
        limit = self._limits.max_tools + len(CONTRACT_TOOLS)
        names: set = set()
        declared_schema = False
        cursor: Optional[str] = None
        for _page in range(limit):
            page = await self._client.list_tools(
                params=types.PaginatedRequestParams(cursor=cursor) if cursor else None,
            )
            if len(page.tools) > limit:
                raise self._refused("tools", "offers more tools than the app accepts")
            names.update(tool.name for tool in page.tools)
            self._declared.update({
                tool.name: {"description": tool.description, "inputSchema": tool.inputSchema}
                for tool in page.tools
            })
            declared_schema |= any(tool.outputSchema is not None for tool in page.tools)
            cursor = page.nextCursor
            if len(names) > limit or not cursor:
                break
        if len(names) > limit or cursor:
            raise self._refused("tools", "offers more tools than the app accepts")
        return frozenset(names), declared_schema

    def _checked(
        self, answer: Mapping[str, Any], protocol: str, tools: FrozenSet[str],
        warnings: list,
    ) -> Described:
        contract = answer.get("contract")
        if type(contract) is not int or contract != CONTRACT_VERSION:
            raise self._refused("contract", "is made for another contract version")
        if answer.get("family") != self._manifest.family:
            raise self._refused("family", "says it is another connector")
        described = answer.get("capabilities")
        listed = described[:_DESCRIBED_MAX] if isinstance(described, list) else []
        named = {item for item in listed if isinstance(item, str)}
        version = shown(answer.get("version"), self._spec.secrets)
        version = outside_text(version, _VERSION_MAX)
        if version != self._manifest.version:
            warnings.append("Its version differs from the one in its manifest.")
        return Described(
            protocol=protocol, version=version, tools=tools, warnings=tuple(warnings),
            capabilities=self._manifest.capabilities & named & rules.CAPABILITIES,
        )

    def _refused(self, reason: str, what: str) -> ConnectorRefused:
        return ConnectorRefused(reason, f"{self._manifest.title} {what}.")

    # -- calls -------------------------------------------------------------

    async def call(self, tool: str, arguments: Dict[str, Any], timeout: float) -> dict:
        """The structured answer of one call, sent once.

        Raises:
            NoAnswer: No answer to rely on came back.
            ProviderError: The connector reports a failure, or does not have
                what the call needs.
        """
        capability = _capability_of(tool, arguments)
        missing = capability is not None and capability not in self.described.capabilities
        if missing or tool not in self.described.tools:
            raise ProviderError(
                ErrorCode.UNSUPPORTED, f"{self._manifest.title} can't do this.",
            )
        return await self._request(tool, arguments, timeout)

    async def answer(
        self, tool: str, arguments: Dict[str, Any], timeout: float,
    ) -> types.CallToolResult:
        """A result as it came: no capability check and no cleaning.

        For the connector tests, which judge the connector and not the app.
        Nothing it returns may be shown.
        """
        return await self._send_request(tool, arguments, timeout)

    async def call_tool(
        self, tool: str, arguments: Dict[str, Any], timeout: float,
    ) -> ToolAnswer:
        """One call of one of the connector's own tools, sent once.

        Unlike :meth:`call`, an answer of text only is an answer.

        Raises:
            NoAnswer: No answer to rely on came back.
            ProviderError: The tool failed, or there is no such tool.
        """
        self._require_own(tool)
        result = await self._send_request(tool, arguments, timeout)
        texts = tuple(
            item.text for item in result.content if isinstance(item, types.TextContent)
        )
        if result.isError:
            self._raise_tool_failure(result.structuredContent, texts)
        data = result.structuredContent
        return ToolAnswer(
            data if isinstance(data, dict) else None, texts, len(result.content) - len(texts),
        )

    async def tool_info(
        self, tool: str, arguments: Dict[str, Any], timeout: float,
    ) -> dict:
        """What the connector says about one of its own tools. Sends nothing."""
        self._require_own(tool)
        return self._declared[tool]

    def _require_own(self, tool: str) -> None:
        if (
            "tools" not in self.described.capabilities
            or tool in CONTRACT_TOOLS
            or tool not in self.described.tools
        ):
            raise ProviderError(
                ErrorCode.UNSUPPORTED, f"{self._manifest.title} has no such tool.",
            )

    def _raise_tool_failure(self, content: Any, texts: Tuple[str, ...]) -> NoReturn:
        """A tool may report its failure as the contract does, or in words only."""
        if isinstance(content, dict) and isinstance(content.get("error"), dict):
            self._raise_reported(content)
        raise ProviderError(
            ErrorCode.INTERNAL,
            shown(" ".join(texts), self._spec.secrets)
            or f"{self._manifest.title} failed without saying why.",
        )

    async def _request(self, tool: str, arguments: Dict[str, Any], timeout: float) -> dict:
        return self._structured(await self._send_request(tool, arguments, timeout))

    async def _send_request(
        self, tool: str, arguments: Dict[str, Any], timeout: float,
    ) -> types.CallToolResult:
        try:
            result = await asyncio.wait_for(
                self._client.call_tool(
                    tool, arguments, read_timeout_seconds=timedelta(seconds=timeout),
                ),
                timeout,
            )
        except asyncio.TimeoutError:
            raise NoAnswerInTime(
                ErrorCode.PROVIDER_UNAVAILABLE,
                f"{self._manifest.title} did not answer within {timeout:g} seconds.",
                stop_process=True,
            ) from None
        # ``ValueError`` and ``RuntimeError``: an answer of the wrong shape, or
        # one that breaks a declared schema.
        except (McpError, ValueError, RuntimeError, *_CLOSED) as exc:
            self._lost(exc)
        return result

    def _lost(self, exc: Exception) -> NoReturn:
        """Say in the app's words why the client raised."""
        title = self._manifest.title
        closed = isinstance(exc, _CLOSED) or (
            isinstance(exc, McpError) and exc.error.code in _LOST_CODES
        )
        if self._info.failure is None and not closed:
            raise NoAnswer(
                ErrorCode.INTERNAL, f"{title} sent an answer that can't be read.",
            ) from None
        reason = str(self._info.failure or f"{title} stopped before it answered.")
        raise NoAnswer(ErrorCode.PROVIDER_UNAVAILABLE, reason, stop_process=True) from None

    def _structured(self, result: types.CallToolResult) -> dict:
        content = result.structuredContent
        if result.isError:
            self._raise_reported(content)
        if not isinstance(content, dict):
            raise NoAnswer(
                ErrorCode.INTERNAL,
                f"{self._manifest.title} sent an answer without data.",
            )
        return content

    def _raise_reported(self, content: Any) -> NoReturn:
        """The failure the connector reports about itself or its provider."""
        title = self._manifest.title
        error = content.get("error") if isinstance(content, dict) else None
        if not isinstance(error, dict):
            raise NoAnswer(ErrorCode.INTERNAL, f"{title} failed without saying why.")
        code = error_code(error.get("code"))
        message = shown(error.get("message"), self._spec.secrets) \
            or f"{title} reported a problem."
        wait = self._retry_after(error.get("retry_after_seconds"))
        # By the contract this code means "no answer" from the provider.
        kind = NoAnswer if code is ErrorCode.PROVIDER_UNAVAILABLE else ProviderError
        raise kind(code, message, retry_after_seconds=wait)

    def _retry_after(self, value: Any) -> Optional[float]:
        if type(value) not in (int, float) or not value > 0:
            return None
        return float(min(value, self._limits.max_retry_after_seconds))


def _leaves(exc: BaseException) -> Iterator[BaseException]:
    inner = getattr(exc, "exceptions", None)
    if not inner:
        yield exc
        return
    for item in inner:
        yield from _leaves(item)


def _unwrapped(exc: BaseException) -> BaseException:
    """The error inside the exception groups the client's task group makes.

    One of ours is taken from any depth; else the first error there is.
    """
    leaves = list(_leaves(exc))
    ours = (ProviderError, ConnectorRefused)
    return next((item for item in leaves if isinstance(item, ours)), leaves[0])


def _not_started(manifest: Manifest, exc: BaseException) -> ProviderError:
    """A failure before the start checks were through, said as such."""
    title = manifest.title
    if isinstance(exc, ProviderError):
        return ProviderError(
            exc.code, f"{title} did not start. {exc.message}",
            retry_after_seconds=exc.retry_after_seconds,
        )
    reason = getattr(exc, "strerror", None) or type(exc).__name__
    return ProviderError(
        ErrorCode.PROVIDER_UNAVAILABLE, f"{title} could not be started: {reason}.",
    )


@contextlib.asynccontextmanager
async def open_session(
    spec: LaunchSpec, manifest: Manifest, limits: HostLimits, info: ProcessInfo,
    *, supervisor: Path,
) -> AsyncIterator[ConnectorSession]:
    """Start a connector, check it, and stop it when the block ends.

    Enter and leave in the same task. No error leaves as an exception group.

    Raises:
        ConnectorRefused: See :meth:`ConnectorSession.start`.
        ProviderError: The process could not be started or did not answer.
    """
    started = False
    try:
        transport = open_transport(spec, limits.transport, info, supervisor=supervisor)
        # Around the client, so that the tasks it starts are inside too.
        with connector_records():
            async with transport as (read, write):
                async with ClientSession(read, write) as client:
                    session = ConnectorSession(client, spec, manifest, limits, info)
                    await session.start()
                    started = True
                    yield session
    except BaseException as exc:
        inner = _unwrapped(exc)
        ours = isinstance(inner, (ProviderError, ConnectorRefused))
        # Cancellation and the like are not failures of the start.
        if not started and not ours and isinstance(inner, Exception):
            raise _not_started(manifest, inner) from None
        if inner is exc:
            raise
        raise inner from None
