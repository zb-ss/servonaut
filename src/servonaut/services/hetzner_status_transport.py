"""Cancellable HTTP reads for status waits that use the synchronous Cloud SDK."""

from __future__ import annotations

import asyncio
import os
import ssl
from collections.abc import Callable
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeoutError
from contextvars import ContextVar
from threading import Lock
from time import monotonic
from typing import TYPE_CHECKING, Any, TypeVar

import httpx

if TYPE_CHECKING:
    from requests import Response

_T = TypeVar("_T")
_status_reads: ContextVar[StatusReads | None] = ContextVar("hetzner_status_reads", default=None)


def _verify_context() -> ssl.SSLContext | bool:
    ca = os.getenv("REQUESTS_CA_BUNDLE") or os.getenv("CURL_CA_BUNDLE")
    if not ca:
        return True
    if os.path.isdir(ca):
        return ssl.create_default_context(capath=ca)
    return ssl.create_default_context(cafile=ca)


def status_request(
    request: Callable[..., Response], owner: object, endpoint: str,
    method: str, url: str, **kwargs: Any,
) -> Response:
    """Keep ordinary SDK requests on their existing transport."""
    reads = _status_reads.get()
    if reads is None:
        return request(method=method, url=url, **kwargs)
    from requests.exceptions import ConnectionError

    target, base = httpx.URL(url), httpx.URL(endpoint)
    if (
        reads.owner is not owner
        or method not in {"GET", "HEAD"}
        or (target.scheme, target.host, target.port) != (base.scheme, base.host, base.port)
        or target.userinfo
        or not target.path.startswith(base.path.rstrip("/") + "/")
    ):
        raise ConnectionError("Unexpected project or request during Hetzner status read.")

    # Retain the SDK's selected URL, query parameters, and authentication headers.
    headers = kwargs.get("headers")
    query = kwargs.get("params")
    return reads.request(httpx.Request(method, target, headers=headers, params=query), kwargs.get("timeout"))


class StatusReads:
    """Run just the HTTP part of each serial SDK read on the caller's event loop."""

    def __init__(
        self, owner: object, deadline: float, request_timeout: float, *, raise_http_errors: bool = False,
    ) -> None:
        self.owner = owner
        self.deadline = deadline
        self._request_timeout = request_timeout
        self._raise_http_errors = raise_http_errors
        self._lock = Lock()
        self._closed = False
        self._exchange: Future[Response] | None = None
        self._tasks: set[asyncio.Task[Response]] = set()
        self._transport: httpx.AsyncHTTPTransport | None = None

    async def __aenter__(self) -> Callable[..., Any]:
        self._loop = asyncio.get_running_loop()
        return self.read

    async def __aexit__(self, *_: Any) -> None:
        with self._lock:
            self._closed = True
            if self._exchange is not None:
                self._exchange.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._transport is not None:
            await self._transport.aclose()

    async def read(self, read: Callable[..., _T], *args: Any) -> _T:
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("Hetzner status read expired.")
        context = _status_reads.set(self)
        try:
            return await asyncio.wait_for(asyncio.to_thread(read, *args), timeout=remaining)
        finally:
            _status_reads.reset(context)

    def request(self, request: httpx.Request, timeout: Any) -> Response:
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("Hetzner status read expired.")
        inactivity_limit = self._request_timeout
        if isinstance(timeout, (int, float)) and timeout > 0:
            inactivity_limit = min(inactivity_limit, timeout)
        request.extensions["timeout"] = httpx.Timeout(inactivity_limit).as_dict()
        with self._lock:
            if self._closed:
                raise TimeoutError("Hetzner status read expired.")
            exchange = asyncio.run_coroutine_threadsafe(self._receive(request), self._loop)
            self._exchange = exchange
        try:
            return exchange.result(timeout=remaining)
        except FutureTimeoutError:
            exchange.cancel()
            raise TimeoutError("Hetzner status read expired.") from None

    async def _receive(self, request: httpx.Request) -> Response:
        if self._closed:
            raise TimeoutError("Hetzner status read expired.")
        task = asyncio.create_task(self._get_response(request))
        self._tasks.add(task)
        try:
            return await task
        finally:
            self._tasks.discard(task)

    async def _get_response(self, request: httpx.Request) -> Response:
        from requests import Response
        from requests.exceptions import ConnectionError, HTTPError
        from requests.structures import CaseInsensitiveDict
        from requests.utils import get_environ_proxies, select_proxy

        try:
            if self._transport is None:
                proxy = select_proxy(str(request.url), get_environ_proxies(str(request.url)))
                self._transport = httpx.AsyncHTTPTransport(verify=_verify_context(), proxy=proxy)
            # Use the transport directly so redirects, implicit auth and HTTPX's request
            # logging cannot expose recovery selectors carried in the query string.
            reply = await self._transport.handle_async_request(request)
            try:
                content = await reply.aread()
            finally:
                await reply.aclose()
        except httpx.TimeoutException:
            if self._raise_http_errors:
                raise TimeoutError("Hetzner status read expired.") from None
            raise ConnectionError("Hetzner status request timed out.") from None
        except (httpx.RequestError, OSError):
            raise ConnectionError("Hetzner status connection failed.") from None

        # Let the SDK parse its normal model and structured provider errors.
        response = Response()
        response.status_code = reply.status_code
        response.reason = reply.reason_phrase
        response.headers = CaseInsensitiveDict(reply.headers)
        response._content = content
        if 300 <= response.status_code < 400:
            raise HTTPError(f"Unexpected Hetzner HTTP status {response.status_code}.")
        if self._raise_http_errors:
            response.raise_for_status()
        return response
