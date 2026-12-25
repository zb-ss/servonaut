"""The HTTP client for one provider address: errors, waiting, paging and care."""

from __future__ import annotations

import email.utils
import ipaddress
import json
import math
import os
import threading
import time
from collections.abc import Iterator, Mapping
from datetime import datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx

from servonaut_connector._auth import Auth, SignedRequest
from servonaut_connector._errors import CODES, ProviderError, SetupError

if TYPE_CHECKING:
    from servonaut_connector._connector import Connector

# Only the test suite sets it: no manifest can declare such a name.
TEST_API = "SERVONAUT_CONNECTOR_TEST_API"
TEST_HOST_HEADER = "X-Kit-Host"
_MAX_ANSWER_BYTES = 8 * 1024 * 1024
_MAX_REDIRECTS = 5
_REDIRECTS = (301, 302, 303, 307, 308)
_STATUS_CODES = {
    401: "auth_failed", 403: "permission_denied", 404: "not_found",
    409: "conflict", 423: "conflict", 429: "rate_limited",
}
_UNAVAILABLE = "provider_unavailable"


class _Answer:
    def __init__(self, status: int, headers: httpx.Headers, body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body


class Api:
    """One provider API. Made by ``connector.api(...)``."""

    def __init__(
        self, connector: "Connector", base_url: str, *, auth: Auth | None = None,
        paging: Any = None, timeout: float = 10.0, codes: Mapping[int, str] | None = None,
        retry_after: str = "Retry-After", retry_after_is: str = "seconds",
        requests_per_second: float | None = None, max_wait_seconds: float = 3.0,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self._connector = connector
        self._auth = auth
        self._paging = paging
        self._timeout = timeout
        self._codes = {**_STATUS_CODES, **(codes or {})}
        self._retry_header = retry_after
        self._retry_form = retry_after_is
        self._interval = 1 / requests_per_second if requests_per_second else 0.0
        self._max_wait = max_wait_seconds
        self._headers = dict(headers or {})
        self._not_before = 0.0
        self._next_request = 0.0
        self._client: tuple[bool, httpx.Client] | None = None
        self._client_lock = threading.Lock()
        self._check_options()
        self._base, self._unusable = self._check_base(base_url)

    def _check_options(self) -> None:
        if self._retry_form not in ("seconds", "time"):
            raise SetupError("connector.api: retry_after_is must be 'seconds' or 'time'.")
        if not set(self._codes.values()) <= set(CODES):
            raise SetupError(f"connector.api: codes must be out of {', '.join(CODES)}.")
        for key in self._auth.keys if self._auth else ():
            if key not in self._connector._manifest.settings:
                raise SetupError(
                    f"connector.api: {key!r} is not a setting in connector.toml.",
                )

    def _check_base(self, base_url: str) -> tuple[str, ProviderError | None]:
        """The address without a final slash; a user's wrong one fails later."""
        if not isinstance(base_url, str) or not base_url:
            raise SetupError("connector.api: give the provider's address as base_url.")
        manifest = self._connector._manifest
        own = [
            str(self._connector.setting(item.key) or "")
            for item in manifest.settings.values()
            if item.kind == "url" and os.environ.get(item.env)
        ]
        of_user = any(value and base_url.startswith(value.rstrip("/")) for value in own)
        parts = urlsplit(base_url)
        usable = parts.scheme == "https" and parts.hostname and parts.username is None
        if not usable or parts.query or parts.fragment:
            message = "The API address must start with https:// and hold no user name or query."
            if not of_user:
                raise SetupError(f"connector.api: {message}")
            return base_url.rstrip("/"), ProviderError("invalid_settings", message)
        allowed = {host for host in manifest.hosts if not host.startswith("{")}
        allowed |= {urlsplit(value).hostname or "" for value in own}
        if parts.hostname not in allowed:
            raise SetupError(
                f"connector.api: the host {parts.hostname} is not listed in connector.toml. "
                f'Add it: hosts = ["{parts.hostname}"].',
            )
        return base_url.rstrip("/"), None

    def _reset(self) -> None:
        self._not_before = self._next_request = 0.0

    # -- what the author calls ---------------------------------------------

    def get(self, path: str, /, **params: Any) -> Any:
        """Read: ``api.get("/servers/1")``. Gives the decoded JSON."""
        return self._read(path, params)[0]

    def post(self, path: str, body: Any = None, /, **params: Any) -> Any:
        """Change something, sent once: ``api.post("/servers/1/start")``."""
        return self._change("POST", path, body, params)

    def put(self, path: str, body: Any = None, /, **params: Any) -> Any:
        """Like :meth:`post`: ``api.put("/servers/1", {"name": "web-1"})``."""
        return self._change("PUT", path, body, params)

    def patch(self, path: str, body: Any = None, /, **params: Any) -> Any:
        """Like :meth:`post`: ``api.patch("/servers/1", {"name": "web-1"})``."""
        return self._change("PATCH", path, body, params)

    def delete(self, path: str, /, **params: Any) -> Any:
        """Like :meth:`post`: ``api.delete("/servers/1/lock")``."""
        return self._change("DELETE", path, None, params)

    def items(self, path: str, field: str | None = None, /, **params: Any) -> Iterator[Any]:
        """Every item of every page: ``for item in api.items("/servers", "servers")``."""
        from servonaut_connector._paging import items_of

        if self._paging is None:
            yield from items_of(self.get(path, **params), field)
            return
        pages = self._paging.pages(self._read, path, params, field)
        number = 0
        while True:
            try:
                page = next(pages, None)
            except ProviderError:
                if number:
                    self._connector._listings.broken_paging()
                raise
            if page is None:
                return
            number += 1
            yield from page

    # -- the requests ------------------------------------------------------

    def _read(self, path: str, params: dict) -> tuple[Any, str]:
        url = self._url(path, params)
        waited = False
        redirects = 0
        while True:
            answer = self._send("GET", url, None)
            if answer.status in _REDIRECTS and redirects < _MAX_REDIRECTS:
                url = self._redirect(url, answer)
                redirects += 1
                continue
            if self._codes.get(answer.status) == "rate_limited" and not waited:
                seconds = self._seconds(answer.headers)
                if seconds is not None and seconds <= self._max_wait:
                    time.sleep(seconds)
                    waited = True
                    continue
            self._check(answer)
            return _decoded(answer.body), answer.headers.get("Link", "")

    def _change(self, method: str, path: str, body: Any, params: dict) -> Any:
        """One request, never a second one, whatever the answer is."""
        answer = self._send(method, self._url(path, params), body)
        self._check(answer)
        try:
            return _decoded(answer.body)
        except ProviderError:  # it was accepted; the answer is only unreadable
            return None

    def _url(self, path: str, params: dict) -> httpx.URL:
        if self._unusable is not None:
            raise self._unusable
        base = httpx.URL(self._base)
        if "://" in path:
            url = httpx.URL(path)
        elif path.startswith("/") and not path.startswith("//"):
            url = httpx.URL(self._base + path)
        else:
            raise SetupError("A path for the API starts with one '/'.")
        dotted = path.split("?")[0].lower().replace("%2e", ".").split("/")
        if not _same_origin(url, base) or {".", ".."} & set(dotted) or url.userinfo:
            raise ProviderError("internal", "The request would go to another address.")
        given = {key: value for key, value in params.items() if value is not None}
        return url.copy_merge_params(given) if given else url

    def _redirect(self, url: httpx.URL, answer: _Answer) -> httpx.URL:
        target = url.join(answer.headers.get("Location", ""))
        if not _same_origin(target, url):
            raise ProviderError("internal", "The API redirected to another address.")
        return target

    def _check(self, answer: _Answer) -> None:
        status = answer.status
        if status < 300:
            return
        if status < 400:
            raise ProviderError("internal", f"The API answered {status}: a redirect.")
        code = self._codes.get(status) or (_UNAVAILABLE if status >= 500 else "internal")
        seconds = self._seconds(answer.headers)
        if code == "rate_limited":
            if seconds is not None:
                self._not_before = time.monotonic() + seconds
            raise ProviderError(code, "The provider's request limit is reached.", seconds)
        # Fixed words and the status: providers repeat tokens in their answers.
        raise ProviderError(
            code, f"The API answered {status}.", seconds if code == _UNAVAILABLE else None,
        )

    def _seconds(self, headers: httpx.Headers) -> float | None:
        """How long the provider says to wait."""
        value = headers.get(self._retry_header)
        if value is not None:
            found = _wait_time(value, self._retry_form)
            if found is not None:
                return found
        return _wait_time(headers.get("Retry-After"), "seconds")

    def _wait_for_turn(self) -> None:
        wait = self._not_before - time.monotonic()
        if wait > 0:  # the provider said when to come back: don't ask before
            raise ProviderError("rate_limited", "The provider's request limit is reached.", wait)
        pause = self._next_request - time.monotonic()
        if pause > 0:
            time.sleep(pause)
        self._next_request = time.monotonic() + self._interval

    def _send(self, method: str, url: httpx.URL, body: Any) -> _Answer:
        self._wait_for_turn()
        try:
            request, client = self._request(method, url, body)
            deadline = time.monotonic() + self._timeout
            response = client.send(request, stream=True)
            try:
                return _Answer(
                    response.status_code, response.headers, _body(response, deadline),
                )
            finally:
                response.close()
        except httpx.TimeoutException:
            raise ProviderError(_UNAVAILABLE, "The API did not answer in time.") from None
        except httpx.InvalidURL:
            raise ProviderError("internal", "The request's address is not valid.") from None
        except httpx.HTTPError:
            raise ProviderError(_UNAVAILABLE, "The API could not be reached.") from None

    def _request(
        self, method: str, url: httpx.URL, body: Any,
    ) -> tuple[httpx.Request, httpx.Client]:
        test = os.environ.get(TEST_API)
        target = _test_target(test, url) if test else url
        content = None if body is None else json.dumps(body).encode("utf-8")
        headers = httpx.Headers({"Accept": "application/json", **self._headers})
        if content is not None:
            headers.setdefault("Content-Type", "application/json")
        client = self._http(test is not None and test != "")
        request = client.build_request(method, target, content=content, headers=headers)
        if test:
            request.headers[TEST_HOST_HEADER] = url.host
        if self._auth is not None:
            self._auth.apply(self._connector, SignedRequest(
                method, str(url), url.host, url.raw_path.decode("ascii"),
                content or b"", request.headers,
            ))
        return request, client

    def _http(self, test: bool) -> httpx.Client:
        with self._client_lock:
            if self._client is None or self._client[0] != test:
                # A test address is on this computer: no proxy in between.
                self._client = (test, httpx.Client(
                    timeout=self._timeout, follow_redirects=False, trust_env=not test,
                ))
            return self._client[1]


def _same_origin(one: httpx.URL, other: httpx.URL) -> bool:
    return (one.scheme, one.host, one.port) == (other.scheme, other.host, other.port)


def _test_target(test: str, url: httpx.URL) -> httpx.URL:
    """The same request, sent to the test's provider on this computer."""
    fake = httpx.URL(test)
    try:
        local = fake.host == "localhost" or ipaddress.ip_address(fake.host).is_loopback
    except ValueError:
        local = False
    if not local or fake.scheme not in ("http", "https"):
        raise ProviderError(
            "invalid_settings", f"{TEST_API} must be an address on this computer.",
        )
    return fake.copy_with(raw_path=fake.raw_path.rstrip(b"/") + url.raw_path)


def _body(response: httpx.Response, deadline: float) -> bytes:
    """The answer, within the size and time limits."""
    parts: list[bytes] = []
    size = 0
    for part in response.iter_bytes():
        size += len(part)
        if size > _MAX_ANSWER_BYTES:
            raise ProviderError("internal", "The API's answer is too large.")
        if time.monotonic() > deadline:
            raise ProviderError(_UNAVAILABLE, "The API did not answer in time.")
        parts.append(part)
    return b"".join(parts)


def _decoded(body: bytes) -> Any:
    if not body.strip():
        return None
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        # Often a maintenance page: worth another try soon.
        raise ProviderError(_UNAVAILABLE, "The API sent something that is not JSON.") from None


def _wait_time(value: str | None, form: str) -> float | None:
    """Seconds from a header that holds seconds, a date or a clock time."""
    if not value:
        return None
    value = value.strip()
    try:
        number = float(value)
    except ValueError:
        moment = _moment(value)
        return None if moment is None else max(moment - time.time(), 0.0)
    if not math.isfinite(number) or number < 0:
        return None
    if form == "seconds":
        return number
    if number > 1e11:  # milliseconds
        number /= 1000
    return max(number - time.time(), 0.0)


def _moment(value: str) -> float | None:
    for parse in (email.utils.parsedate_to_datetime, datetime.fromisoformat):
        try:
            return parse(value).timestamp()
        except (TypeError, ValueError, OverflowError):
            continue
    return None
