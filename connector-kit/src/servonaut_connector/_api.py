"""The HTTP client for one provider address: errors, waiting, paging and care."""

from __future__ import annotations

import functools
import ipaddress
import json
import math
import os
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

import httpx

from servonaut_connector._auth import Auth, RequestToSign, _hide_header
from servonaut_connector._errors import CODES, ProviderError, SetupError
from servonaut_connector._paging import Following, Numbered, items_of
from servonaut_connector._wait import wait_seconds, within

if TYPE_CHECKING:
    from servonaut_connector._connector import Connector

# Only the test suite sets it: no manifest can declare such a name.
TEST_API = "SERVONAUT_CONNECTOR_TEST_API"
TEST_HOST_HEADER = "X-Kit-Host"
_MAX_ANSWER_BYTES = 8 * 1024 * 1024
_MAX_REDIRECTS = 5
_REDIRECTS = (301, 302, 303, 307, 308)
# After a change these may point to its result; 307 and 308 ask to send it again.
_SEE_OTHER = (301, 302, 303)
_STATUS_CODES = {
    401: "auth_failed", 403: "permission_denied", 404: "not_found",
    409: "conflict", 423: "conflict", 429: "rate_limited",
}
_UNAVAILABLE = "provider_unavailable"
_LATE = "The API did not answer in time."
_UNREACHED = "The API could not be reached."
_BROKEN = "The connection to the API broke."
# A change that may have arrived must not read as "nothing happened".
_UNSURE = "It is not known whether the change was carried out. Check that before you try again."
# The longest wait that is remembered, whatever a provider says.
_WAIT_MAX_SECONDS = 3600.0
# How long nothing is asked after a limit answer that says no time: the app does
# not wait by itself, and a refresh would ask again at once.
_UNSAID_PAUSE_SECONDS = 5.0
# With less than this left a request is not sent. It could not be answered, and
# a clock that ticks every 16 ms still shows a little when the time is over.
_SHORTEST_SECONDS = 0.05
_FORM = "application/x-www-form-urlencoded"
# A change answered with a short word ("OK") was accepted; more may be a page.
_PLAIN_MAX_BYTES = 200


@dataclass(frozen=True)
class Answer:
    """What ``check`` and ``retry_after`` get: one answer of the provider."""

    status: int
    headers: Mapping[str, str]  # found whatever the case of the name
    data: Any  # the decoded JSON; None for an empty answer or one that is not JSON


#: Gives the seconds to wait, or None when the answer does not say.
RetryAfter = str | Callable[[Answer], float | None]


class _Raw:
    def __init__(self, status: int, headers: httpx.Headers, body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body


class Api:
    """One provider API. Made by ``connector.api(...)``, which lists the options.

    ``timeout`` is the longest one call of :meth:`get`, :meth:`post` and the
    others takes, connection, headers and body together.
    """

    def __init__(
        self, connector: "Connector", base_url: str, *, auth: Auth | None,
        paging: "Numbered | Following | None", timeout: float,
        codes: Mapping[int, str] | None, retry_after: RetryAfter, retry_after_is: str,
        requests_per_second: float | None, max_wait_seconds: float,
        headers: Mapping[str, str] | None, check: Callable[[Answer], None] | None,
    ) -> None:
        _check_options(
            timeout=timeout, codes=codes, retry_after=retry_after,
            retry_after_is=retry_after_is, requests_per_second=requests_per_second,
            max_wait_seconds=max_wait_seconds, paging=paging, auth=auth,
            headers=headers, check=check,
        )
        self._connector = connector
        self._auth = auth
        self._paging = paging
        self._timeout = timeout
        self._codes = {**_STATUS_CODES, **(codes or {})}
        self._retry_after = retry_after
        self._retry_form = retry_after_is
        self._interval = 1 / requests_per_second if requests_per_second else 0.0
        self._max_wait = max_wait_seconds
        self._headers = dict(headers or {})
        self._refusal = check
        self._not_before = 0.0
        self._next_request = 0.0
        self._wait_said = False
        self._client: tuple[bool, httpx.Client] | None = None
        self._client_lock = threading.Lock()
        self._check_keys()
        self._base, self._unusable = self._check_base(base_url)

    def _check_keys(self) -> None:
        for key in self._auth._keys if self._auth else ():
            if key not in self._connector._manifest.settings:
                # The argument is not quoted: it may be the secret itself.
                raise SetupError(
                    "connector.api: bearer(), header() and basic() take the key of a "
                    "setting in connector.toml, not its value. Check the key.",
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
                if parts.hostname in ("localhost", "127.0.0.1", "::1"):
                    message += (
                        " Keep the provider's address here and test against a stand-in "
                        "with servonaut_connector.testing."
                    )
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
        self._wait_said = False

    # -- what the author calls ---------------------------------------------

    def get(
        self, path: str, /, *, params: Mapping[str, Any] | None = None,
        timeout: float | None = None, headers: Mapping[str, str] | None = None,
    ) -> Any:
        """Read: ``api.get("/servers/1")``. Gives the decoded JSON.

        ``params={"page": 2}`` goes into the query; a value of None is left
        out. ``timeout`` and ``headers`` count for this call, and every method
        takes the three.
        """
        return self._read(path, _query(params), timeout=timeout, headers=headers)[0]

    def post(
        self, path: str, body: Any = None, /, *,
        params: Mapping[str, Any] | None = None, form: Mapping[str, Any] | None = None,
        timeout: float | None = None, headers: Mapping[str, str] | None = None,
    ) -> Any:
        """Change something, sent once: ``api.post("/servers/1/start")``.

        ``body`` is sent as JSON. ``form={"grant_type": "client_credentials"}``
        sends a form-encoded body instead: many APIs want that. Send the kind
        the documentation shows.
        """
        return self._change("POST", path, body, form, _query(params), timeout, headers)

    def put(
        self, path: str, body: Any = None, /, *,
        params: Mapping[str, Any] | None = None, form: Mapping[str, Any] | None = None,
        timeout: float | None = None, headers: Mapping[str, str] | None = None,
    ) -> Any:
        """Like :meth:`post`: ``api.put("/servers/1", {"name": "web-1"})``."""
        return self._change("PUT", path, body, form, _query(params), timeout, headers)

    def patch(
        self, path: str, body: Any = None, /, *,
        params: Mapping[str, Any] | None = None, form: Mapping[str, Any] | None = None,
        timeout: float | None = None, headers: Mapping[str, str] | None = None,
    ) -> Any:
        """Like :meth:`post`: ``api.patch("/servers/1", {"name": "web-1"})``."""
        return self._change("PATCH", path, body, form, _query(params), timeout, headers)

    def delete(
        self, path: str, body: Any = None, /, *,
        params: Mapping[str, Any] | None = None, form: Mapping[str, Any] | None = None,
        timeout: float | None = None, headers: Mapping[str, str] | None = None,
    ) -> Any:
        """Like :meth:`post`: ``api.delete("/servers/1/lock")``.

        Some providers mark a forced stop in a body:
        ``api.delete("/servers/1/power", {"force": True})``.
        """
        return self._change("DELETE", path, body, form, _query(params), timeout, headers)

    def items(
        self, path: str, field: str | None = None, /, *,
        params: Mapping[str, Any] | None = None, timeout: float | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> Iterator[Any]:
        """Every item of a list: ``for item in api.items("/servers", "servers")``.

        With ``paging`` given to ``connector.api`` this reads every page. When
        the client has no paging it makes one request and gives what that
        holds, however much the provider keeps back.
        """
        query = _query(params)
        if self._paging is None:
            found = self.get(path, params=query, timeout=timeout, headers=headers)
            yield from items_of(found, field)
            return
        read = functools.partial(self._read, timeout=timeout, headers=headers)
        pages = self._paging.pages(read, path, query, field)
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

    def _read(
        self, path: str, params: dict, *, timeout: float | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[Any, str, httpx.URL]:
        url = self._url(path, params)
        self._ready()
        deadline = time.monotonic() + self._seconds_for(timeout)
        waited = False
        redirects = 0
        while True:
            deadline += self._wait_for_turn()
            answer = self._send("GET", url, None, None, self._capped(deadline), headers)
            if answer.status in _REDIRECTS and redirects < _MAX_REDIRECTS:
                url = self._redirect(url, answer)
                redirects += 1
                continue
            if self._codes.get(answer.status) == "rate_limited" and not waited:
                seconds = self._seconds(answer, limit_reached=True)
                in_time = (
                    seconds is not None
                    and time.monotonic() + seconds < self._capped(deadline)
                )
                if in_time and seconds <= self._max_wait:
                    time.sleep(seconds)
                    waited = True
                    continue
            self._check(answer)
            data = _decoded(answer.body)
            self._look_at(answer, data)
            return data, answer.headers.get("Link", ""), url

    def _change(
        self, method: str, path: str, body: Any,
        form: Mapping[str, Any] | None, params: dict, timeout: float | None,
        headers: Mapping[str, str] | None,
    ) -> Any:
        """One request, never a second one, whatever the answer is."""
        content, kind = _content(body, form)
        url = self._url(path, params)
        self._ready()
        deadline = time.monotonic() + self._seconds_for(timeout)
        deadline += self._wait_for_turn()
        answer = None
        try:
            answer = self._send(method, url, content, kind, self._capped(deadline), headers)
            self._check(answer)
        except ProviderError as error:
            # A gateway error or "look over there" often follows work that was done.
            if answer is not None and (answer.status in _SEE_OTHER or answer.status >= 500):
                error.message = f"{error.message} {_UNSURE}"
            if _UNSURE in error.message:
                self._connector._taken = True
            raise
        self._connector._taken = True
        try:
            data = _decoded(answer.body)
        except ProviderError as error:
            if not _is_plain_word(answer):
                raise _lost(True, error.message) from None
            data = None
        self._look_at(answer, data)
        return data

    def _look_at(self, answer: _Raw, data: Any) -> None:
        """Let the author raise for a refusal that came with a good status."""
        if self._refusal is not None:
            self._refusal(Answer(answer.status, answer.headers, data))

    def _seconds_for(self, timeout: float | None) -> float:
        if timeout is None:
            return self._timeout
        if type(timeout) not in (int, float) or not timeout > 0:
            raise SetupError("A request's timeout must be a number above 0.")
        return timeout

    def _capped(self, deadline: float) -> float:
        """*deadline*, or earlier when the running call must be done before."""
        ends = self._connector._ends
        return deadline if ends is None else min(deadline, ends)

    def _url(self, path: str, params: dict) -> httpx.URL:
        if self._unusable is not None:
            raise self._unusable
        base = httpx.URL(self._base)
        if path.lower().startswith(("https://", "http://")):
            url = _as_provider(httpx.URL(path), base)
        elif path.startswith("/") and not path.startswith("//"):
            url = httpx.URL(self._base + path)
        else:
            raise SetupError("A path for the API starts with one '/'.")
        dotted = path.split("?")[0].lower().replace("%2e", ".").split("/")
        if not _same_origin(url, base) or {".", ".."} & set(dotted) or url.userinfo:
            raise ProviderError("internal", "The request would go to another address.")
        given = {key: value for key, value in params.items() if value is not None}
        return url.copy_merge_params(given) if given else url

    def _redirect(self, url: httpx.URL, answer: _Raw) -> httpx.URL:
        target = _as_provider(url.join(answer.headers.get("Location", "")), url)
        if not _same_origin(target, url):
            raise ProviderError("internal", "The API redirected to another address.")
        return target

    def _check(self, answer: _Raw) -> None:
        status = answer.status
        if status < 300:
            return
        if status < 400:
            raise ProviderError(
                "internal", f"The API answered {status}: a redirect.", status=status,
            )
        code = self._codes.get(status) or (_UNAVAILABLE if status >= 500 else "internal")
        seconds = self._seconds(answer, limit_reached=code == "rate_limited")
        if seconds is not None:
            seconds = min(seconds, _WAIT_MAX_SECONDS)
        if code == "rate_limited":
            pause = _UNSAID_PAUSE_SECONDS if seconds is None else seconds
            self._not_before = time.monotonic() + pause
            self._wait_said = seconds is not None
            raise ProviderError(
                code, "The provider's request limit is reached.", seconds, status=status,
            )
        # Fixed words and the status: providers repeat tokens in their answers.
        raise ProviderError(
            code, f"The API answered {status}.",
            seconds if code == _UNAVAILABLE else None, status=status,
        )

    def _seconds(self, answer: _Raw, limit_reached: bool) -> float | None:
        """How long the provider says to wait.

        ``Retry-After`` is read first. What ``retry_after`` names or does
        tells about the request limit, so it is used only when that limit is
        the reason.
        """
        named = self._retry_after
        standard = isinstance(named, str) and named.lower() == "retry-after"
        found = wait_seconds(
            answer.headers.get("Retry-After"), self._retry_form if standard else "seconds",
        )
        if found is not None or standard or not limit_reached:
            return found
        if callable(named):
            return self._asked(named, answer)
        return wait_seconds(answer.headers.get(named), self._retry_form)

    def _asked(
        self, function: Callable[[Answer], float | None], answer: _Raw,
    ) -> float | None:
        """What the author's function reads; its mistake must not hide the limit."""
        try:
            data = _decoded(answer.body)
        except ProviderError:
            data = None
        try:
            seconds = function(Answer(answer.status, answer.headers, data))
        except Exception as error:  # the author's code: anything can be raised
            self._connector.log(f"retry_after raised {type(error).__name__}.")
            return None
        if type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds <= 0:
            return None
        return float(seconds)

    def _wait_for_turn(self) -> float:
        """Wait as ``requests_per_second`` asks; gives the seconds waited."""
        # Rounding may add a hair to the longest wait when no time has passed.
        wait = min(self._not_before - time.monotonic(), _WAIT_MAX_SECONDS)
        if wait > 0:  # the provider said when to come back: don't ask before
            # Only a time the provider named is told: the user reads it.
            raise ProviderError(
                "rate_limited", "The provider's request limit is reached.",
                wait if self._wait_said else None,
            )
        pause = max(self._next_request - time.monotonic(), 0.0)
        if pause:
            time.sleep(pause)
        self._next_request = time.monotonic() + self._interval
        return pause

    def _send(
        self, method: str, url: httpx.URL, content: bytes | None, kind: str | None,
        deadline: float, headers: Mapping[str, str] | None,
    ) -> _Raw:
        left = deadline - time.monotonic()
        if left < _SHORTEST_SECONDS:  # nothing is sent that could not be waited for
            raise ProviderError(_UNAVAILABLE, _LATE)
        try:
            request, client = self._request(method, url, content, kind, headers, left)
        except httpx.InvalidURL:
            raise ProviderError("internal", "The request's address is not valid.") from None
        except httpx.HTTPError:
            raise ProviderError(_UNAVAILABLE, _UNREACHED) from None
        if deadline - time.monotonic() < _SHORTEST_SECONDS:
            raise ProviderError(_UNAVAILABLE, _LATE)
        return _deliver(client, request, deadline)

    def _request(
        self, method: str, url: httpx.URL, content: bytes | None, kind: str | None,
        extra: Mapping[str, str] | None = None, seconds: float | None = None,
    ) -> tuple[httpx.Request, httpx.Client]:
        test = os.environ.get(TEST_API)
        target = _test_target(test, url) if test else url
        headers = httpx.Headers({"Accept": "application/json", **self._headers})
        headers.update(extra or {})
        for value in [*self._headers.values(), *(extra or {}).values()]:
            _hide_header(value)
        if kind is not None:
            headers.setdefault("Content-Type", kind)
        if content is None and method == "DELETE":
            # Some APIs answer 411 without it. It only says "no body"; the
            # other changes carry it already.
            headers.setdefault("Content-Length", "0")
        client = self._http(bool(test))
        request = client.build_request(
            method, target, content=content, headers=headers,
            timeout=self._timeout if seconds is None else seconds,
        )
        if test:
            request.headers[TEST_HOST_HEADER] = url.host
        if self._auth is not None:
            self._sign(RequestToSign(
                method, str(url), url.host, url.raw_path.decode("ascii"),
                content or b"", request.headers,
            ))
        return request, client

    def _sign(self, request: RequestToSign) -> None:
        taken = self._connector._taken
        try:
            self._auth._apply(self._connector, request)
        finally:  # a sign-in made here is not the change the user asked for
            self._connector._taken = taken

    def _ready(self) -> None:
        """Build the client before the time of a request starts.

        Loading the certificates can take a few tenths of a second, which are
        not time the API had to answer.
        """
        self._http(bool(os.environ.get(TEST_API)))

    def _http(self, test: bool) -> httpx.Client:
        with self._client_lock:
            if self._client is None or self._client[0] != test:
                # A test address is on this computer: no proxy in between.
                try:
                    client = httpx.Client(
                        timeout=self._timeout, follow_redirects=False, trust_env=not test,
                    )
                except (ImportError, ValueError, httpx.InvalidURL):
                    raise ProviderError(
                        "invalid_settings",
                        "The proxy set on this computer (ALL_PROXY, HTTPS_PROXY, "
                        "HTTP_PROXY or the system's proxy settings) can't be used. Change "
                        "or remove it. A SOCKS proxy needs the Python package socksio.",
                    ) from None
                self._client = (test, client)
            return self._client[1]


def _is_number(value: Any) -> bool:
    return type(value) in (int, float)


def _is_code_table(codes: Any) -> bool:
    return isinstance(codes, Mapping) and all(
        type(status) is int and 400 <= status <= 599 and code in CODES
        for status, code in codes.items()
    )


def _is_text_table(table: Any) -> bool:
    return isinstance(table, Mapping) and all(
        isinstance(key, str) and isinstance(value, str) for key, value in table.items()
    )


def _check_options(
    *, timeout: Any, codes: Any, retry_after: Any, retry_after_is: Any,
    requests_per_second: Any, max_wait_seconds: Any, paging: Any, auth: Any,
    headers: Any, check: Any,
) -> None:
    """Refuse a wrong option at once: it would show only when the provider limits.

    No value is quoted: it may hold a setting.
    """
    rules = (
        (retry_after_is in ("seconds", "timestamp"),
         "retry_after_is must be 'seconds' or 'timestamp'."),
        (_is_number(timeout) and timeout > 0, "timeout must be a number above 0."),
        (check is None or callable(check), "check must be a function."),
        (codes is None or _is_code_table(codes),
         "codes must be a table of a status from 400 to 599 (a number) to one of "
         f"{', '.join(CODES)}."),
        (_is_number(max_wait_seconds) and max_wait_seconds >= 0,
         "max_wait_seconds must be a number of 0 or more."),
        ((isinstance(retry_after, str) and retry_after != "") or callable(retry_after),
         "retry_after must be the name of a header or a function."),
        (requests_per_second is None
         or (_is_number(requests_per_second) and requests_per_second > 0),
         "requests_per_second must be a number above 0, or None."),
        (paging is None or isinstance(paging, (Numbered, Following)),
         "paging must be made by by_page(), by_offset(), by_cursor() or by_link()."),
        (auth is None or isinstance(auth, Auth),
         "auth must be made by bearer(), header(), basic() or signed()."),
        (headers is None or _is_text_table(headers),
         "headers must be a table of text to text."),
    )
    for fits, expected in rules:
        if not fits:
            raise SetupError(f"connector.api: {expected}")


def _query(params: Mapping[str, Any] | None) -> dict:
    if params is None:
        return {}
    if not isinstance(params, Mapping):
        raise SetupError('params must be a table: params={"page": 2}.')
    return dict(params)


def _is_plain_word(answer: _Raw) -> bool:
    """Short text such as "OK": not a page, and not JSON that broke off."""
    text = answer.body.removeprefix(b"\xef\xbb\xbf").strip()
    kind = answer.headers.get("Content-Type", "").lower()
    return (
        len(text) <= _PLAIN_MAX_BYTES
        and not text.startswith((b"<", b"{", b"[", b'"'))
        and "text/html" not in kind
    )


def _as_provider(url: httpx.URL, base: httpx.URL) -> httpx.URL:
    """In a test, the stand-in's own address counts as the provider's."""
    test = os.environ.get(TEST_API)
    if test and _same_origin(url, httpx.URL(test)):
        return url.copy_with(scheme=base.scheme, host=base.host, port=base.port)
    return url


def _content(body: Any, form: Mapping[str, Any] | None) -> tuple[bytes | None, str | None]:
    """The bytes of a request's body and their type."""
    if form is None:
        if body is None:
            return None, None
        return json.dumps(body).encode("utf-8"), "application/json"
    if body is not None or not isinstance(form, Mapping):
        raise SetupError("Give a request either a body or form={...}, a table of fields.")
    given = {key: value for key, value in form.items() if value is not None}
    return urlencode(given, doseq=True).encode("ascii"), _FORM


def _deliver(client: httpx.Client, request: httpx.Request, deadline: float) -> _Raw:
    """Send, and say what a failure means for a request that changes something."""
    change = request.method != "GET"
    try:
        return within(
            deadline - time.monotonic(), lambda: _exchange(client, request, deadline),
        )
    except (httpx.ConnectTimeout, httpx.PoolTimeout):  # it never left
        raise ProviderError(_UNAVAILABLE, _LATE) from None
    except (httpx.ConnectError, httpx.ProxyError, httpx.UnsupportedProtocol):
        raise ProviderError(_UNAVAILABLE, _UNREACHED) from None
    except (httpx.TimeoutException, TimeoutError):
        raise _lost(change, _LATE) from None
    except httpx.InvalidURL:
        raise ProviderError("internal", "The request's address is not valid.") from None
    except httpx.HTTPError:
        raise _lost(change, _BROKEN if change else _UNREACHED) from None
    except ProviderError as error:
        if error.code != _UNAVAILABLE:
            raise
        raise _lost(change, error.message) from None


def _lost(change: bool, what: str) -> ProviderError:
    return ProviderError(_UNAVAILABLE, f"{what} {_UNSURE}" if change else what)


def _exchange(client: httpx.Client, request: httpx.Request, deadline: float) -> _Raw:
    response = client.send(request, stream=True)
    try:
        return _Raw(response.status_code, response.headers, _body(response, deadline))
    finally:
        response.close()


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
            raise ProviderError(_UNAVAILABLE, _LATE)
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
