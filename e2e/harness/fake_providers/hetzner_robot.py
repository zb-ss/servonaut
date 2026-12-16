"""Deterministic, separately authenticated Robot API for hermetic journeys."""

from __future__ import annotations

import asyncio
import base64
import hmac
import threading
from dataclasses import dataclass, field
from typing import Any

from aiohttp import web

from e2e.harness.fake_providers.accounts import ACCOUNT

PREFIX = "/hetzner-robot"
PROVIDER = "hetzner-robot"


@dataclass(frozen=True)
class Login:
    username: str = field(repr=False)
    password: str = field(repr=False)

    @property
    def authorization(self) -> bytes:
        encoded = base64.b64encode(f"{self.username}:{self.password}".encode("ascii"))
        return b"Basic " + encoded


def login_for(label: str) -> Login:
    return Login(f"fixture-robot-{label}", f"fixture-robot-password-{label}")


@dataclass(frozen=True)
class SeedRobotServer:
    number: int
    name: str
    ipv4: str
    ipv6_network: str = "2001:db8:20::"
    product: str = "Dedicated fixture"
    datacenter: str = "FSN1-DC1"
    provisioning_status: str = "ready"
    operating_status: str = "not supported"
    methods: tuple[str, ...] = ("sw", "hw")

    def envelope(self) -> dict:
        return {"server": {
            "server_number": self.number, "server_name": self.name, "server_ip": self.ipv4,
            "server_ipv6_net": self.ipv6_network, "ip": [self.ipv4],
            "subnet": [{"ip": self.ipv6_network, "mask": "64"}] if self.ipv6_network else None,
            "product": self.product, "dc": self.datacenter, "status": self.provisioning_status,
        }}


@dataclass
class RobotListHold:
    entered: threading.Event = field(default_factory=threading.Event)
    release: threading.Event = field(default_factory=threading.Event)


class RobotAccount:
    def __init__(self, label: str, login: Login) -> None:
        self.label, self.login = label, login
        self.servers: dict[int, SeedRobotServer] = {}
        self.resets: list[tuple[int, str]] = []
        self.list_status: tuple[int, str] | None = None
        self.read_only = False
        self._reset_outcome: tuple[str, int | None] | None = None
        self._hold: RobotListHold | None = None
        self._lock = threading.Lock()

    def seed_servers(self, servers: list[SeedRobotServer]) -> None:
        with self._lock:
            self.servers.update({server.number: server for server in servers})

    def script_reset(self, outcome: str, *, retry_after: int | None = None) -> None:
        if outcome not in {"timeout", "rate_limited", "rejected", "wrong_ack"}:
            raise ValueError("Unknown Robot fixture reset outcome.")
        with self._lock:
            self._reset_outcome = outcome, retry_after

    def hold_list(self) -> RobotListHold:
        with self._lock:
            self._hold = RobotListHold()
            return self._hold


class RobotAccounts:
    def __init__(self) -> None:
        self._accounts: dict[str, RobotAccount] = {}
        self._lock = threading.Lock()

    def add(self, label: str, login: Login | None = None) -> RobotAccount:
        login = login or login_for(label)
        with self._lock:
            if label in self._accounts or any(account.login == login for account in self._accounts.values()):
                raise ValueError("Duplicate Robot fixture account.")
            account = RobotAccount(label, login)
            self._accounts[label] = account
            return account

    def reset(self) -> None:
        with self._lock:
            self._accounts.clear()

    def get(self, label: str) -> RobotAccount:
        with self._lock:
            return self._accounts[label]

    def authenticate(self, header: str) -> RobotAccount | None:
        encoded = header.encode("utf-8")
        with self._lock:
            return next((account for account in self._accounts.values()
                         if hmac.compare_digest(account.login.authorization, encoded)), None)


def _error(status: int, code: str, *, headers: dict | None = None, **details: Any) -> web.Response:
    error = {"status": status, "code": code, "message": code.replace("_", " ").lower(), **details}
    return web.json_response({"error": error}, status=status, headers=headers)


def add_routes(app: web.Application, accounts: RobotAccounts) -> None:
    def authenticated(handler):
        async def dispatch(request: web.Request) -> web.Response:
            account = accounts.authenticate(request.headers.get("Authorization", ""))
            if account is None:
                return _error(401, "UNAUTHORIZED")
            request[ACCOUNT] = account.label
            if request.method == "POST" and account.read_only:
                return _error(403, "FORBIDDEN")
            return await handler(request, account)

        return dispatch

    app.router.add_get(f"{PREFIX}/server", authenticated(_list))
    app.router.add_get(f"{PREFIX}/server/{{number:[0-9]+}}", authenticated(_detail))
    app.router.add_get(f"{PREFIX}/reset/{{number:[0-9]+}}", authenticated(_capabilities))
    app.router.add_post(f"{PREFIX}/reset/{{number:[0-9]+}}", authenticated(_reset))


async def _list(_request: web.Request, account: RobotAccount) -> web.Response:
    with account._lock:
        hold, account._hold = account._hold, None
    if hold is not None:
        hold.entered.set()
        await asyncio.to_thread(hold.release.wait, 10)
    with account._lock:
        if account.list_status is not None:
            return _error(*account.list_status)
        if not account.servers:
            return _error(404, "SERVER_NOT_FOUND")
        return web.json_response([row.envelope() for row in account.servers.values()])


def _server(request: web.Request, account: RobotAccount) -> SeedRobotServer | None:
    return account.servers.get(int(request.match_info["number"]))


async def _detail(request: web.Request, account: RobotAccount) -> web.Response:
    with account._lock:
        server = _server(request, account)
        return web.json_response(server.envelope()) if server else _error(404, "SERVER_NOT_FOUND")


async def _capabilities(request: web.Request, account: RobotAccount) -> web.Response:
    with account._lock:
        server = _server(request, account)
        if server is None:
            return _error(404, "SERVER_NOT_FOUND")
        if not server.methods:
            return _error(404, "RESET_NOT_AVAILABLE")
        return web.json_response({"reset": {
            "server_number": server.number, "server_ip": server.ipv4, "server_ipv6_net": server.ipv6_network,
            "type": list(server.methods), "operating_status": server.operating_status,
        }})


async def _reset(request: web.Request, account: RobotAccount) -> web.Response:
    form = await request.post()
    with account._lock:
        server = _server(request, account)
        if server is None:
            return _error(404, "SERVER_NOT_FOUND")
        if not server.methods:
            return _error(404, "RESET_NOT_AVAILABLE")
        if "type" not in form:
            return _error(400, "INVALID_INPUT", missing=["type"], invalid=list(form) or None)
        mode = form.get("type")
        if mode not in {"hw", "sw"} or mode not in server.methods or len(form) != 1:
            return _error(400, "INVALID_INPUT", missing=None, invalid=["type"])
        (outcome, retry), account._reset_outcome = account._reset_outcome or ("accepted", None), None
        if outcome == "rate_limited":
            headers = {"Retry-After": str(retry)} if retry is not None else None
            return _error(403, "RATE_LIMIT_EXCEEDED", headers=headers, max_request=50, interval=3600)
        if outcome == "rejected":
            return _error(409, "RESET_MANUAL_ACTIVE")
        account.resets.append((server.number, mode))
        reply = {"reset": {
            "server_ip": server.ipv4, "server_ipv6_net": server.ipv6_network,
            "type": "man" if outcome == "wrong_ack" else mode,
        }}
    if outcome == "timeout" and request.transport is not None:
        request.transport.close()
    return web.json_response(reply)
