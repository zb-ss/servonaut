"""A fake provider behind the provider contract: its HTTP API and inventory.

``examplecloud`` is served under ``/contract/v1``, one bearer token per
account. It lists an account's servers, reads one server's state and accepts
start, stop and reboot; the client that turns this into the contract's types
is ``e2e/harness/fake_contract_provider.py``. An accepted start or reboot
reports ``pending`` for one state read, as a server takes a moment to come up.

Each account has switches a journey can flip while the app runs:

``fail``
    the listing answers 503, as an unreachable provider would;
``incomplete``
    the listing says part of the account could not be listed;
``repeats_others``
    the listing also holds the other accounts' servers, under their ids;
``hold``
    the listing is not answered until the event is set.
"""

from __future__ import annotations

import asyncio
import threading
from dataclasses import dataclass, field
from typing import Any, Optional

from aiohttp import web

from e2e.harness.fake_providers.accounts import ACCOUNT, bearer_token

PROVIDER = "contract"
PREFIX = "/contract/v1"
_HOLD_TIMEOUT_SECONDS = 10
# State after an accepted action.
_AFTER = {"start": "running", "stop": "stopped", "reboot": "running"}

PRIMARY_ACCOUNT = "main"
SECOND_ACCOUNT = "lab"
# Both accounts hold a web-1; ids are unique across accounts.
MAIN_WEB_1_ID = "101"
LAB_WEB_1_ID = "201"
INCOMPLETE_REASON = "one region did not answer"


def token_for(label: str) -> str:
    return f"e2e-contract-{label}-token"


@dataclass
class ContractAccount:
    label: str
    token: str
    # Native id to the server as the API reports it.
    servers: dict[str, dict[str, Any]] = field(default_factory=dict)
    fail: bool = False
    incomplete: bool = False
    repeats_others: bool = False
    hold: Optional[threading.Event] = None
    # Native id to the number of state reads that still answer "pending".
    pending_reads: dict[str, int] = field(default_factory=dict)

    def seed(self, native_id: str, name: str, **fields: Any) -> None:
        self.servers[native_id] = {"id": native_id, "name": name, "state": "running", **fields}


class ContractAccounts:
    """The fake's accounts, the primary one first; none until a journey adds one."""

    def __init__(self) -> None:
        self._accounts: dict[str, ContractAccount] = {}

    def add(self, label: str) -> ContractAccount:
        account = self._accounts[label] = ContractAccount(label, token_for(label))
        return account

    def get(self, label: str) -> ContractAccount:
        return self._accounts[label]

    def all(self) -> list[ContractAccount]:
        return list(self._accounts.values())

    def by_token(self, token: Optional[str]) -> Optional[ContractAccount]:
        return next((a for a in self._accounts.values() if a.token == token), None)

    def reset(self) -> None:
        for account in self._accounts.values():
            if account.hold is not None:
                account.hold.set()
        self._accounts.clear()


def seed_fleet(accounts: ContractAccounts, ssh_port: int) -> None:
    """Two accounts, each with a server named ``web-1``.

    The primary one has a public address the sandbox treats as unreachable.
    The second one has only a host name and SSH hints, which point at the
    loopback SSH server listening on *ssh_port*.
    """
    accounts.add(PRIMARY_ACCOUNT).seed(
        MAIN_WEB_1_ID, "web-1", public_ip="1.1.1.1", private_ip="10.0.0.41",
        region="north-1", type="small",
    )
    accounts.add(SECOND_ACCOUNT).seed(
        LAB_WEB_1_ID, "web-1", hostname="localhost", ssh_username="deploy", ssh_port=ssh_port,
        region="south-1", type="small",
    )


def add_routes(app: web.Application, accounts: ContractAccounts) -> None:
    def authenticate(request: web.Request) -> ContractAccount:
        account = accounts.by_token(bearer_token(request))
        if account is None:
            raise web.HTTPUnauthorized()
        request[ACCOUNT] = account.label
        return account

    def server_of(account: ContractAccount, request: web.Request) -> dict[str, Any]:
        server = account.servers.get(request.match_info["server_id"])
        if server is None:
            raise web.HTTPNotFound()
        return server

    async def list_servers(request: web.Request) -> web.Response:
        account = authenticate(request)
        if account.hold is not None:
            await asyncio.to_thread(account.hold.wait, _HOLD_TIMEOUT_SECONDS)
        if account.fail:
            return web.json_response({"error": "unavailable"}, status=503)
        servers = list(account.servers.values())
        if account.repeats_others:
            servers += [
                server for other in accounts.all() if other is not account
                for server in other.servers.values()
            ]
        problems = []
        if account.incomplete:
            problems.append({
                "scope": "", "code": "provider_unavailable", "message": INCOMPLETE_REASON,
            })
        return web.json_response(
            {"servers": servers, "complete": not account.incomplete, "problems": problems}
        )

    async def read_server(request: web.Request) -> web.Response:
        account = authenticate(request)
        server = server_of(account, request)
        state = server["state"]
        if account.pending_reads.get(server["id"]):
            account.pending_reads[server["id"]] -= 1
            state = "pending"
        return web.json_response({"state": state})

    async def act(request: web.Request) -> web.Response:
        account = authenticate(request)
        server = server_of(account, request)
        action = request.match_info["action"]
        if action not in _AFTER:
            raise web.HTTPNotFound()
        server["state"] = _AFTER[action]
        if action != "stop":
            account.pending_reads[server["id"]] = 1
        return web.json_response({}, status=202)

    app.router.add_get(f"{PREFIX}/servers", list_servers)
    app.router.add_get(f"{PREFIX}/servers/{{server_id}}", read_server)
    app.router.add_post(f"{PREFIX}/servers/{{server_id}}/actions/{{action}}", act)
