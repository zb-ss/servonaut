"""The stand-in provider: its world of servers and its faults."""

from __future__ import annotations

import base64
import random
import re
import threading
from dataclasses import asdict, dataclass, field, replace
from typing import Any
from urllib.parse import quote

from servonaut_connector._records import STATES

_AFTER_ACTION = {"start": "running", "stop": "stopped", "reboot": "running"}
_CURSOR_PARAMS = ("cursor", "marker", "page_token")


@dataclass
class FakeServer:
    """One server of the stand-in's world."""

    id: str
    name: str
    state: str  # a contract state
    part: str  # its region, zone or project
    public_ip: str
    private_ip: str


@dataclass(frozen=True)
class FakeRequest:
    method: str
    path: str
    query: dict[str, str]
    headers: dict[str, str]  # names in lower case
    body: bytes
    #: The query as it came, still percent-encoded: for one without ``name=``.
    raw_query: str = ""


@dataclass(frozen=True)
class FakeReply:
    status: int = 200
    data: Any = None  # sent as JSON; bytes are sent as they are
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Scenario:
    name: str = "ok"
    seconds: float = 60
    part: str = ""
    status: int = 500


SCENARIOS = (
    "ok", "limit", "unauthorized", "forbidden", "down", "hang", "html", "broken_json",
    "empty_body", "page2_fails", "part_down", "echo", "redirect", "power_refused",
    "power_slow", "power_error",
)
# Scenarios that answer before anything of the provider's own runs.
_ALWAYS = {
    "html": FakeReply(200, b"<html><body>Maintenance</body></html>"),
    "broken_json": FakeReply(200, b'{"servers": ['),
    "empty_body": FakeReply(200, b""),
}


def forms(value: str) -> list[str]:
    """``value`` as providers may repeat it: as it is, base64, hex, in an address."""
    data = value.encode("utf-8")
    return [
        value, base64.b64encode(data).decode("ascii"),
        base64.urlsafe_b64encode(data).decode("ascii"), data.hex(), quote(value, safe=""),
    ]


class FakeProvider:
    """A provider's API on this computer. Override what differs.

    ``class FakeAcme(FakeProvider): ...`` then ``serve(FakeAcme)``.

    Set ``credential_in`` to where the real provider takes the credential, so
    that a connector that sends it elsewhere fails. Set ``count`` above one
    page of the sizes your connector asks for, so that paging is tested.
    """

    #: The environment variables of each account a user could enter.
    accounts: tuple[dict[str, str], ...] = ({},)
    #: Which of those variables prove who is asking.
    credential_names: tuple[str, ...] = ()
    #: Where a credential may stand, for example ``("header:authorization",)``
    #: or ``("query:key",)``. Empty: anywhere.
    credential_in: tuple[str, ...] = ()
    #: The provider's word for each contract state it has.
    states: dict[str, str] = {name: name for name in STATES[:4]}
    #: Its regions or zones; ``()`` for a provider with one list for all.
    parts: tuple[str, ...] = ("part-a", "part-b")
    count = 4
    seed = 1
    #: False when the provider documents no waiting time for its request limit:
    #: the stand-in then sends none, and ``connector test`` asks for none.
    limit_says_wait = True
    #: The status of an answer to a credential that is refused: one that is not
    #: of ``accounts``, and any in the scenario ``unauthorized``. 403 for a
    #: provider that says so.
    refused_status = 401

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.stopped = threading.Event()
        self.url = ""
        self.other_url = ""  # a second address, for the redirect scenario
        self.reset()

    # -- what a subclass writes --------------------------------------------

    def routes(self, request: FakeRequest, account: int) -> FakeReply | None:
        """The provider's addresses. ``None`` answers 404."""
        return None

    def account_of(self, request: FakeRequest) -> int | None:
        """Whose credential the request carries. Override it for signatures."""
        sent = [*request.headers.values(), *request.query.values()]
        sent.append(request.body.decode("utf-8", "replace"))
        sent += [_basic(value) for value in sent]
        for number, _ in enumerate(self.accounts):
            credentials = self.credentials(number)
            if credentials and all(any(_holds(text, c) for text in sent) for c in credentials):
                return number
        return None

    def part_of(self, request: FakeRequest) -> str | None:
        """Which part (region, zone) the request is about.

        Unless overridden: a part named by a query value, else by a piece of
        the path.
        """
        for asked in (request.query.values(), request.path.split("/")):
            found = next((part for part in self.parts if part in asked), None)
            if found is not None:
                return found
        return None

    def page_of(self, request: FakeRequest) -> int:
        """1 for the first page of a list, 2 or more for a later one.

        Unless overridden: the query value ``page``; else 2 when ``offset`` is
        not 0 or there is a ``cursor``, ``marker`` or ``page_token``; else 1.
        """
        query = request.query
        if "page" in query:
            return int(query["page"])
        if query.get("offset", "0") != "0" or any(name in query for name in _CURSOR_PARAMS):
            return 2
        return 1

    def error(self, status: int, text: str) -> FakeReply:
        """How the provider's error answer looks.

        Unless overridden: ``{"error": text}`` with the status.
        """
        return FakeReply(status, {"error": text})

    def rate_limited(self, seconds: float) -> FakeReply:
        """How the provider says that its limit is reached.

        Unless overridden: ``error(429, ...)`` with ``Retry-After: <seconds>``,
        which is left out when ``limit_says_wait`` is False.
        """
        reply = self.error(429, "too many requests")
        if not self.limit_says_wait:
            return reply
        return replace(reply, headers={**reply.headers, "Retry-After": f"{seconds:g}"})

    # -- the world ---------------------------------------------------------

    def reset(self, count: int | None = None) -> None:
        """A fresh world: the same servers in every run."""
        with self.lock:
            size = self.count if count is None else count
            chosen = random.Random(self.seed)
            self.world = [
                [self._server(number, index, chosen) for index in range(size)]
                for number in range(len(self.accounts))
            ]
            self.actions: list[dict] = []
            self.scenario = Scenario()

    def _server(self, account: int, index: int, chosen: random.Random) -> FakeServer:
        words = [state for state in STATES if state in self.states]
        address = f"10.{account}.{index // 250}.{index % 250 + 1}"
        state = words[index % len(words)]
        return FakeServer(
            id=self.new_id(1000 + account * 1_000_000 + index), name=f"web-{index}",
            state=state, part=self._part(index, chosen),
            public_ip=address, private_ip=f"192.168.{index // 250}.{index % 250 + 1}",
        )

    def new_id(self, number: int) -> str:
        """The id of a server; *number* is different for every server.

        Override it for ids of another shape, for example
        ``return str(uuid.UUID(int=number))``.
        """
        return str(number)

    def _part(self, index: int, chosen: random.Random) -> str:
        if not self.parts:
            return ""
        if index > 1:
            return self.parts[chosen.randrange(len(self.parts))]
        return self.parts[index % len(self.parts)]  # the first two parts have one

    def servers(self, account: int = 0, part: str | None = None) -> list[FakeServer]:
        with self.lock:
            return [s for s in self.world[account] if part is None or s.part == part]

    def find(self, account: int, server_id: str) -> FakeServer | None:
        return next((s for s in self.servers(account) if s.id == server_id), None)

    def word(self, server: FakeServer) -> str:
        """The provider's status word of a server."""
        return self.states.get(server.state, server.state)

    def apply_power(self, account: int, server_id: str, action: str) -> bool:
        """What a power route calls; ``False`` when there is no such server.

        In the scenario ``power_refused`` no route is called: the answer is
        ``error(409, "the server is locked")``.
        """
        with self.lock:
            server = self.find(account, server_id)
            if server is None:
                return False
            self.actions.append({"account": account, "id": server_id, "action": action})
            server.state = _AFTER_ACTION[action]
            return True

    def change(self, change: dict) -> None:
        """``rename``, ``readdress``, ``reorder``, ``state`` or ``count``."""
        with self.lock:
            if "count" in change:
                self.reset(int(change["count"]))
            for server in (s for servers in self.world for s in servers):
                if server.id == change.get("rename"):
                    server.name += "-renamed"
                if server.id == change.get("readdress"):
                    server.public_ip = f"172.16.0.{len(server.name) % 250 + 1}"
                if server.id == change.get("state", {}).get("id"):
                    server.state = change["state"]["state"]
            if change.get("reorder"):
                for servers in self.world:
                    servers.reverse()

    def describe(self) -> dict:
        with self.lock:
            return {
                "accounts": [
                    {"settings": settings, "servers": [asdict(s) for s in self.world[number]]}
                    for number, settings in enumerate(self.accounts)
                ],
                "states": self.states, "parts": list(self.parts),
                "credential_names": list(self.credential_names),
                "limit_says_wait": self.limit_says_wait,
                "refused_status": self.refused_status,
            }

    def credentials(self, account: int) -> list[str]:
        settings = self.accounts[account]
        return [settings[name] for name in self.credential_names if settings.get(name)]

    # -- answering ---------------------------------------------------------

    def answer(self, request: FakeRequest) -> tuple[FakeReply, int | None]:
        """The reply, and whose credential the request carried."""
        account = self.account_of(request)
        if self._misplaced(request):
            account = None
        with self.lock:
            scenario = self.scenario
        early = self._fault(scenario, request)
        if early is not None:
            return early, account
        if account is None:
            return self.error(self.refused_status, "invalid credentials"), None
        change = request.method != "GET"
        if change and scenario.name == "power_refused":
            return self.error(409, "the server is locked"), account
        if change and scenario.name == "power_slow":
            self.stopped.wait(scenario.seconds)
            with self.lock:
                over = self.scenario is not scenario
            if over:  # it belongs to a test that has ended: change nothing
                return self.error(503, "too late"), account
        reply = self.routes(request, account) or self.error(404, "not found")
        if change and scenario.name == "power_error":  # done, but it says it failed
            return self.error(scenario.status, "internal error"), account
        return reply, account

    def places(self, request: FakeRequest) -> list[str]:
        """Where a credential stands: ``"header:name"``, ``"query:name"``, ``"path"``, ``"body"``."""
        needles = [
            form for number in range(len(self.accounts))
            for value in self.credentials(number) for form in forms(value)
        ]
        texts = [(f"header:{name}", value) for name, value in request.headers.items()]
        texts += [(f"query:{name}", value) for name, value in request.query.items()]
        texts += [("path", request.path), ("body", request.body.decode("utf-8", "replace"))]
        return [
            where for where, text in texts
            if any(needle in text or needle in _basic(text) for needle in needles)
        ]

    def _misplaced(self, request: FakeRequest) -> bool:
        """Whether a credential stands where ``credential_in`` does not allow it."""
        allowed = {place.lower() for place in self.credential_in}
        return bool(allowed) and any(
            place.lower() not in allowed for place in self.places(request)
        )

    def _fault(self, scenario: Scenario, request: FakeRequest) -> FakeReply | None:
        name = scenario.name
        if name in _ALWAYS:
            return _ALWAYS[name]
        if name == "limit":
            return self.rate_limited(scenario.seconds)
        if name == "unauthorized":
            return self.error(self.refused_status, "invalid credentials")
        if name == "forbidden":
            return self.error(403, "not allowed")
        if name == "down":
            return self.error(503, "unavailable")
        if name == "hang":
            self.stopped.wait(scenario.seconds)
            return self.error(503, "too late")
        if name == "echo":
            return self._echo(scenario.status, request)
        if name == "redirect":
            return FakeReply(302, headers={"Location": self.other_url + request.path})
        if name == "page2_fails" and self.page_of(request) > 1:
            return self.error(500, "internal error")
        if name == "part_down" and self.part_of(request) == scenario.part:
            return self.error(503, "zone unavailable")
        return None

    def _echo(self, status: int, request: FakeRequest) -> FakeReply:
        """An error that repeats every credential in every encoding."""
        values = [c for number in range(len(self.accounts)) for c in self.credentials(number)]
        said = [form for value in [*values, *request.headers.values()] for form in forms(value)]
        reply = self.error(status, "request was: " + " ".join(said))
        echoed = request.headers.get("authorization", "")
        return replace(reply, headers={**reply.headers, "X-Echo": echoed})


def _holds(text: str, credential: str) -> bool:
    """Whether *credential* stands in *text* as a whole value, not as part of one.

    It may follow a scheme or a name ("Bearer ", "key=", "user:") and stand
    between quotes.
    """
    whole = rf"""(?<![^\s"',;:&=]){re.escape(credential)}(?![^\s"',;:&])"""
    return re.search(whole, text) is not None


def _basic(value: str) -> str:
    """The decoded pair of an ``Authorization: Basic`` value, else nothing."""
    kind, _, encoded = value.partition(" ")
    if kind != "Basic":
        return ""
    try:
        return base64.b64decode(encoded).decode("utf-8", "replace")
    except ValueError:
        return ""
