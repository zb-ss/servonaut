"""A registered contract provider with in-memory backends, for tests.

Use the ``registered_fake`` fixture (import it into the test module), or
:func:`fake_provider` when a test needs its own capabilities or servers.
Both register the family ``examplecloud`` with two accounts, ``prod`` (the
primary) and ``lab``, and always unregister it. :func:`without_builtin` frees
the name of a provider the app registers itself.

A config from ``AppConfig()`` or any other works: the accounts do not come
from it.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

import pytest

from servonaut.providers import descriptors
from servonaut.providers.contract import (
    ListingProblem,
    PowerAction,
    ServerListing,
    ServerRecord,
)
from servonaut.providers.descriptors import (
    ProviderAccount,
    ProviderDescriptor,
    register_provider,
    unregister_provider,
)
from servonaut.services.cache_service import CacheService

FAMILY = "examplecloud"
TITLE = "ExampleCloud"
CAPABILITIES = frozenset(("list", "state", "power.start", "power.stop", "power.reboot"))
ACCOUNTS = ("prod", "lab")


def record(native_id: str, name: str, **fields) -> ServerRecord:
    """A running server; override any field by keyword."""
    fields.setdefault("state", "running")
    return ServerRecord(id=native_id, name=name, **fields)


def default_servers() -> Dict[str, List[ServerRecord]]:
    """Both accounts hold a server named ``web-1``.

    ``prod``'s has addresses and no hints; ``lab``'s has only a host name
    and every SSH hint.
    """
    return {
        "prod": [record("101", "web-1", public_ip="9.9.9.9", private_ip="10.0.0.11")],
        "lab": [record(
            "202", "web-1", hostname="web-1.lab.example", ssh_username="deploy",
            ssh_port=2222,
        )],
    }


class FakeBackend:
    """One account. Change the attributes to change what it does next."""

    def __init__(
        self,
        servers: Sequence[ServerRecord] = (),
        capabilities: frozenset = CAPABILITIES,
        fail_with: Optional[BaseException] = None,
        complete: bool = True,
    ) -> None:
        self.servers = list(servers)
        self.capabilities = capabilities
        # Raised by every call while set.
        self.fail_with = fail_with
        self.complete = complete
        self.problems: List[ListingProblem] = []
        # Answers for server_state, used up in order before the record's own.
        self.states: List[str] = []
        self.list_calls = 0
        self.state_calls: List[str] = []
        self.power_calls: List[Tuple[str, PowerAction]] = []

    async def list_servers(self) -> ServerListing:
        self.list_calls += 1
        self._maybe_fail()
        return ServerListing(tuple(self.servers), self.complete, tuple(self.problems))

    async def server_state(self, native_id: str) -> str:
        self.state_calls.append(native_id)
        self._maybe_fail()
        if self.states:
            return self.states.pop(0)
        return next((s.state for s in self.servers if s.id == native_id), "unknown")

    async def power(self, native_id: str, action: PowerAction) -> None:
        self.power_calls.append((native_id, action))
        self._maybe_fail()

    def set_state(self, native_id: str, state: str) -> None:
        self.servers = [
            replace(s, state=state) if s.id == native_id else s for s in self.servers
        ]

    def _maybe_fail(self) -> None:
        if self.fail_with is not None:
            raise self.fail_with


@dataclass
class FakeProvider:
    family: str
    descriptor: ProviderDescriptor
    # By account label, the primary account first.
    backends: Dict[str, FakeBackend]


@contextlib.contextmanager
def fake_provider(
    capabilities: frozenset = CAPABILITIES,
    servers: Optional[Mapping[str, Sequence[ServerRecord]]] = None,
    secrets: Optional[Mapping[str, Tuple[str, ...]]] = None,
) -> Iterator[FakeProvider]:
    """Register the fake family, one account per key of *servers*.

    Cache files go beside ``CacheService.CACHE_PATH``; point that somewhere
    private first (the fixture does).
    """
    listed = default_servers() if servers is None else servers
    backends = {
        label: FakeBackend(records, capabilities) for label, records in listed.items()
    }
    descriptor = ProviderDescriptor(FAMILY, TITLE, capabilities)

    def accounts(_config) -> List[ProviderAccount]:
        return [
            ProviderAccount(
                label, lambda backend=backend: backend, (secrets or {}).get(label, ()),
            )
            for label, backend in backends.items()
        ]

    register_provider(descriptor, accounts=accounts)
    try:
        yield FakeProvider(FAMILY, descriptor, backends)
    finally:
        unregister_provider(FAMILY)


@contextlib.contextmanager
def without_builtin(family: str) -> Iterator[None]:
    """Take a provider of the app's own out of the registry for a while."""
    saved = dict(descriptors._REGISTERED)
    unregister_provider(family)
    try:
        yield
    finally:
        # Put back in the same order, which listings and filters follow.
        descriptors._REGISTERED.clear()
        descriptors._REGISTERED.update(saved)


def use_private_caches(monkeypatch: pytest.MonkeyPatch, directory: Path) -> None:
    monkeypatch.setattr(CacheService, "CACHE_PATH", directory / "cache.json")


@pytest.fixture
def registered_fake(tmp_path, monkeypatch) -> Iterator[FakeProvider]:
    use_private_caches(monkeypatch, tmp_path)
    with fake_provider() as provider:
        yield provider
