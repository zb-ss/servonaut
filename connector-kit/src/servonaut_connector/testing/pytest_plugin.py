"""Fixtures for a connector's own tests.

In ``tests/conftest.py``::

    pytest_plugins = ["servonaut_connector.testing.pytest_plugin"]

    @pytest.fixture
    def kit_provider():
        return FakeAcme()

    @pytest.fixture
    def kit_connector():
        from servonaut_acme import connector
        return connector

and in a test: ``assert kit.list_servers()["complete"]``.

In these tests a mistake of the connector is raised, with its text: an
exception in your code, and a server value the app would not take.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from servonaut_connector.testing._control import Running, running

_TEST_API = "SERVONAUT_CONNECTOR_TEST_API"
_PAGES_MAX = 1000


class Kit:
    """The connector and its stand-in.

    With ``show_errors`` (the default) a mistake of the connector is raised.
    With ``show_errors=False`` calls answer exactly as the app would see them.
    """

    def __init__(self, connector: Any, fake: Running, show_errors: bool = True) -> None:
        connector._check_handlers()
        connector._testing = show_errors
        self.connector = connector
        self.fake = fake

    def call(self, tool: str, **arguments: Any) -> dict:
        """One tool call. A failure is ``{"error": {"code", "message"}}``."""
        return self.connector._call(tool, arguments)[0]

    def describe(self) -> dict:
        return self.call("servonaut_describe")

    def list_servers(self) -> dict:
        """All pages together: ``servers``, ``complete``, ``problems``."""
        result: dict = {"servers": [], "complete": True, "problems": []}
        arguments: dict = {}
        for _ in range(_PAGES_MAX):
            page = self.call("servonaut_list_servers", **arguments)
            if "error" in page:
                return page
            result["servers"] += page["servers"]
            result["problems"] += page["problems"]
            result["complete"] = result["complete"] and page["complete"]
            if "next_cursor" not in page:
                return result
            arguments = {"cursor": page["next_cursor"]}
        raise AssertionError("The listing does not end.")

    def state(self, server_id: str) -> dict:
        return self.call("servonaut_server_state", id=server_id)

    def power(self, server_id: str, action: str) -> dict:
        """One power action. ``accepted`` says only that your function returned
        without an error: read the state, or ``fake.actions``, to see that the
        provider was asked to do it.
        """
        return self.call("servonaut_power", id=server_id, action=action)


@pytest.fixture
def kit_provider() -> Any:
    raise pytest.UsageError("Define a fixture kit_provider that gives your FakeProvider.")


@pytest.fixture
def kit_connector() -> Any:
    raise pytest.UsageError("Define a fixture kit_connector that gives your connector.")


@pytest.fixture
def kit_fake(kit_provider: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[Running]:
    """The stand-in, with the first account's settings in the environment."""
    with running(kit_provider) as fake:
        for name, value in kit_provider.accounts[0].items():
            monkeypatch.setenv(name, value)
        monkeypatch.setenv(_TEST_API, fake.url)
        yield fake


@pytest.fixture
def kit(kit_fake: Running, kit_connector: Any) -> Iterator[Kit]:
    kit_connector._reset()
    try:
        yield Kit(kit_connector, kit_fake)
    finally:
        kit_connector._testing = False
