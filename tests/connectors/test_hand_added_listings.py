"""Where a hidden hand-added server is left out: the fleet table and agents.

Everything that looks a server up keeps seeing it.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

import pytest

from servonaut.config.schema import (
    ConnectorProviderConfig,
    ConnectorsConfig,
    CustomServer,
    HiddenCustomServer,
)
from tests.contract_fakes import (
    FAMILY,
    registered_fake,  # noqa: F401
    use_private_caches,
)
from tests.test_instance_list_contract_providers import _app, _listed, _running
from tests.test_mcp_tools import make_tools

TWIN = "examplecloud-101"


@pytest.fixture(autouse=True)
def _private_caches(tmp_path, monkeypatch) -> None:
    use_private_caches(monkeypatch, tmp_path)


def _section(server_id: str = TWIN) -> ConnectorsConfig:
    return ConnectorsConfig(
        providers=[ConnectorProviderConfig(FAMILY, True, [])],
        hidden_custom_servers=[HiddenCustomServer("web-1", FAMILY, server_id)],
    )


def _custom_ids(rows) -> list:
    return [row["id"] for row in rows if row.get("is_custom")]


@pytest.mark.asyncio
@pytest.mark.parametrize("demo", [False, True])
@pytest.mark.parametrize("server_id, shown", [(TWIN, 0), ("examplecloud-9", 1)])
async def test_the_fleet_table_hides_it_only_beside_its_twin(
    tmp_path, registered_fake, server_id, shown, demo,  # noqa: F811
) -> None:
    app = _app(tmp_path, demo=demo)
    config = app.config_manager.get()
    config.custom_servers = [CustomServer("web-1", "9.9.9.9")]
    config.connectors = _section(server_id)
    async with _running(app):
        # Demo mode shows stand-ins, and leaves out the same server.
        assert len(_custom_ids(_listed(app))) == shown
        # What lookups read keeps it.
        assert len(_custom_ids(app.instances)) == 1


def _rows(**twin) -> list:
    own = {
        "id": "custom-web-1", "name": "web-1", "public_ip": "9.9.9.9", "port": 22,
        "is_custom": True, "provider": "custom", "region": "custom", "state": "unknown",
    }
    other = {
        "id": TWIN, "name": "web-1-cloud", "public_ip": "9.9.9.9", "provider": FAMILY,
        "region": "north", "state": "running", **twin,
    }
    return [own, other]


def _listing(rows: list, section: ConnectorsConfig, **filters) -> str:
    tools = make_tools()
    tools._config_manager.get.return_value.connectors = section
    tools._directory.all_instances = AsyncMock(return_value=rows)
    return str(asyncio.run(tools.list_instances(**filters)))


def test_agents_are_not_listed_a_hidden_server() -> None:
    text = _listing(_rows(), _section())
    assert TWIN in text and "custom-web-1" not in text
    assert "custom-web-1" in _listing(_rows(), ConnectorsConfig())
    assert "custom-web-1" in _listing(_rows()[:1], _section())


def test_a_filter_that_drops_the_twin_keeps_the_hand_added_server() -> None:
    assert "custom-web-1" in _listing(_rows(), _section(), region="custom")


def test_a_hidden_server_is_still_found_by_name_and_id() -> None:
    tools = make_tools(custom_instances=_rows()[:1])
    tools._config_manager.get.return_value.connectors = _section()
    for reference in ("custom-web-1", "web-1"):
        assert asyncio.run(tools._directory.find(reference))["id"] == "custom-web-1"
