"""Where the generic power tools are registered, gated and listed."""

from __future__ import annotations

import asyncio
from unittest.mock import MagicMock

import pytest

from servonaut.config.schema import AppConfig, MCPConfig
from servonaut.mcp.guards import CommandGuard
from servonaut.mcp.tool_schemas import TOOL_SCHEMAS, chat_tool_names, mcp_tool_list
from servonaut.mcp.tools import ServonautTools
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.services.ai_tool_bridge import _LOCAL_TOOL_HANDLERS, _TOOL_GUARDS
from servonaut.services.chat_tools import POWER_TOOLS, allow_all_covers, confirmation_tier

from .contract_fakes import fake_provider, registered_fake, use_private_caches  # noqa: F401

TOOLS = ("server_start", "server_stop", "server_reboot")


def _tools(account_registry=None) -> ServonautTools:
    config_manager = MagicMock()
    config_manager.get.return_value = AppConfig()
    return ServonautTools(
        config_manager, MagicMock(), MagicMock(), MagicMock(), MagicMock(), MagicMock(),
        MagicMock(), CommandGuard(MCPConfig()), MagicMock(),
        account_registry=account_registry,
    )


@pytest.mark.parametrize("name", TOOLS)
def test_standard_tier(name):
    readonly = CommandGuard(MCPConfig(guard_level="readonly"))
    standard = CommandGuard(MCPConfig(guard_level="standard"))
    assert readonly.check_tool(name)[0] is False
    assert standard.check_tool(name)[0] is True


@pytest.mark.parametrize("name", TOOLS)
def test_schema_bridge_and_confirmation(name):
    spec = TOOL_SCHEMAS[name]
    assert spec["schema"]["required"] == ["identifier"]
    assert set(spec["schema"]["properties"]) == {"identifier", "account"}
    assert spec["chat_exposed"] is False
    assert name not in chat_tool_names()
    assert asyncio.iscoroutinefunction(getattr(ServonautTools, name))
    # Ready for the day chat is switched on: routed, asked about every time.
    assert _TOOL_GUARDS[name] == "standard"
    assert _LOCAL_TOOL_HANDLERS[name] == name
    assert name in POWER_TOOLS
    assert confirmation_tier(name) == "standard"
    assert not allow_all_covers(name, "standard")


def test_the_gate_drops_exactly_these_tools():
    on = {tool.name for tool in mcp_tool_list(have_server_power=True)}
    off = {tool.name for tool in mcp_tool_list(have_server_power=False)}
    assert on - off == set(TOOLS)


def test_has_server_power_follows_usable_accounts(registered_fake):  # noqa: F811
    assert _tools(AccountRegistry(AppConfig())).has_server_power is True
    assert _tools().has_server_power is False


def test_has_server_power_needs_a_power_action(tmp_path, monkeypatch):
    use_private_caches(monkeypatch, tmp_path)
    with fake_provider(frozenset(("list", "state"))):
        assert _tools(AccountRegistry(AppConfig())).has_server_power is False


def test_has_server_power_needs_an_account(tmp_path, monkeypatch):
    use_private_caches(monkeypatch, tmp_path)
    with fake_provider(servers={}):
        assert _tools(AccountRegistry(AppConfig())).has_server_power is False


def test_nothing_registered_means_no_power():
    assert _tools(AccountRegistry(AppConfig())).has_server_power is False


@pytest.mark.parametrize("usable", [True, False])
def test_the_server_lists_them_only_when_usable(monkeypatch, usable):
    types = pytest.importorskip("mcp.types")
    from servonaut.mcp import server as mcp_server

    tools = MagicMock()
    tools.has_server_power = usable
    monkeypatch.setattr(mcp_server, "build_headless_tools", lambda *a, **k: tools)
    server = mcp_server.create_mcp_server()
    handler = server.request_handlers[types.ListToolsRequest]
    result = asyncio.run(handler(types.ListToolsRequest(method="tools/list")))
    listed = {tool.name for tool in result.root.tools}
    assert (set(TOOLS) <= listed) is usable
    assert not usable or "server_reboot" in mcp_server.server_instructions(record_findings=False)


@pytest.mark.parametrize("name, note", [
    ("server_stop", "On Google Cloud a temporary public IP address is released."),
    ("server_reboot",
     "On Google Cloud this is a hard reset without an operating system shutdown."),
])
def test_the_description_says_what_google_cloud_does_differently(name, note):
    assert note in TOOL_SCHEMAS[name]["description"]
