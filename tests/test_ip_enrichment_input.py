"""Only IP addresses are looked up: other words never reach a lookup service."""
from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.ip_enrichment_service import (
    IPEnrichmentService,
    ip_address_values,
)
from tests.test_mcp_tools import make_tools


def _run(coro):
    return asyncio.run(coro)


def test_ip_address_values_keep_only_addresses():
    values = [
        " 1.1.1.1 ", "8.8.8.8", "8.8.8.8", "2606:4700:4700::1111",
        "example.org", "10.0.0.0/8", "fe80::1%eth0", "999.1.1.1", "", "a.b.c.d",
        "1.1.1.1:80", None, 5,
    ]
    assert ip_address_values(values) == ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"]


def test_service_makes_no_request_for_words_that_are_not_addresses():
    service = IPEnrichmentService(config_manager=None)
    service._post_json = AsyncMock()
    service._get_json = AsyncMock()
    assert _run(service.enrich(["example.org", "10.0.0.0/8", "host-1"])) == []
    service._post_json.assert_not_called()
    service._get_json.assert_not_called()


def test_tool_returns_validation_error_without_a_request_for_words():
    tools = make_tools()
    service = MagicMock()
    service.max_ips = 100
    service.enrich = AsyncMock(return_value=[])
    tools._ip_enrichment_service = service
    result = _run(tools.enrich_ips("data.example.org, host-1 10.0.0.0/8"))
    assert result.startswith("validation:")
    service.enrich.assert_not_called()
    args = tools._audit.log.call_args.args
    assert args[0] == "enrich_ips" and args[3] is False
    assert args[4] == "validation: no_valid_ip_addresses"


def test_tool_passes_only_addresses_to_the_service():
    tools = make_tools()
    service = MagicMock()
    service.max_ips = 100
    service.enrich = AsyncMock(return_value=[])
    tools._ip_enrichment_service = service
    _run(tools.enrich_ips("1.1.1.1 data.example.org 9.9.9.9"))
    service.enrich.assert_awaited_once_with(["1.1.1.1", "9.9.9.9"])


@pytest.mark.parametrize("value", [None, 5, ["1.1.1.1"]])
def test_tool_handles_a_value_that_is_not_text(value):
    tools = make_tools()
    result = _run(tools.enrich_ips(value))
    assert result.startswith("Error:")


def test_only_globally_routable_addresses_are_looked_up():
    values = ["10.1.2.3", "192.168.0.9", "127.0.0.1", "169.254.1.1", "::1", "fe80::1", "9.9.9.9"]
    assert ip_address_values(values) == ["9.9.9.9"]


def test_tool_gives_a_validation_error_for_private_addresses_only():
    tools = make_tools()
    service = MagicMock()
    service.max_ips = 100
    service.enrich = AsyncMock(return_value=[])
    tools._ip_enrichment_service = service
    result = _run(tools.enrich_ips("10.0.0.5, 127.0.0.1"))
    assert result.startswith("validation:")
    service.enrich.assert_not_called()
