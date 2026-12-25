"""The ordered provider lists, pinned.

Each list is its own subset in its own order, so none is derived from the
descriptor table. These tests fail when one changes by accident.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from servonaut.config import accounts
from servonaut.providers.descriptors import families
from servonaut.screens import _fleet_filter
from servonaut.services import redaction_service
from servonaut.services.accounts import headless
from servonaut.services.relay_executors import RelayExecutors
from servonaut.services.relay_listener import _resolve_providers_configured


def _registry() -> SimpleNamespace:
    return SimpleNamespace(fleet=lambda provider: provider)


def _mcp_inventory_order() -> tuple:
    from servonaut.mcp.tools import ServonautTools

    stub = SimpleNamespace(_accounts=_registry(), has_hetzner_robot=True)
    return tuple(ServonautTools._provider_inventories(stub))


def _relay_inventory_order() -> tuple:
    return tuple(RelayExecutors._inventories(SimpleNamespace(_accounts=_registry())))


def _relay_fallback() -> tuple:
    # An app with every service and no account registry. The result is
    # sorted, so this pins which providers are asked about.
    app = SimpleNamespace(**{f"{name}_service": object() for name in families()})
    return tuple(_resolve_providers_configured(app))


# The exact value of each list is the point of its pin.
PINS = {
    # Providers that take account settings.
    "accounts": (lambda: accounts.PROVIDERS, ("aws", "hetzner", "ovh")),
    # Providers a headless surface lists, in listing order.
    "headless": (lambda: headless.PROVIDERS, ("aws", "hetzner", "ovh", "hetzner-robot")),
    # The order a server reference is looked up in.
    "lookup": (
        lambda: headless._LOOKUP_ORDER,
        ("aws", "custom", "ovh", "hetzner", "hetzner-robot"),
    ),
    # The order of the fleet's provider chips.
    "chips": (
        lambda: _fleet_filter.PROVIDERS,
        ("aws", "ovh", "hetzner", "hetzner-robot", "custom", "shared"),
    ),
    # The order agent tools list servers in.
    "mcp": (_mcp_inventory_order, ("aws", "ovh", "hetzner", "hetzner-robot", "gcp", "azure")),
    # The order relayed commands look a server up in.
    "relay": (_relay_inventory_order, ("aws", "ovh", "hetzner", "gcp", "azure")),
    # The providers the relay advertises without an account registry.
    "relay_fallback": (_relay_fallback, ("aws", "hetzner", "ovh")),
    # Account labels demo mode leaves readable.
    "redaction": (
        lambda: tuple(sorted(redaction_service._PROVIDER_ACCOUNT_LABELS)),
        ("aws", "azure", "gcp", "hetzner", "ovh"),
    ),
}


@pytest.mark.parametrize("name", PINS)
def test_provider_list_is_unchanged(name: str) -> None:
    read, expected = PINS[name]
    assert read() == expected


@pytest.mark.parametrize("name", PINS)
def test_every_member_is_a_known_family(name: str) -> None:
    read, _expected = PINS[name]
    assert set(read()) <= set(families())
