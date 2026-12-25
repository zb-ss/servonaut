"""The contract providers that ship with the app.

Every process registers them when :mod:`servonaut.providers` is imported, so
what is registered never depends on which module happened to load first.
Nothing of a provider is imported until the config switches it on: someone who
does not use it pays nothing for it.
"""

from __future__ import annotations

from typing import Any, Sequence, Tuple

from servonaut.providers.descriptors import (
    AccountsSource,
    ProviderAccount,
    ProviderDescriptor,
    register_provider,
    registered,
)

GCP_DESCRIPTOR = ProviderDescriptor(
    "gcp", "Google Cloud",
    frozenset(("list", "state", "power.start", "power.stop", "power.reboot")),
    # services.gcp.mapping.PROJECT_TAG, which is not imported before it is used.
    project_tag="gcp-project",
)


def _gcp_accounts(config: Any) -> Sequence[ProviderAccount]:
    """The Google Cloud accounts; none, and no import, while it is switched off."""
    if config.gcp.enabled is not True:
        return []
    from servonaut.services.gcp.accounts import provider_accounts

    return provider_accounts(config)


AZURE_DESCRIPTOR = ProviderDescriptor(
    "azure", "Azure",
    frozenset(("list", "state", "power.start", "power.stop", "power.reboot")),
    # services.azure.mapping.SUBSCRIPTION_TAG, not imported before it is used.
    project_tag="azure-subscription",
    # services.azure.mapping.RESOURCE_GROUP_TAG, likewise.
    group_tag="azure-resource-group",
    project_is_subscription=True,
)


def _azure_accounts(config: Any) -> Sequence[ProviderAccount]:
    """The Azure accounts; none, and no import, while it is switched off."""
    if config.azure.enabled is not True:
        return []
    from servonaut.services.azure.accounts import provider_accounts

    return provider_accounts(config)


_BUILTIN: Tuple[Tuple[ProviderDescriptor, AccountsSource], ...] = (
    (GCP_DESCRIPTOR, _gcp_accounts),
    (AZURE_DESCRIPTOR, _azure_accounts),
)


def register_builtin() -> None:
    """Register each built-in provider that is not registered yet."""
    present = {descriptor.id for descriptor in registered()}
    for descriptor, accounts in _BUILTIN:
        if descriptor.id not in present:
            register_provider(descriptor, accounts=accounts, builtin=True)
