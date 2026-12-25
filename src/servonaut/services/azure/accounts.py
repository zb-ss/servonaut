"""The Azure accounts the provider registration hands to the app."""

from __future__ import annotations

import functools
from typing import TYPE_CHECKING, Dict, List, Sequence, Set

from servonaut.config.azure_accounts import (
    SIGN_IN_MACHINE,
    AzureAccountSettings,
    azure_accounts,
    resource_group_problem,
)
from servonaut.config.schema import AzureConfig
from servonaut.providers.descriptors import ProviderAccount
from servonaut.services.azure.auth import secret_values, sign_in_available
from servonaut.services.azure.backend import AzureBackend, AzureLimits
from servonaut.services.azure.errors import AzureReason, azure_error
from servonaut.services.azure.locations import AzureLocationStore
from servonaut.services.azure.mapping import SUBSCRIPTION_TAG
from servonaut.services.cloud_common.account_files import (
    account_file,
    delete_file,
    drop_rows_by_tag,
)
from servonaut.utils.numbers import positive_float, positive_int

if TYPE_CHECKING:
    from servonaut.config.schema import AppConfig

# The account registry names the server cache this way for every contract provider.
_CACHE_FILE = "azure_cache.json"
_LOCATIONS_FILE = "azure_locations.json"
# Azure's own upper limit for one page of a query.
_MAX_PAGE_SIZE = 1000


def limits_from(config: "AppConfig") -> AzureLimits:
    """The configured limits; an unusable number is replaced by the default."""
    block, defaults = config.azure, AzureConfig()
    seconds = {
        name: positive_float(getattr(block, name), getattr(defaults, name))
        for name in (
            "request_timeout_seconds", "sign_in_timeout_seconds",
            "operation_wait_seconds", "listing_timeout_seconds", "state_settle_seconds",
        )
    }
    return AzureLimits(
        **seconds,
        page_size=positive_int(block.page_size, defaults.page_size, maximum=_MAX_PAGE_SIZE),
    )


def backend_for(
    settings: AzureAccountSettings, config: "AppConfig",
) -> AzureBackend:
    """The backend of one account. Does no IO and never raises."""
    return AzureBackend(
        settings, limits_from(config),
        locations=AzureLocationStore(account_file(_LOCATIONS_FILE, settings.ref.key)),
        held_elsewhere=_held_elsewhere(settings, azure_accounts(config)),
    )


def forget_unlisted(
    before: Sequence[AzureAccountSettings], after: Sequence[AzureAccountSettings],
) -> None:
    """Drop what is cached about servers that no account names any more.

    A listing that fails shows the cache, so it must not keep the servers of a
    removed or renamed account, or of a subscription or resource group an
    account no longer names.
    """
    named = _subscriptions_by_key(after)
    narrowed = _narrowed_keys(before, after)
    for key, subscriptions in _subscriptions_by_key(before).items():
        cache = account_file(_CACHE_FILE, key)
        # What a command-line lookup remembers of the last listing.
        record = cache.with_name(cache.name + ".listing")
        if key not in named:
            for path in (cache, record, account_file(_LOCATIONS_FILE, key)):
                delete_file(path)
        elif key in narrowed:
            # Which cached servers are still listed cannot be told from the cache.
            delete_file(cache)
            delete_file(record)
        elif subscriptions - named[key]:
            drop_rows_by_tag(cache, SUBSCRIPTION_TAG, subscriptions - named[key])
            delete_file(record)


def provider_accounts(config: "AppConfig") -> List[ProviderAccount]:
    """The accounts to register; none while Azure is switched off."""
    if config.azure.enabled is not True:
        return []
    return [
        ProviderAccount(
            label=settings.ref.label,
            backend=functools.partial(_registered_backend, settings, config),
            secrets=secret_values(settings),
        )
        for settings in azure_accounts(config)
    ]


def _registered_backend(
    settings: AzureAccountSettings, config: "AppConfig",
) -> AzureBackend:
    """As :func:`backend_for`, but without the library a machine login needs.

    Raising marks the account as not available, which is told once, instead of
    a listing that fails at every start.
    """
    if settings.sign_in == SIGN_IN_MACHINE and not sign_in_available():
        raise azure_error(AzureReason.SIGN_IN_PACKAGE_MISSING)
    return backend_for(settings, config)


def _held_elsewhere(
    settings: AzureAccountSettings, accounts: Sequence[AzureAccountSettings],
) -> Dict[str, str]:
    """The subscriptions the account must leave to an earlier one, with its label.

    Only where both could list the same server: two accounts may share a
    subscription when each names resource groups of its own.
    """
    listing: Dict[str, List[AzureAccountSettings]] = {}
    for account in accounts:
        held: Dict[str, str] = {}
        for subscription in account.subscription_ids:
            earlier = listing.setdefault(subscription, [])
            other = next((one for one in earlier if _overlap(one, account)), None)
            if other is None:
                earlier.append(account)
            else:
                held[subscription] = other.ref.label
        if account.ref.key == settings.ref.key:
            return held
    return {}


def _overlap(first: AzureAccountSettings, second: AzureAccountSettings) -> bool:
    if not first.resource_groups or not second.resource_groups:
        return True
    return bool(_groups(first) & _groups(second))


def _groups(account: AzureAccountSettings) -> Set[str]:
    """The usable group names; Azure compares them without case."""
    return {
        name.casefold() for name in account.resource_groups
        if resource_group_problem(name) is None
    }


def _subscriptions_by_key(
    accounts: Sequence[AzureAccountSettings],
) -> Dict[str, Set[str]]:
    named: Dict[str, Set[str]] = {}
    for account in accounts:
        named.setdefault(account.ref.key, set()).update(account.subscription_ids)
    return named


def _narrowed_keys(
    before: Sequence[AzureAccountSettings], after: Sequence[AzureAccountSettings],
) -> Set[str]:
    """The accounts whose resource groups now leave out what they listed."""
    old = {account.ref.key: _groups(account) for account in before}
    return {
        account.ref.key for account in after
        if account.resource_groups and account.ref.key in old
        and (not old[account.ref.key] or old[account.ref.key] - _groups(account))
    }
