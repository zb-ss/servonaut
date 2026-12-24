"""The Google Cloud accounts the provider registration hands to the app."""

from __future__ import annotations

import functools
import math
from pathlib import Path
from typing import TYPE_CHECKING, Any, List

from servonaut.config.accounts import account_cache_path
from servonaut.config.gcp_accounts import (
    SIGN_IN_KEY_FILE,
    GcpAccountSettings,
    gcp_accounts,
)
from servonaut.config.schema import GCPConfig
from servonaut.providers.contract import ErrorCode
from servonaut.providers.descriptors import ProviderAccount
from servonaut.services.gcp.auth import key_file_secrets, sign_in_available
from servonaut.services.gcp.backend import GcpBackend, GcpLimits
from servonaut.services.gcp.errors import GcpError, GcpReason
from servonaut.services.gcp.locations import LocationStore

if TYPE_CHECKING:
    from servonaut.config.schema import AppConfig

_LOCATIONS_FILE = "gcp_locations.json"
# Google's own upper limit for one page of a list.
_MAX_PAGE_SIZE = 500


def limits_from(config: "AppConfig") -> GcpLimits:
    """The configured limits; an unusable number is replaced by the default."""
    block, defaults = config.gcp, GCPConfig()

    def seconds(name: str) -> float:
        value = getattr(block, name)
        return float(value) if _is_positive(value) else getattr(defaults, name)

    def count(name: str) -> int:
        value = getattr(block, name)
        return value if type(value) is int and value > 0 else getattr(defaults, name)

    return GcpLimits(
        request_timeout_seconds=seconds("request_timeout_seconds"),
        sign_in_timeout_seconds=seconds("sign_in_timeout_seconds"),
        operation_wait_seconds=seconds("operation_wait_seconds"),
        listing_timeout_seconds=seconds("listing_timeout_seconds"),
        page_size=min(count("page_size"), _MAX_PAGE_SIZE),
        max_parallel_projects=count("max_parallel_projects"),
    )


def backend_for(settings: GcpAccountSettings, config: "AppConfig") -> GcpBackend:
    """The backend of one account. Does no IO and never raises."""
    from servonaut.services.cache_service import CacheService

    # Beside the account's server cache, and keyed by its label like it.
    base_path = str(Path(CacheService.CACHE_PATH).with_name(_LOCATIONS_FILE))
    locations = LocationStore(
        Path(account_cache_path(base_path, settings.ref.key)).expanduser()
    )
    return GcpBackend(settings, limits_from(config), locations=locations)


def provider_accounts(config: "AppConfig") -> List[ProviderAccount]:
    """The accounts to register; none while Google Cloud is switched off."""
    if config.gcp.enabled is not True:
        return []
    return [
        ProviderAccount(
            label=settings.ref.label,
            backend=functools.partial(_registered_backend, settings, config),
            secrets=_secrets(settings),
        )
        for settings in gcp_accounts(config)
    ]


def _registered_backend(settings: GcpAccountSettings, config: "AppConfig") -> GcpBackend:
    """As :func:`backend_for`, but without the sign-in library there is none.

    Raising marks the account as not available, which is told once, instead of
    a listing that fails at every start. The registry may be built on the
    interface thread, so the message names no install command: working one out
    can run another program.
    """
    if not sign_in_available():
        raise GcpError(
            ErrorCode.INVALID_SETTINGS,
            "Google sign-in support is not installed. Open Settings, Google Cloud, "
            "for the install command.",
            reason=GcpReason.SIGN_IN_PACKAGE_MISSING,
        )
    return backend_for(settings, config)


def _secrets(settings: GcpAccountSettings) -> tuple:
    """What a message about this account must never show."""
    if settings.sign_in != SIGN_IN_KEY_FILE or not settings.credentials_path:
        return ()
    return key_file_secrets(settings.credentials_path)


def _is_positive(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value) and value > 0
    except OverflowError:
        return False
