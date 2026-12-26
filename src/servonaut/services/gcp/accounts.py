"""The Google Cloud accounts the provider registration hands to the app."""

from __future__ import annotations

import functools
import json
import logging
import math
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Sequence, Set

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
from servonaut.services.gcp.mapping import PROJECT_TAG
from servonaut.utils.atomic_file import write_json_atomic

if TYPE_CHECKING:
    from servonaut.config.schema import AppConfig

logger = logging.getLogger(__name__)

# The account registry names the server cache this way for every contract provider.
_CACHE_FILE = "gcp_cache.json"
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
    locations = LocationStore(_account_file(_LOCATIONS_FILE, settings.ref.key))
    return GcpBackend(settings, limits_from(config), locations=locations)


def forget_unlisted(
    before: Sequence[GcpAccountSettings], after: Sequence[GcpAccountSettings],
) -> None:
    """Drop what is cached about servers that no account names any more.

    A listing that fails shows the cache, so it must not keep the servers of
    a removed or renamed account, or of a project an account no longer names.
    A file that cannot be changed is logged, never raised.
    """
    named = _projects_by_key(after)
    for key, projects in _projects_by_key(before).items():
        cache = _account_file(_CACHE_FILE, key)
        # What a command-line lookup remembers of the last listing.
        record = cache.with_name(cache.name + ".listing")
        if key not in named:
            for path in (cache, record, _account_file(_LOCATIONS_FILE, key)):
                _delete(path)
        elif projects - named[key]:
            _drop_projects(cache, projects - named[key])
            _delete(record)


def _account_file(name: str, key: str) -> Path:
    """The file of one account, beside the server cache and keyed by its label."""
    from servonaut.services.cache_service import CacheService

    base_path = str(Path(CacheService.CACHE_PATH).with_name(name))
    return Path(account_cache_path(base_path, key)).expanduser()


def _projects_by_key(accounts: Sequence[GcpAccountSettings]) -> Dict[str, Set[str]]:
    named: Dict[str, Set[str]] = {}
    for account in accounts:
        named.setdefault(account.ref.key, set()).update(account.project_ids)
    return named


def _delete(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        logger.warning("Failed to delete a Google Cloud cache file: %s", exc)


def _drop_projects(path: Path, projects: Set[str]) -> None:
    """Take the servers of *projects* out of a server cache; its age stays."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        data["instances"] = [
            row for row in data["instances"]
            if row.get("tags", {}).get(PROJECT_TAG) not in projects
        ]
        # A kept problem text may be about a project that is gone.
        data.pop("problem", None)
        write_json_atomic(path, data)
    except FileNotFoundError:
        return
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        # Better no cache than one that still shows the dropped servers.
        logger.warning("Failed to rewrite a Google Cloud server cache: %s", exc)
        _delete(path)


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
