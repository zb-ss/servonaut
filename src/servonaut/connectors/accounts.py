"""The accounts of installed connectors, as the account registry gets them.

An account's backend starts nothing when it is built. What is started is put
together at each call, from the settings as they are then.
"""

from __future__ import annotations

import functools
import logging
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, FrozenSet, List, Optional, Set, Tuple

from servonaut.config.accounts import account_cache_path, connector_account_problems
from servonaut.config.schema import ConnectorAccount
from servonaut.config.secrets import resolve_secret
from servonaut.connectors import rules
from servonaut.connectors.backend import ConnectorBackend
from servonaut.connectors.launch import LaunchError, LaunchSpec, build_spec
from servonaut.connectors.limits import HostLimits, limits_from
from servonaut.connectors.manifest import Manifest, ManifestError, load_manifest
from servonaut.connectors.store import (
    ConnectorStore,
    Record,
    StoreError,
    default_root,
    release_problem,
)
from servonaut.providers.descriptors import AccountsSource, ProviderAccount

if TYPE_CHECKING:
    from servonaut.config.manager import ConfigManager
    from servonaut.config.schema import AppConfig
    from servonaut.connectors.market.gate import Verdict

logger = logging.getLogger(__name__)

MANIFEST_NAME = "connector.toml"
# The settings last built from: what an account's next call is made with.
_config: Optional["AppConfig"] = None


@dataclass(frozen=True)
class SavedAccount:
    """One account as the config had it, to see later what was removed."""

    family: str
    uid: str
    label: str


class _Host:
    """The app's connector host, loaded and made by the first call."""

    def __init__(self, limits: HostLimits) -> None:
        self._limits = limits

    async def call(
        self, spec: LaunchSpec, tool: str, arguments: Dict[str, Any], timeout: float,
    ) -> dict:
        from servonaut.connectors.host import get_host

        return await get_host(self._limits).call(spec, tool, arguments, timeout)


def use_config(config: "AppConfig") -> None:
    global _config
    _config = config


def connector_store(limits: HostLimits) -> ConnectorStore:
    return ConnectorStore(default_root(), limits.transport.write_timeout_seconds)


def load_record_manifest(record: Record) -> Manifest:
    """The manifest of an installed connector.

    Raises:
        ManifestError: The file can't be read or is not a valid manifest.
    """
    return load_manifest(Path(record.path) / MANIFEST_NAME)


def _enabled_accounts(config: "AppConfig") -> List[Tuple[str, int, ConnectorAccount]]:
    """``(family, index, account)`` of every account that is switched on."""
    if config.connectors.enabled is not True:
        return []
    found: Dict[str, list] = {}
    for section in config.connectors.providers:
        if section.enabled:
            # One section per family, as the registry knows one provider each.
            found.setdefault(section.family, section.accounts)
    return [
        (family, index, account)
        for family, accounts in found.items()
        for index, account in enumerate(accounts)
    ]


def enabled_accounts(config: "AppConfig", family: str) -> List[ConnectorAccount]:
    """The accounts of *family* that are switched on, in their order."""
    return [item for name, _index, item in _enabled_accounts(config) if name == family]


def _verdict(record: Record) -> Optional["Verdict"]:
    """What the signed list says now; None for a connector from a folder.

    One that may not run any more has its processes stopped here, so that a
    block that arrives does not wait for the accounts to be built again.
    """
    if record.install is None:
        return None
    from servonaut.connectors.market import gate

    verdict = gate.verdict_of(default_root(), record, int(time.time()))
    host = sys.modules.get("servonaut.connectors.host")
    if verdict.stops and host is not None and host.host_if_started() is not None:
        host.host_if_started().stop_family(record.family)
    return verdict


def _stopped(family: str) -> bool:
    """Whether the signed list no longer lets *family* run. Starts nothing."""
    try:
        record = connector_store(limits_from(_config)).record(family)
    except StoreError:
        return False  # the start says what is wrong with the list of connectors
    verdict = None if record is None else _verdict(record)
    return verdict is not None and verdict.stops


def spec_for(family: str, uid: str, *, keeping: bool = False) -> LaunchSpec:
    """The process of one account as its settings are now.

    Args:
        keeping: Ask for what may go on running, not for a start.

    Raises:
        StoreError: The account or the connector is gone.
        LaunchError: The connector or a setting can't be used.
    """
    config = _config
    account = next(
        (item for name, _index, item in _enabled_accounts(config)
         if name == family and item.uid == uid),
        None,
    )
    if account is None:
        raise StoreError("This account was removed or switched off. Refresh the list.")
    limits = limits_from(config)
    store = connector_store(limits)
    record = store.record(family)
    if record is None:
        raise StoreError("This connector is not installed any more.")
    verdict = _verdict(record)
    broken = release_problem(record)
    if broken:  # before a file of it is read
        raise LaunchError("record_outdated", broken)
    try:
        manifest = load_record_manifest(record)
    except ManifestError as exc:
        raise LaunchError("record_outdated", f"{record.title}: {exc}") from None
    home = store.private_home(family, uid)
    return build_spec(
        record, manifest, account, limits, os.environ, home,
        verdict=verdict, keeping=keeping,
    )


def _secrets(account: ConnectorAccount, manifest: Manifest) -> Tuple[str, ...]:
    """The account's secrets, as stored and as they resolve."""
    keys = {setting.key for setting in manifest.settings if setting.kind == "secret"}
    found = list(account.secret_values(keys))
    for value in tuple(found):
        try:
            found.append(resolve_secret(value, warn_unreadable=False))
        except (ValueError, RuntimeError):  # the launch says which setting
            continue
    return tuple(dict.fromkeys(value for value in found if value))


def _backend(
    family: str, title: str, capabilities: FrozenSet[str], uid: str,
    problem: Optional[str], limits: HostLimits,
) -> ConnectorBackend:
    if problem:
        raise ValueError(problem)
    return ConnectorBackend(
        title, functools.partial(spec_for, family, uid), capabilities,
        limits, _Host(limits), functools.partial(_stopped, family),
    )


def _label_problems(config: "AppConfig") -> Dict[Tuple[str, int], str]:
    """The labels an account can't be used with.

    Of two connector accounts with one label, the registry itself keeps the
    one built first and refuses the other; here only the one that has no
    claim to it at all is refused.
    """
    problems = connector_account_problems(config)
    refs: Dict[str, List[Tuple[str, int]]] = {}
    for family, index, account in _enabled_accounts(config):
        refs.setdefault(account.label.strip().lower(), []).append((family, index))
    held = {
        spot for spots in refs.values()
        if any(spot not in problems for spot in spots) for spot in spots
    }
    return {spot: text for spot, text in problems.items() if spot not in held}


def provider_accounts(family: str, manifest: Manifest) -> AccountsSource:
    """The accounts source of one connector, for its registration."""

    def source(config: "AppConfig") -> List[ProviderAccount]:
        problems = _label_problems(config)
        limits = limits_from(config)
        entries = []
        uids: Set[str] = set()
        for name, index, account in _enabled_accounts(config):
            if name != family:
                continue
            problem = problems.get((family, index))
            if not account.uid or account.uid in uids:
                problem = problem or "it has no ID of its own; remove it and add it again"
            uids.add(account.uid)
            entries.append(ProviderAccount(
                label=account.label.strip(),
                backend=functools.partial(
                    _backend, family, manifest.title, manifest.capabilities,
                    account.uid, problem, limits,
                ),
                secrets=_secrets(account, manifest),
            ))
        return entries

    return source


def live_fingerprints(config: "AppConfig") -> Dict[Tuple[str, str], str]:
    """``(family, label)`` to the fingerprint its process has to have."""
    use_config(config)
    live: Dict[Tuple[str, str], str] = {}
    for family, _index, account in _enabled_accounts(config):
        try:
            spec = spec_for(family, account.uid, keeping=True)
        except (StoreError, LaunchError) as exc:
            logger.debug("No process for a %s account: %s", family, exc)
            continue
        live[(family, spec.account)] = spec.fingerprint
    return live


def account_state(config: "AppConfig", family: str, uid: str) -> str:
    """``ready``, or why the account can't be used, as a code."""
    use_config(config)
    for name, index, account in _enabled_accounts(config):
        if name == family and account.uid == uid:
            if (family, index) in connector_account_problems(config):
                return "label_invalid"
            try:
                spec_for(family, uid)
            except LaunchError as exc:
                return exc.code
            except StoreError:
                return "unavailable"
            return "ready"
    return "switched_off"


def account_snapshot(config: "AppConfig") -> List[SavedAccount]:
    """Every configured account, switched on or not.

    Taken before a change and after it, for :func:`forget_unlisted`.
    """
    return [
        SavedAccount(section.family, account.uid, account.label.strip())
        for section in config.connectors.providers
        for account in section.accounts
    ]


def forget_unlisted(before: List[SavedAccount], after: List[SavedAccount]) -> None:
    """Drop what is kept for accounts that are gone or have another name.

    The cached servers go with a label, the private folder with an account.
    What can't be deleted is logged, never raised.
    """
    named = {(item.family, item.label.lower(), item.uid) for item in after}
    kept = {(item.family, item.uid) for item in after}
    for item in before:
        if (item.family, item.label.lower(), item.uid) not in named:
            _delete_cache(item.family, item.label.lower())
        if (item.family, item.uid) not in kept:
            _remove_home(item.family, item.uid)


def remove_family_accounts(manager: "ConfigManager", family: str) -> None:
    """Delete the saved accounts of a connector and what is kept for them.

    That includes what was chosen about servers added by hand: which are hidden
    behind one of the connector's, and which pairs stay listed both.
    """
    from servonaut.connectors.hand_added import dismissed_parts

    config = manager.get()
    before = account_snapshot(config)
    config.connectors.providers = [
        item for item in config.connectors.providers if item.family != family
    ]
    config.connectors.hidden_custom_servers = [
        item for item in config.connectors.hidden_custom_servers if item.family != family
    ]
    config.connectors.dismissed_matches = [
        key for key in config.connectors.dismissed_matches
        if (dismissed_parts(key) or ("", "", ""))[1] != family
    ]
    manager.save(config)
    # Only once it is saved: the accounts are then really gone.
    forget_unlisted(before, account_snapshot(config))


def forget_family(family: str) -> None:
    """Drop what is left of a removed connector, listed in the settings or not.

    Nothing is done for a name no connector can have: it may be a provider's.
    """
    from servonaut.services.cache_service import CacheService

    if not rules.is_name(family) or rules.is_reserved_family(family):
        return
    try:
        ConnectorStore(default_root(), 0).remove_family_homes(family)
    except StoreError as exc:
        logger.warning("%s", exc)
    stem = f"{family}_cache."  # the dot keeps a longer name's files out
    for cache in Path(CacheService.CACHE_PATH).parent.glob(f"{stem}*"):
        if cache.name.startswith(stem) and cache.name.endswith((".json", ".json.listing")):
            _unlink(cache)


def _unlink(cache: Path) -> None:
    try:
        cache.unlink(missing_ok=True)
    except OSError as exc:
        logger.warning("Failed to delete a server cache: %s", exc)


def _delete_cache(family: str, key: str) -> None:
    from servonaut.services.cache_service import CacheService

    # Named as the account registry names the cache of a registered provider.
    base = str(Path(CacheService.CACHE_PATH).with_name(f"{family}_cache.json"))
    cache = Path(account_cache_path(base, key)).expanduser()
    for path in (cache, cache.with_name(cache.name + ".listing")):
        _unlink(path)


def _remove_home(family: str, uid: str) -> None:
    store = ConnectorStore(default_root(), 0)  # takes no lock
    try:
        store.remove_home(family, uid)
    except StoreError as exc:
        logger.warning("%s", exc)
