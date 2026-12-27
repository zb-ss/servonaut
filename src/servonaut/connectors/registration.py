"""Make each installed connector a provider of the app.

Called whenever the accounts are built. A connector that can't be used is
reported, never raised: it stops neither the app nor another provider. Without
an installed connector nothing but one file check happens.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, TYPE_CHECKING, Tuple

from servonaut.connectors import rules
from servonaut.connectors.store import (
    ConnectorStore,
    Record,
    StoreError,
    default_root,
    outdated_message,
    release_of,
    release_problem,
)
from servonaut.connectors.rules import ORIGIN_FOLDER
from servonaut.connectors.text import outside_text
from servonaut.connectors.titles import builtin_name_problem, title_problem
from servonaut.providers.contract import CONTRACT_VERSION
from servonaut.providers.descriptors import (
    ProviderDescriptor,
    imitates_a_provider,
    register_provider,
    registered,
    unregister_provider,
)

if TYPE_CHECKING:
    from servonaut.config.schema import AppConfig
    from servonaut.connectors.market.gate import Verdict
    from servonaut.connectors.manifest import Manifest

logger = logging.getLogger(__name__)

_TITLE_MAX = 64  # the longest title a provider may register
# Said after the name of a connector that nobody but its author has looked at.
UNREVIEWED = "(unreviewed)"


@dataclass(frozen=True)
class RegistrationProblem:
    """Why an installed connector is not usable.

    Attributes:
        code: ``list_unreadable``, ``record_invalid``, ``family_reserved``,
            ``family_taken``, ``manifest_unreadable``, ``manifest_invalid``,
            ``manifest_too_large``, ``contract_unsupported``,
            ``record_outdated``, ``title_taken``, ``title_refused``,
            ``interpreter_missing``, ``tool_name_taken`` or ``tool_name_too_long``.
            With the last two the connector is used, without that one tool.
            For an install from the list also ``connector_blocked``,
            ``connector_not_listed`` and ``connector_unchecked``, with which it
            stays registered and nothing of it is started, and
            ``connector_warned``, with which it runs.
        message: For the user; safe to show.
    """

    family: str
    title: str
    code: str
    message: str


_lock = threading.Lock()
# What this module registered: family -> what it registered it with.
_ours: Dict[str, tuple] = {}
_records: List[Record] = []
_problems: List[RegistrationProblem] = []
_seen: Optional[tuple] = None
# ``_problems`` as the last finished sync left them, for readers that must not wait.
_published: Tuple[RegistrationProblem, ...] = ()
_listeners: List[Callable[[], None]] = []
# Counts the syncs that found something else than the one before them.
_generation = 0
_found: tuple = ((), ())


def sync(config: "AppConfig") -> List[RegistrationProblem]:
    """Register what is installed, and say what of it can't be used.

    Only looks at the files' dates when nothing changed since the last call.
    """
    global _published, _generation, _found
    with _lock:
        try:
            _sync(config)
        except Exception as exc:  # noqa: BLE001 - connectors never stop the app
            logger.warning("The connectors could not be set up: %s", type(exc).__name__)
        now = tuple(_records), tuple(_problems)
        if now != _found:
            _found, _generation = now, _generation + 1
        found = list(_problems)
        changed = tuple(found) != _published
        _published = tuple(found)
    if changed:
        for listener in list(_listeners):
            try:
                listener()
            except Exception as exc:  # noqa: BLE001 - a listener never stops a sync
                logger.debug("A connector listener failed: %s", type(exc).__name__)
    return found


def generation() -> int:
    """Changes when what is installed, or what is wrong with it, does.

    Whoever built something from the connectors keeps the number it saw.
    Reads nothing and never waits.
    """
    return _generation


def may_have_connectors() -> bool:
    """Whether a :func:`sync` could find anything, without reading a file."""
    return bool(_records or _problems) or os.path.exists(default_root() / "installed.json")


def problems() -> Tuple[RegistrationProblem, ...]:
    """What the last :func:`sync` found wrong. Reads nothing and never waits."""
    return _published


def subscribe(listener: Callable[[], None]) -> None:
    """Call *listener*, from the syncing thread, when :func:`problems` changes."""
    if listener not in _listeners:
        _listeners.append(listener)


def unsubscribe(listener: Callable[[], None]) -> None:
    if listener in _listeners:
        _listeners.remove(listener)


def usable() -> List[Tuple[Record, "Manifest"]]:
    """The connectors registered at the last :func:`sync`, each with its manifest."""
    with _lock:
        return [
            (record, _ours[record.family][1])
            for record in _records if record.family in _ours
        ]


@dataclass(frozen=True)
class Installed:
    """An added connector, usable or not, for a screen that shows it."""

    record: Record
    manifest: Optional["Manifest"]  # None: the app can't use it
    problems: Tuple[RegistrationProblem, ...]
    # The title it is registered under, "" when it isn't registered.
    registered_title: str = ""


def installed(config: "AppConfig") -> List[Installed]:
    """Every added connector with what is wrong with it.

    Empty while connectors are switched off as a whole.
    """
    sync(config)
    if config.connectors.enabled is not True:
        return []
    with _lock:
        return [
            Installed(
                record,
                _ours[record.family][1] if record.family in _ours else None,
                tuple(item for item in _problems if item.family == record.family),
                _ours[record.family][0].title if record.family in _ours else "",
            )
            for record in _records
        ]


def reconcile(config: "AppConfig") -> None:
    """Stop the processes that no longer match their account."""
    # Only a host that was loaded can have processes.
    host = sys.modules.get("servonaut.connectors.host")
    if host is None or host.host_if_started() is None:
        return
    try:
        from servonaut.connectors.accounts import live_fingerprints

        host.reconcile(live_fingerprints(config))
    except Exception as exc:  # noqa: BLE001 - as in ``sync``
        logger.warning("The connectors could not be checked: %s", type(exc).__name__)


def shutdown() -> None:
    """Stop all connectors as the app ends. Never raises.

    Blocks, so an event loop runs it in a thread.
    """
    host = sys.modules.get("servonaut.connectors.host")
    if host is None:
        return
    try:
        host.shutdown_host()
    except Exception as exc:  # noqa: BLE001 - the rest of the clean-up runs
        logger.warning("The connectors could not be stopped: %s", type(exc).__name__)


def _marked(title: str) -> str:
    """*title* with the mark, shortened so that both fit."""
    room = _TITLE_MAX - len(UNREVIEWED) - 1
    return f"{title[:room].rstrip()} {UNREVIEWED}"


def _stamp(path: str) -> Optional[Tuple[int, int, int]]:
    try:
        info = os.stat(path)
    except (OSError, ValueError):
        return None
    return info.st_mtime_ns, info.st_size, info.st_ino


def _list_stamp() -> Optional[Tuple[int, int, int]]:
    return _stamp(str(default_root() / "installed.json"))


def _index_stamp() -> Optional[Tuple[int, int, int]]:
    """Of the stored list, looked at only when something was installed from it."""
    if all(record.install is None for record in _records):
        return None
    return _stamp(str(default_root() / "index" / "state.json"))


def _record_stamps(record: Record) -> tuple:
    found = _stamp(os.path.join(record.path, "connector.toml")), _stamp(record.python)
    ref = release_of(record)
    if ref is None:
        return found
    from servonaut.connectors.install import releases

    release = releases.release_path(ref.root, ref.family, ref.name)
    return (*found, _stamp(str(release / releases.RECORD_FILE)))


def _state(config: "AppConfig") -> tuple:
    """The dates of what was read last, as they are now."""
    return (
        config.connectors.enabled, _list_stamp(), _index_stamp(),
        *map(_record_stamps, _records),
    )


def _sync(config: "AppConfig") -> None:
    global _seen
    if not _ours and not _problems and not os.path.exists(default_root() / "installed.json"):
        _seen = None
        return
    from servonaut.connectors import accounts

    accounts.use_config(config)
    if _state(config) == _seen:
        return
    _problems.clear()
    # Each date is taken before its file is read, so that a change made while
    # reading is read at the next call.
    enabled, listed, checked = config.connectors.enabled, _list_stamp(), _index_stamp()
    if enabled is True:
        wanted, stamps = _usable(accounts)
    else:
        _records.clear()
        wanted, stamps = {}, []
    _apply(wanted)
    if checked is None:  # nothing from the list was known before this read
        checked = _index_stamp()
    _seen = (enabled, listed, checked, *stamps)
    for problem in _problems:
        logger.warning("Connector %s: %s", problem.family, problem.message)


def _report(family: str, title: str, code: str, message: str) -> None:
    _problems.append(RegistrationProblem(family, title, code, message))


def _installed() -> List[Record]:
    try:
        # Reading takes no lock, so no lock time is needed.
        records, unusable = ConnectorStore(default_root(), 0).scan()
    except StoreError as exc:
        _report("", "", "list_unreadable", str(exc))
        return []
    for given in unusable:
        family = outside_text(given, _TITLE_MAX)
        if rules.is_name(given) and rules.is_reserved_family(given):
            _report(family, family, "family_reserved",
                    f"The name {family!r} is reserved, so this connector is not used. "
                    "Remove it, or install a version with another name.")
        else:
            _report(family, family, "record_invalid",
                    "An installed connector's details can't be used. Add it again.")
    return records


def _usable(accounts) -> Tuple[Dict[str, tuple], list]:
    """What can register, and the dates of the records' files.

    The first is family -> (descriptor, manifest).
    """
    from servonaut.connectors.manifest import ManifestError

    _records[:] = _installed()
    wanted: Dict[str, tuple] = {}
    stamps = []
    for record in _records:
        stamps.append(_record_stamps(record))
        verdict = _verdict(record)
        # Before anything about its title: a taken name is the plainer reason.
        if record.family not in _ours and any(
            item.id == record.family for item in registered()
        ):
            _report(record.family, record.title, "family_taken",
                    f"{record.title} can't be used: another provider is already called "
                    f"{record.family!r}. Remove this connector or install a version "
                    "with another name.")
            continue
        broken = release_problem(record)
        if broken:  # before a file of it is read
            _report(record.family, record.title, "record_outdated", broken)
            continue
        try:
            manifest = accounts.load_record_manifest(record)
        except ManifestError as exc:
            _report(record.family, record.title, exc.code, str(exc))
            continue
        if manifest.contract != CONTRACT_VERSION:
            _report(record.family, record.title, "contract_unsupported",
                    f"{record.title} needs a newer version of Servonaut.")
            continue
        changed = outdated_message(record, manifest)
        if changed:
            _report(record.family, record.title, "record_outdated", changed)
            continue
        if not (os.path.isfile(record.python) and os.access(record.python, os.X_OK)):
            # Registered all the same: its accounts keep their cached servers.
            _report(record.family, record.title, "interpreter_missing",
                    f"The Python that runs {record.title} is missing. "
                    + ("Add it again." if record.install is None
                       else "Remove it and install it again."))
        title, refused = _title(record, manifest.title, verdict)
        # The bare title: with the mark it would no longer match the name it copies.
        if imitates_a_provider(title, family=record.family):
            _report(record.family, record.title, "title_taken",
                    f"{record.title} has the name of another provider, so it is not "
                    "used. Its author has to give it another title.")
            continue
        if refused:
            _report(record.family, record.title, "title_refused",
                    f"{refused} Its author has to give it another title.")
            continue
        # Nobody reviewed what comes from a folder.
        if record.origin == ORIGIN_FOLDER:
            title = _marked(title)
        descriptor = ProviderDescriptor(record.family, title, manifest.capabilities)
        wanted[record.family] = (descriptor, manifest)
        _report_tool_names(record, manifest)
    return wanted, stamps


def _verdict(record: Record) -> Optional["Verdict"]:
    """The signed list's word on an install from it, reported when it is not good."""
    if record.install is None:
        return None
    from servonaut.connectors.market import gate

    verdict = gate.verdict_of(default_root(), record, int(time.time()))
    problem = verdict.problem(record)
    if problem:
        _report(record.family, record.title, *problem)
    return verdict


def _title(
    record: Record, stated: str, verdict: Optional["Verdict"],
) -> Tuple[str, Optional[str]]:
    """The title to register and why it is refused, if it is.

    A signed title was read by who listed it. An install from the list whose
    title is not vouched for at the moment keeps its provider, under its family
    name if the title it states could mislead.
    """
    if verdict is None:
        return stated, title_problem(stated)
    if verdict.title:
        return verdict.title, builtin_name_problem(verdict.title)
    return (record.family if title_problem(stated) else stated), None


def _report_tool_names(record: Record, manifest: "Manifest") -> None:
    """The tools agents are not offered because of their names."""
    if not manifest.tools:
        return
    from servonaut.connectors.tools import name_problems

    for code, message in name_problems(manifest):
        _report(record.family, record.title, code, message)


def _apply(wanted: Dict[str, tuple]) -> None:
    """Bring the registered providers in line with *wanted*."""
    for family, registered_as in list(_ours.items()):
        if wanted.get(family) != registered_as:
            unregister_provider(family)
            del _ours[family]
    for family, entry in wanted.items():
        if family in _ours:
            continue
        from servonaut.connectors.accounts import provider_accounts

        descriptor, manifest = entry
        try:
            register_provider(descriptor, accounts=provider_accounts(family, manifest))
        except ValueError as exc:
            _report(family, descriptor.title, "family_taken",
                    f"{descriptor.title} can't be used: {exc}. Remove this connector "
                    "or install a version with another name or title.")
        else:
            _ours[family] = entry
