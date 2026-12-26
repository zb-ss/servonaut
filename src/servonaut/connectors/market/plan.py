"""What an install or an update would do, or why it can't.

Pure: the usable index, what is installed and facts about this computer go in;
a plan or a refusal code comes out. Nothing is asked, read or fetched here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

from servonaut.connectors import rules
from servonaut.connectors.manifest import Manifest
from servonaut.connectors.market.model import (
    Connector,
    IndexView,
    InstalledVersion,
    Release,
    Stored,
    Version,
)
from servonaut.connectors.market.reader import recheck
from servonaut.connectors.rules import ORIGIN_INDEX
from servonaut.providers.contract import CONTRACT_VERSION

#: The origin of an install from the index; any other is a developer copy.
_APP_VERSION_RE = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)")


class PlanRefused(Exception):
    """Why there is no plan.

    Attributes:
        code: One of ``list_unusable``, ``not_found``, ``ambiguous``,
            ``no_installable_version``, ``needs_newer_app``,
            ``contract_too_old`` (the author has to update the connector),
            ``blocked``, ``family_built_in``, ``system_unsupported``, ``disk_space``,
            ``no_newer_version``, ``record_unreadable`` (what is stored about the
            installed connector does not read).
        detail: What a sentence about the code names: the reader's error, the
            ids that share a family, the app version needed, the old contract
            number, or the reason of the block. Text of the index: escape it before showing it.
    """

    def __init__(self, code: str, detail: str = "", *, version: str = "") -> None:
        super().__init__(f"{code} {detail!r}" if detail else code)
        self.code = code
        self.detail = detail
        self.version = version


@dataclass(frozen=True)
class Computer:
    """What the plan needs to know about this computer and app."""

    app_version: str
    system_supported: bool  # an installer and a Python are pinned for it
    free_bytes: int
    min_free_bytes: int


@dataclass(frozen=True)
class Installed:
    """The connector a family has now."""

    id: str
    version: str
    origin: str
    wheel_sha256: str = ""
    lock_sha256: str = ""


@dataclass(frozen=True)
class Plan:
    """One version to install.

    Attributes:
        installed: What the family has now, if anything.
        question: ``developer_copy_installed`` or
            ``other_publisher_installed``: the user has to agree to the
            replacement. "" otherwise.
        lower: The version is below the installed one, which is blocked.
        warning: The reason of a ``warn`` block on the version, or "".
    """

    connector: Connector
    version: Version
    installed: Optional[Installed] = None
    question: str = ""
    lower: bool = False
    warning: str = ""


def _number(version: str) -> Tuple[int, int, int]:
    """``N.N.N`` at the start of *version*; a release candidate counts as final."""
    found = _APP_VERSION_RE.match(version)
    if found is None:
        raise ValueError(f"not a version: {version!r}")
    return int(found[1]), int(found[2]), int(found[3])


def _find(view: IndexView, wanted: str) -> Connector:
    """The connector with the id *wanted*, or the only one of that family."""
    key = "id" if "/" in wanted else "family"
    found = [item for item in view.connectors if getattr(item, key) == wanted]
    if not found:
        raise PlanRefused("not_found", wanted)
    if len(found) > 1:
        raise PlanRefused("ambiguous", ", ".join(sorted(item.id for item in found)))
    return found[0]


def _block_reason(view: IndexView, connector_id: str, version: str, action: str) -> str:
    return next((
        block.reason for block in view.blocked
        if block.id == connector_id and block.action == action
        and (block.versions == ("*",) or version in block.versions)
    ), "")


def _blocked_as(view: IndexView, connector_id: str, version: str,
                hashes: Tuple[str, str]) -> Optional[str]:
    return recheck(view, InstalledVersion(connector_id, version, *hashes)).blocked


def _refusal(view: IndexView, connector: Connector, version: Version,
             computer: Computer) -> Optional[PlanRefused]:
    """Why this full version can't be installed, or None."""
    release, number = version.release, version.version
    if release.contract < CONTRACT_VERSION:
        return PlanRefused("contract_too_old", str(release.contract), version=number)
    if release.contract > CONTRACT_VERSION:
        return PlanRefused("needs_newer_app", release.min_app_version, version=number)
    if _number(release.min_app_version) > _number(computer.app_version):
        return PlanRefused("needs_newer_app", release.min_app_version, version=number)
    hashes = (version.wheel_sha256, version.lock_sha256)
    if _blocked_as(view, connector.id, number, hashes) == "disable":
        reason = _block_reason(view, connector.id, number, "disable")
        return PlanRefused("blocked", reason, version=number)
    return None


def _highest(view: IndexView, connector: Connector, versions: Iterable[Version],
             computer: Computer) -> Version:
    """The highest of *versions* that can be installed.

    Raises:
        PlanRefused: Why the highest one can't, when none can.
    """
    refused: List[PlanRefused] = []
    for version in sorted(versions, key=lambda item: _number(item.version), reverse=True):
        why = _refusal(view, connector, version, computer)
        if why is None:
            return version
        refused.append(why)
    raise refused[0]


def _is_blocked(view: IndexView, installed: Installed) -> bool:
    hashes = (installed.wheel_sha256, installed.lock_sha256)
    return _blocked_as(view, installed.id, installed.version, hashes) == "disable"


def _again(view: IndexView, connector: Connector, computer: Computer,
           full: List[Version], number: str) -> Version:
    """The installed version itself, checked like any other."""
    same = [item for item in full if item.version == number]
    if not same:
        raise PlanRefused("no_installable_version", connector.id, version=number)
    return _highest(view, connector, same, computer)


def _choose(view: IndexView, connector: Connector, computer: Computer,
            installed: Optional[Installed], reinstall: bool) -> Tuple[Version, bool]:
    """The version to install, and whether it is below the installed one.

    A version the family already has from this connector is never replaced by
    an older one, unless it is blocked and there is nothing newer. It is
    installed again only when *reinstall* asks for that.
    """
    full = [item for item in connector.versions if item.release is not None]
    if not full:
        raise PlanRefused("no_installable_version", connector.id)
    if installed is None or (installed.origin, installed.id) != (ORIGIN_INDEX, connector.id):
        return _highest(view, connector, full, computer), False
    if reinstall:
        return _again(view, connector, computer, full, installed.version), False
    try:
        current = _number(installed.version)
    except ValueError:
        raise PlanRefused(
            "record_unreadable", connector.id, version=installed.version,
        ) from None
    newer = [item for item in full if _number(item.version) > current]
    older = [item for item in full if _number(item.version) < current]
    blocked = _is_blocked(view, installed)
    if newer:
        try:
            return _highest(view, connector, newer, computer), False
        except PlanRefused:
            if not (blocked and older):
                raise
    if blocked and older:
        return _highest(view, connector, older, computer), True
    raise PlanRefused("no_newer_version", connector.id, version=installed.version)


def _question(connector: Connector, installed: Optional[Installed]) -> str:
    if installed is None:
        return ""
    if installed.origin != ORIGIN_INDEX:
        return "developer_copy_installed"
    return "" if installed.id == connector.id else "other_publisher_installed"


def make_plan(
    stored: Stored, wanted: str, computer: Computer,
    installed: Optional[Installed] = None, *, reinstall: bool = False,
) -> Plan:
    """The plan to install or update *wanted*, an id or a family.

    Args:
        installed: What the family of the wanted connector has now.
        reinstall: Install the installed version again, for changed files. It
            changes nothing when this connector isn't installed from the index.

    Raises:
        PlanRefused: With the first reason that applies.
    """
    view = stored.view
    if view is None or view.out_of_date:
        raise PlanRefused("list_unusable", stored.error or "expired")
    connector = _find(view, wanted)
    version, lower = _choose(view, connector, computer, installed, reinstall)
    if rules.is_reserved_family(connector.family):
        raise PlanRefused("family_built_in", connector.family)
    if not computer.system_supported:
        raise PlanRefused("system_unsupported")
    if computer.free_bytes < computer.min_free_bytes:
        raise PlanRefused("disk_space")
    warning = _block_reason(view, connector.id, version.version, "warn")
    return Plan(connector, version, installed, _question(connector, installed), lower, warning)


# -- what changes --------------------------------------------------------------


@dataclass(frozen=True)
class Permissions:
    """What a version may do, as the user is told it."""

    label: str
    hosts: frozenset
    capabilities: frozenset
    tools: frozenset  # (name, effect)
    settings: frozenset  # (key, label, kind, required)


def _permissions(source, label: str) -> Permissions:
    return Permissions(
        label, frozenset(source.hosts), frozenset(source.capabilities),
        frozenset((tool.name, tool.effect) for tool in source.tools),
        frozenset((s.key, s.label, s.kind, s.required) for s in source.settings),
    )


def installed_permissions(manifest: Manifest, label: str = "") -> Permissions:
    """Of the installed manifest; *label* is what the index says of it, if it does."""
    return _permissions(manifest, label)


def offered_permissions(release: Release, label: str) -> Permissions:
    return _permissions(release, label)


@dataclass(frozen=True)
class Difference:
    """Every change between two versions, sorted.

    Attributes:
        tools_changed: ``(name, old effect, new effect)``.
        settings_added: ``(key, label, kind, required)``.
        settings_gone: ``(key, label)``.
        settings_changed: ``(key, label, old kind, new kind, old required,
            new required)``.
        label: ``(old, new)`` when both are known and differ.
    """

    hosts_added: Tuple[str, ...] = ()
    hosts_gone: Tuple[str, ...] = ()
    capabilities_added: Tuple[str, ...] = ()
    capabilities_gone: Tuple[str, ...] = ()
    tools_added: Tuple[Tuple[str, str], ...] = ()
    tools_gone: Tuple[str, ...] = ()
    tools_changed: Tuple[Tuple[str, str, str], ...] = ()
    settings_added: Tuple[Tuple[str, str, str, bool], ...] = ()
    settings_gone: Tuple[Tuple[str, str], ...] = ()
    settings_changed: Tuple[Tuple[str, str, str, str, bool, bool], ...] = ()
    label: Optional[Tuple[str, str]] = None

    @property
    def is_empty(self) -> bool:
        return self == Difference()


def _added(old: frozenset, new: frozenset) -> tuple:
    return tuple(sorted(new - old))


def difference(old: Permissions, new: Permissions) -> Difference:
    """What *new* may do that *old* might not, and the other way round."""
    old_tools, new_tools = dict(old.tools), dict(new.tools)
    old_settings = {item[0]: item[1:] for item in old.settings}
    new_settings = {item[0]: item[1:] for item in new.settings}
    both = sorted(old_settings.keys() & new_settings.keys())
    changed = [
        (key, new_settings[key][0], old_settings[key][1], new_settings[key][1],
         old_settings[key][2], new_settings[key][2])
        for key in both if old_settings[key][1:] != new_settings[key][1:]
    ]
    return Difference(
        hosts_added=_added(old.hosts, new.hosts),
        hosts_gone=_added(new.hosts, old.hosts),
        capabilities_added=_added(old.capabilities, new.capabilities),
        capabilities_gone=_added(new.capabilities, old.capabilities),
        tools_added=tuple(
            (name, new_tools[name]) for name in sorted(new_tools.keys() - old_tools.keys())
        ),
        tools_gone=tuple(sorted(old_tools.keys() - new_tools.keys())),
        tools_changed=tuple(
            (name, old_tools[name], new_tools[name])
            for name in sorted(old_tools.keys() & new_tools.keys())
            if old_tools[name] != new_tools[name]
        ),
        settings_added=tuple(
            (key, *new_settings[key]) for key in sorted(new_settings.keys() - old_settings.keys())
        ),
        settings_gone=tuple(
            (key, old_settings[key][0]) for key in sorted(old_settings.keys() - new_settings.keys())
        ),
        settings_changed=tuple(changed),
        label=(old.label, new.label) if old.label and new.label and old.label != new.label else None,
    )
