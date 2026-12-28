"""The signed list and what is installed, put side by side for showing.

The commands and the screens both ask this, so that they can't disagree about
what stands against a version or which connector needs attention. Values only:
the sentences are the caller's. Text from the list is returned as it is, so
whoever shows it cleans it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence, Tuple

from servonaut.connectors.market.gate import BLOCKED, NOT_LISTED, Verdict
from servonaut.connectors.market.model import Connector, IndexView, Version
from servonaut.connectors.store import Record
from servonaut.providers.contract import CONTRACT_VERSION

AGAINST_BLOCKED = "blocked"
AGAINST_NEWER_APP = "needs_newer_app"


def numbers(version: str) -> tuple:
    return tuple(int(part) if part.isdigit() else 0 for part in version.split("."))


def newest(connector: Connector) -> Optional[Version]:
    """The highest version that says what it is; None when none does."""
    full = [item for item in connector.versions if item.release is not None]
    return max(full, key=lambda item: numbers(item.version), default=None)


def against(view: IndexView, connector: Connector, version: Version, app: str) -> str:
    """What stands against installing this version, "" when nothing does."""
    release = version.release
    if any(
        block.id == connector.id and block.action == "disable"
        and (block.versions == ("*",) or version.version in block.versions)
        for block in view.blocked
    ):
        return AGAINST_BLOCKED
    if release.contract != CONTRACT_VERSION or numbers(release.min_app_version) > numbers(app):
        return AGAINST_NEWER_APP
    return ""


def newer_than(view: IndexView, connector: Connector, installed: str, app: str) -> str:
    """The highest version above *installed* that nothing stands against, or ""."""
    found = [
        item.version for item in connector.versions
        if item.release is not None and numbers(item.version) > numbers(installed)
        and not against(view, connector, item, app)
    ]
    return max(found, key=numbers, default="")


@dataclass(frozen=True)
class Entry:
    """One connector of the list, or one installed on this computer.

    Attributes:
        connector: The entry of the list; None for one the list does not have.
        record: What is installed; None when this connector is not.
        version: The installed version, else the newest of the list.
        label: Of the signed entry, "" when nothing vouches for it.
        verdict: What the list says of the install; None for one that is not
            installed or was added from a folder.
        newer: The version an update would install, "" when there is none.
        differs: Whether that version may do something else than the installed one.
        against: What stands against installing ``version``, "" when nothing does.
        unreadable: What is stored about the install does not read.
    """

    id: str
    family: str
    title: str
    version: str
    summary: str = ""
    label: str = ""
    connector: Optional[Connector] = None
    record: Optional[Record] = None
    verdict: Optional[Verdict] = None
    accounts: Tuple[str, ...] = ()
    newer: str = ""
    differs: bool = False
    against: str = ""
    min_app_version: str = ""
    unreadable: bool = False

    @property
    def installed(self) -> bool:
        return self.record is not None or self.unreadable

    @property
    def needs_attention(self) -> bool:
        """Stopped, or kept from starting because it can't be read."""
        return self.unreadable or (
            self.verdict is not None and self.verdict.code in (BLOCKED, NOT_LISTED)
        )

    def mentions(self, words: str) -> bool:
        return words.casefold() in f"{self.id}\n{self.title}\n{self.summary}".casefold()


@dataclass(frozen=True)
class Overview:
    """Everything the Connectors page lists.

    Attributes:
        issued_at: Of the stored list, "" without one.
        expires_at: As ``issued_at``.
        accepted_at: When it was accepted, "" if not known.
        out_of_date: The list may be shown, and nothing installed from it.
        has_list: Whether there is a list that may be shown.
    """

    entries: Tuple[Entry, ...] = ()
    listed: int = 0
    issued_at: str = ""
    expires_at: str = ""
    accepted_at: str = ""
    out_of_date: bool = False
    has_list: bool = False

    def installed(self) -> Sequence[Entry]:
        return tuple(item for item in self.entries if item.installed)

    def updates(self) -> Sequence[Entry]:
        return tuple(item for item in self.entries if item.newer)

    def attention(self) -> Sequence[Entry]:
        return tuple(item for item in self.entries if item.needs_attention)
