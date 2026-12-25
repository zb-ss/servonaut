"""What the index reader takes and gives back.

All text in an :class:`IndexView` comes from third parties: it is shown without
markup.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import FrozenSet, Mapping, Optional, Tuple

from servonaut.connectors.manifest import ToolDecl


class Refused(Exception):
    """A file that is not used at all.

    Attributes:
        error: The format's name of the first check that failed.
    """

    def __init__(self, error: str) -> None:
        super().__init__(error)
        self.error = error


@dataclass(frozen=True)
class ReaderSettings:
    """What the reader is built with.

    Attributes:
        origin: The canonical address of the marketplace, without a final ``/``.
        recovery_keys: Key id to the 32 bytes of each key that may sign a key
            list.
        reserved_families: The names no connector may take.
        min_keys_version: The lowest key list version used; 0 for none.
    """

    origin: str
    recovery_keys: Mapping[str, bytes]
    reserved_families: FrozenSet[str]
    min_keys_version: int


@dataclass(frozen=True)
class HeldKeys:
    """The last accepted key list, as far as it has to be remembered.

    Attributes:
        trusted: Key id to the 32 bytes of each signing key, in list order.
    """

    version: int
    payload_sha256: str
    expires_at: str
    trusted: Mapping[str, bytes]


@dataclass(frozen=True)
class State:
    """What is kept between two reads. The default is a fresh reader.

    Attributes:
        keys: The last accepted key list.
        sequence: The lowest index number still accepted.
        index_sha256: Of the index accepted with exactly that number.
    """

    keys: Optional[HeldKeys] = None
    sequence: int = 0
    index_sha256: Optional[str] = None


@dataclass(frozen=True)
class Publisher:
    name: str
    url: str
    verified_domain: Optional[str]


@dataclass(frozen=True)
class IndexSetting:
    key: str
    label: str
    kind: str
    required: bool


@dataclass(frozen=True)
class Release:
    """What is needed to show and install a version."""

    contract: int
    min_app_version: str
    source_commit: str
    capabilities: FrozenSet[str]
    settings: Tuple[IndexSetting, ...]
    tools: Tuple[ToolDecl, ...]
    hosts: Tuple[str, ...]
    reviewed_at: str
    published_at: str
    notes: str
    module: str
    wheel_url: str
    wheel_size: int
    lock_url: str
    lock_size: int


@dataclass(frozen=True)
class Version:
    """One published version. In short form it can't be installed."""

    version: str
    wheel_sha256: str
    lock_sha256: str
    release: Optional[Release] = None

    @property
    def form(self) -> str:
        return "full" if self.release else "short"


@dataclass(frozen=True)
class Connector:
    id: str
    family: str
    title: str
    summary: str
    publisher: Publisher
    label: str
    source: str
    license: str
    successor: Optional[str]
    versions: Tuple[Version, ...]


@dataclass(frozen=True)
class Block:
    """``versions`` is ``("*",)`` for every version; ``action`` warn or disable."""

    id: str
    family: str
    title: str
    versions: Tuple[str, ...]
    action: str
    reason: str
    since: str


@dataclass(frozen=True)
class Dropped:
    """A connector or version left out (or, ``version_reduced``, not installable)."""

    at: str
    error: str
    field: str


@dataclass(frozen=True)
class InstalledVersion:
    """What identifies a version: of an install, or vouched for by an index."""

    id: str
    version: str
    wheel_sha256: str
    lock_sha256: str


@dataclass(frozen=True)
class IndexView:
    """An accepted index.

    Attributes:
        connectors: Those that were not dropped, in file order.
        listed: Every version the index vouches for, shown or not.
        key_id: The signing key that verified the file; the first of them when
            several did. The envelope is not signed and can be reordered, so
            this is information for support only: nothing may decide by it.
        out_of_date: From :func:`~.reader.browse`, when the file or the key
            list has expired. Such a view is for showing only.
    """

    sequence: int
    issued_at: str
    expires_at: str
    key_id: str
    connectors: Tuple[Connector, ...]
    blocked: Tuple[Block, ...]
    dropped: Tuple[Dropped, ...]
    listed: FrozenSet[InstalledVersion]
    out_of_date: bool = False


@dataclass(frozen=True)
class Stored:
    """The stored index as it can be used now.

    Attributes:
        view: None when it can't be used.
        error: Why not: an error name of the format, or "" with a view.
    """

    view: Optional[IndexView]
    error: str = ""


@dataclass(frozen=True)
class Recheck:
    """Of one installed version: vouched for, and ``disable``, ``warn`` or None."""

    listed: bool
    blocked: Optional[str]


@dataclass(frozen=True)
class FileResult:
    """``accepted``, ``refused`` with its error, ``not_fetched`` or ``not_read``."""

    result: str
    error: Optional[str] = None


@dataclass(frozen=True)
class RefreshResult:
    """One key list and index read together; ``state`` is what to keep."""

    state: State
    keys: FileResult
    index: FileResult
    view: Optional[IndexView] = None
