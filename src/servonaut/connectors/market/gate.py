"""What the signed list says about an installed connector, at this moment.

Nothing here fetches: only the stored list is read, so a refresh elsewhere is
seen at the next look. Labels, signed titles and blocks come from that list and
never from the install record or the manifest.

What was once judged "not listed" stays stopped until a usable list names it
again, whatever became of the list since. A list that only its age is against
also still says what it does not list, and vouches for nothing, so no label is
shown. The blocks of the last accepted list stay in force however old it is.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Dict, FrozenSet, Optional, Tuple

from servonaut.connectors import rules, trust_root
from servonaut.connectors.market.index_store import (
    NO_LIST,
    STATE_DAMAGED,
    STATE_NEWER,
    STATE_UNREADABLE,
    BlocksUnknown,
    IndexStore,
    NewerState,
)
from servonaut.connectors.market.model import (
    Block,
    InstalledVersion,
    ReaderSettings,
    Release,
    Stored,
)
from servonaut.connectors.market.reader import recheck
from servonaut.connectors.text import outside_text
from servonaut.utils.file_lock import FileLockTimeout

if TYPE_CHECKING:
    from servonaut.connectors.store import Record

logger = logging.getLogger(__name__)

LISTED = "listed"  # vouched for by a usable list
WARNED = "warned"  # listed, with a warning; it keeps running
BLOCKED = "blocked"
NOT_LISTED = "not_listed"
UNANSWERED = "unanswered"  # the list can't be used now; as before
UNCHECKED = "unchecked"  # what is blocked can't be said: nothing is started

#: What is shown for the label of an entry, and the sentence beside it. A
#: sentence may promise no more than what was done for that label.
LABEL_WORDS = {"official": "Official", "reviewed": "Reviewed", "verified": "Verified provider"}
LABEL_SENTENCES = {"reviewed": "Its source code was read before this version was listed."}
#: The labels that say somebody read the source code. Only under one of these
#: may the signed entry of a version lower what a tool of it needs.
SOURCE_READ_LABELS = frozenset(("reviewed",))

_REASON_MAX = 300
_UNKNOWN_BECAUSE = {
    NO_LIST: "No list of connectors has been fetched on this computer yet.",
    STATE_DAMAGED: "The list of connectors on this computer is damaged.",
    STATE_UNREADABLE: "The list of connectors on this computer can't be read: {path}.",
    STATE_NEWER: (
        "The list of connectors on this computer was written by a newer version "
        "of Servonaut. Update Servonaut to use it."
    ),
}


@dataclass(frozen=True)
class Verdict:
    """What applies to one installed version now.

    Attributes:
        code: One of the constants of this module.
        label: Of the signed entry of exactly this version, or "".
        title: The signed title of that entry, or "".
        reason: Why it is blocked, warned or unchecked.
        since: When the block began.
        checked_at: When the last list was accepted, "" if never.
        release: The signed details of exactly this version, when the usable
            list has them and blocks nothing of it.
        sequence: The number of the usable list this is judged from, or 0.
    """

    code: str
    label: str = ""
    title: str = ""
    reason: str = ""
    since: str = ""
    checked_at: str = ""
    release: Optional[Release] = None
    sequence: int = 0

    @property
    def starts(self) -> bool:
        return self.code in (LISTED, WARNED, UNANSWERED)

    @property
    def stops(self) -> bool:
        """Whether a running process has to end. Not knowing stops nothing."""
        return self.code in (BLOCKED, NOT_LISTED)

    def problem(self, record: "Record") -> Optional[Tuple[str, str]]:
        """``(error code, sentence)`` to tell the user; None when all is well."""
        name = f"{record.title} {record.version}"
        remove = f"`servonaut connector remove {record.family}`"
        reason = outside_text(self.reason, _REASON_MAX)
        if reason and reason[-1] not in ".!?":
            reason += "."
        if self.code == BLOCKED:
            return "connector_blocked", (
                f"{name} was blocked on {self.since[:10]} and Servonaut does not start "
                f"it. Reason given by the Servonaut registry: {reason} Replace the "
                f"credentials you gave it, then update it or remove it ({remove})."
            )
        if self.code == NOT_LISTED:
            return "connector_not_listed", (
                f"{name} is not in Servonaut's list of reviewed connectors any more, so "
                "it is not started. Replace the credentials you gave it, then remove it "
                f"({remove}). `servonaut connector search` shows what the list offers now."
            )
        if self.code == UNCHECKED:
            return "connector_unchecked", (
                f"{self.reason} Connectors from the marketplace are not started until "
                "the list has been fetched."
            )
        if self.code == WARNED:
            return "connector_warned", (
                f"The Servonaut registry has a warning about {name}: {reason} It keeps "
                "running."
            )
        return None


def reader_settings() -> ReaderSettings:
    """What this release reads the stored list with."""
    return ReaderSettings(
        origin=trust_root.CANONICAL_ORIGIN, recovery_keys=trust_root.RECOVERY_KEYS,
        reserved_families=rules.RESERVED_FAMILIES,
        min_keys_version=trust_root.MIN_KEYS_VERSION,
    )


def judge(
    installed: InstalledVersion, stored: Stored, blocks: Tuple[Block, ...],
    checked_at: str = "", stopped: FrozenSet[InstalledVersion] = frozenset(),
) -> Verdict:
    """The verdict on *installed* from a stored list and the blocks in force.

    Args:
        stopped: Versions that were judged "not listed" before.
    """
    applying = [
        block for block in blocks
        if block.id == installed.id
        and (block.versions == ("*",) or installed.version in block.versions)
    ]
    for block in applying:
        if block.action == "disable":
            return Verdict(
                BLOCKED, reason=block.reason, since=block.since, checked_at=checked_at,
            )
    view = stored.view
    usable = view is not None and not view.out_of_date
    listed = view is not None and recheck(view, installed).listed
    if (view is not None and not listed) or (installed in stopped and not usable):
        return Verdict(NOT_LISTED, checked_at=checked_at)
    if view is None:
        return Verdict(UNANSWERED, checked_at=checked_at)
    if view.out_of_date:  # it releases nothing and vouches for nothing
        return Verdict(UNANSWERED, checked_at=checked_at)
    label, title, release = "", "", None
    for connector in view.connectors:
        if connector.id != installed.id:
            continue
        for item in connector.versions:
            if InstalledVersion(
                connector.id, item.version, item.wheel_sha256, item.lock_sha256,
            ) == installed:
                label, title, release = connector.label, connector.title, item.release
    if applying:  # only warnings are left
        return Verdict(
            WARNED, label, title, applying[0].reason, applying[0].since, checked_at,
        )
    # The stored blocks decide what runs; a block in the list itself is one
    # more reason to vouch for no details of the version.
    if recheck(view, installed).blocked:
        release = None
    return Verdict(
        LISTED, label, title, checked_at=checked_at, release=release,
        sequence=view.sequence,
    )


@dataclass(frozen=True)
class _Read:
    """One reading of the store, kept while it can't have changed."""

    stamp: tuple
    settings: ReaderSettings
    since: int
    until: float
    stored: Stored
    blocks: Tuple[Block, ...]
    checked_at: str
    stopped: FrozenSet[InstalledVersion] = frozenset()
    judged: str = ""  # the hash of the accepted index this was read from


# Checking the signatures at every call of a connector would be wasted work.
_reads: Dict[Path, _Read] = {}


def _stamp(root: Path) -> Optional[tuple]:
    try:
        info = os.stat(root / "index" / "state.json")
    except OSError:
        return None
    return info.st_mtime_ns, info.st_size, info.st_ino


def _unix(text: str) -> int:
    moment = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    return int(moment.replace(tzinfo=timezone.utc).timestamp())


def _keep(root: Path, read: _Read, store: IndexStore) -> None:
    """Keep *read* while the same file and clock would give the same answer.

    A usable list until it or its key list runs out; one that is out of date for
    as long as the file stays. Without a list it is looked at again each time:
    a file may only have failed to open.
    """
    view, keys = read.stored.view, store.state().keys
    if view is None or keys is None:
        return
    until = float("inf") if view.out_of_date else min(
        _unix(view.expires_at), _unix(keys.expires_at),
    )
    _reads[root] = replace(read, until=until)


def _read(root: Path, now: int) -> _Read:
    """The store as it was last verified.

    A verified reading is kept while ``state.json`` is unchanged and neither the
    list nor its key list has run out. A list or key file damaged or removed
    meanwhile is therefore noticed only at the next change of ``state.json`` or
    the next start. That is safe: what is kept passed the signature checks when
    it was read, every accepted list, block and "not listed" verdict is written
    to ``state.json``, and nothing kept outlasts its expiry.

    Raises:
        BlocksUnknown: As :meth:`IndexStore.blocks` does.
    """
    stamp, settings = _stamp(root), reader_settings()
    kept = _reads.get(root)
    if (
        kept is not None and stamp is not None
        and (kept.stamp, kept.settings) == (stamp, settings) and kept.since <= now < kept.until
    ):
        return kept
    store = IndexStore(root, settings)
    # Noted first: a list accepted meanwhile then does not match what is judged.
    judged = store.state().index_sha256
    blocks = store.blocks()
    stored = store.usable(now)
    if stored.view is None:  # only its age against it: it still says what it lacks
        stored = Stored(store.browse(now), stored.error)
    read = _Read(
        stamp, settings, now, now, stored, blocks, store.attempts().accepted_at,
        store.not_listed(), judged,
    )
    _keep(root, read, store)
    return read


# Also in memory, for a state file that can't be written at the moment.
_stopped: Dict[Path, set] = {}


def _remember(root: Path, installed: InstalledVersion, read: "_Read") -> None:
    """Keep a "not listed" verdict beside the blocks, for every later look."""
    _stopped.setdefault(root, set()).add(installed)
    # Without a list nothing was judged: only what is already kept applies.
    if installed in read.stopped or read.stored.view is None:
        return
    try:
        with IndexStore(root, reader_settings()).writing(0) as writer:
            writer.note_not_listed(installed, read.judged)
    except (NewerState, FileLockTimeout, OSError) as exc:  # the next look tries again
        logger.info("A verdict is not kept yet: %s", exc)


def forget(root: Path, connector_id: str) -> None:
    """Drop what was kept about a connector that is removed. Never raises."""
    kept = _stopped.get(root, set())
    kept.difference_update([item for item in kept if item.id == connector_id])
    try:
        with IndexStore(root, reader_settings()).writing(0) as writer:
            writer.forget_not_listed(connector_id)
    except (NewerState, FileLockTimeout, OSError) as exc:  # it only stays stopped
        logger.info("A verdict is still kept: %s", exc)


def verdict_of(root: Path, record: "Record", now: int) -> Verdict:
    """The verdict on an index install now.

    Args:
        root: The connectors folder.
        record: A record with ``install`` set.
        now: The clock, as Unix time.
    """
    try:
        read = _read(root, now)
    except BlocksUnknown as unknown:
        because = _UNKNOWN_BECAUSE[unknown.code].format(path=root / "index" / "state.json")
        logger.warning("%s", because)
        return Verdict(UNCHECKED, reason=because)
    install = record.install
    installed = InstalledVersion(
        record.id, record.version, install.wheel_sha256, install.lock_sha256,
    )
    view = read.stored.view
    if view is not None and recheck(view, installed).listed:
        _stopped.get(root, set()).discard(installed)  # a list names it again
    verdict = judge(
        installed, read.stored, read.blocks, read.checked_at,
        read.stopped | _stopped.get(root, set()),
    )
    if verdict.code == NOT_LISTED:
        _remember(root, installed, read)
    return verdict
