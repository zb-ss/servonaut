"""Per-pane end state and rules for the Files screen (pure, no Textual)."""
from __future__ import annotations

import posixpath
from dataclasses import dataclass
from typing import Any, Dict, Optional

from servonaut.i18n import tr, trc
from servonaut.utils.formatting import format_file_size

STATE_CONNECTING = 'connecting…'
STATE_CONNECTED = 'connected'
STATE_FAILED = 'not connected'  # not-ui: state id, shown through state_text()

LOCAL_NAME = tr('This computer')
LOCAL_PLACE_KEY = 'local_place'


@dataclass
class PaneEnd:
    """What one pane slot shows: this computer, or a server."""

    side: str  # 'local' is the left pane slot, 'remote' the right one
    instance: Optional[dict] = None  # None: this computer
    conn: Any = None
    generation: int = 0
    state: str = STATE_CONNECTED
    request: Optional[str] = None

    @property
    def is_local(self) -> bool:
        return self.instance is None

    @property
    def failed(self) -> bool:
        return self.state == STATE_FAILED and self.conn is None


def other_side(side: str) -> str:
    return 'remote' if side == 'local' else 'local'


def offers_local(ends: Dict[str, PaneEnd], side: str) -> bool:
    """This computer may be picked in a pane only while the other shows a server."""
    return not ends[other_side(side)].is_local


def context_side(ends: Dict[str, PaneEnd], active_side: str) -> str:
    """The side whose server the Console link should use."""
    if not ends[active_side].is_local:
        return active_side
    return other_side(active_side)


def overall_state(ends: Dict[str, PaneEnd]) -> str:
    servers = [end for end in ends.values() if not end.is_local]
    if any(end.state == STATE_CONNECTING for end in servers):
        return STATE_CONNECTING
    if any(end.failed for end in servers):
        return STATE_FAILED
    return STATE_CONNECTED


def state_text(state: str) -> str:
    """The shown wording of a pane state."""
    return {
        STATE_CONNECTING: trc('server connection state', 'connecting…'),
        STATE_CONNECTED: trc('server connection state', 'connected'),
        STATE_FAILED: trc('server connection state', 'not connected'),
    }[state]


def title_names(left: str, right: str) -> str:
    return f'{left} ⇄ {right}'


def transfer_kind(
    source: PaneEnd, target: PaneEnd, source_key: str, target_key: str,
) -> str:
    """Pick the transport; same server means the same fleet id, never the address."""
    if source.is_local and target.is_local:
        raise ValueError(tr('local-to-local copy is not supported'))
    if source.is_local:
        return 'upload'
    if target.is_local:
        return 'download'
    return 'in_place' if source_key == target_key else 'relay'


def arrow(active_side: str) -> str:
    return '→' if active_side == 'local' else '←'


def same_or_nested(source_path: str, target_folder: str) -> bool:
    """True when the target is the source's folder, the source, or inside it."""
    source = posixpath.normpath(source_path)
    target = posixpath.normpath(target_folder)
    if target == posixpath.dirname(source):
        return True
    return target == source or target.startswith(source.rstrip('/') + '/')


def bytes_crossing_text(total: Optional[int], relayed: bool) -> str:
    """A full sentence on how much data passes through this computer."""
    if not relayed:
        return tr('Nothing crosses this computer: the server moves it itself.')
    if total is None:
        return tr('The data crosses this computer (size unknown).')
    size = format_file_size(total)
    return tr('About {size} down and {size} up cross this computer.', size=size)
