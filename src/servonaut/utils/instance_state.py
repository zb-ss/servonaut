"""Which servers are worth trying over SSH, judged by their state."""

from __future__ import annotations

from typing import Any

# States that say a server cannot answer now. The app's own words first, then
# provider words that reach a row unmapped (OVH, Hetzner Cloud).
_CANNOT_ANSWER_STATES = frozenset({
    "stopped", "stopping", "shutting-down", "terminated", "pending", "deleting",
    "off", "initializing", "starting", "installing", "rebooting", "reboot",
    "hard_reboot", "build", "building", "rebuild", "paused", "shelved_offloaded",
    "deleted", "soft_deleted",
})


def may_answer(state: Any) -> bool:
    """True unless *state* says the server is stopped, starting, stopping or gone.

    ``unknown`` and no state mean the provider can't say (servers added by
    hand, dedicated servers), so such a server is tried.
    """
    return str(state or "").strip().lower() not in _CANNOT_ANSWER_STATES
