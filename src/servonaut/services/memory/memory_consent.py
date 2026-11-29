"""What the user agreed to send to a chat model, and when to ask again.

The consent to put server memory into chat prompts is versioned:

* version 0 (the first wording): the server's probed facts and the user's
  own findings;
* version 2 (the current wording): also the user's notes, and what teams
  share of the server (their notes and findings included).

A user who accepted an older wording keeps that scope until they accept the
current one. The chat asks about the current wording once; declining keeps
the older scope (it is not "off"). Pure functions over the app config.
"""
from __future__ import annotations

from enum import Enum
from typing import Any, Dict

#: The wording the consent dialog and the settings text describe now.
MEMORY_CONSENT_VERSION = 2


class MemoryScope(str, Enum):
    """What server memory a chat prompt may carry."""

    #: Nothing: not asked yet, declined, or switched off.
    NONE = "none"
    #: Probed facts and the user's own findings (the first wording).
    PROBED_AND_FINDINGS = "probed_and_findings"
    #: Also the user's notes and what teams share (the current wording).
    FULL = "full"


def _version(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def memory_scope(config: Any) -> MemoryScope:
    """The scope the user agreed to (``NONE`` unless memory injection is on)."""
    if getattr(config, "chat_inject_server_memory_decision", "unset") != "allowed":
        return MemoryScope.NONE
    if getattr(config, "chat_inject_server_memory", False) is not True:
        return MemoryScope.NONE
    if _version(getattr(config, "chat_inject_server_memory_version", 0)) >= MEMORY_CONSENT_VERSION:
        return MemoryScope.FULL
    return MemoryScope.PROBED_AND_FINDINGS


def should_ask_current_wording(config: Any) -> bool:
    """Whether the chat should ask once about the current wording."""
    return (
        memory_scope(config) is MemoryScope.PROBED_AND_FINDINGS
        and _version(getattr(config, "chat_inject_server_memory_asked_version", 0))
        < MEMORY_CONSENT_VERSION
    )


def accepted_fields() -> Dict[str, Any]:
    """The config fields that record an acceptance of the current wording."""
    return {
        "chat_inject_server_memory_decision": "allowed",
        "chat_inject_server_memory": True,
        "chat_inject_server_memory_version": MEMORY_CONSENT_VERSION,
        "chat_inject_server_memory_asked_version": MEMORY_CONSENT_VERSION,
    }


def kept_earlier_scope_fields() -> Dict[str, Any]:
    """The config fields that record "keep the earlier scope" (not asked again)."""
    return {"chat_inject_server_memory_asked_version": MEMORY_CONSENT_VERSION}
