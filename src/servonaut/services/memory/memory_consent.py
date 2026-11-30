"""What the user agreed to send to a chat model, where, and when to ask.

The consent to put server memory into chat prompts is versioned:

* version 0 (the first wording): the server's probed facts and the user's
  own findings;
* version 2 (the current wording): also the user's notes, and what teams
  share of the server (their notes and findings included).

A user who accepted an older wording keeps that scope, for every chat, until
they accept the current one; the chat asks about it once, and declining
keeps that scope (it is not "off").

The current wording is accepted for a destination: Servonaut AI
(``"servonaut"``), or one of the user's own providers by name (``"openai"``,
``"anthropic"``, ``"gemini"``, ``"ollama"``), because the dialog says where
memory goes. A chat whose destination was not accepted yet asks once, worded
for it; until it is answered that chat sends no memory, and declining keeps
memory out of that destination only. ``"*"`` (switching memory on in
Settings, whose text names no destination) covers every destination. Pure
functions over the app config.
"""
from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List

#: The wording the consent dialog and the settings text describe now.
MEMORY_CONSENT_VERSION = 2

#: The hosted chat's destination.
SERVONAUT = "servonaut"
#: Every destination (an acceptance given in Settings).
EVERY_DESTINATION = "*"


class MemoryScope(str, Enum):
    """What server memory a chat prompt may carry."""

    #: Nothing: not asked yet, declined, switched off, or (current wording)
    #: not accepted for this destination.
    NONE = "none"
    #: Probed facts and the user's own findings (the first wording).
    PROBED_AND_FINDINGS = "probed_and_findings"
    #: Also the user's notes and what teams share (the current wording).
    FULL = "full"


def _version(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _names(value: Any) -> List[str]:
    return [str(v) for v in value if isinstance(v, str)] if isinstance(value, (list, tuple)) else []


def destination_of(provider: Any) -> str:
    """The destination name of a chat provider (``"servonaut"`` for the hosted chat)."""
    name = str(provider or "").strip().lower()
    return name or SERVONAUT


def _accepted_for(config: Any, destination: str) -> bool:
    accepted = _names(getattr(config, "chat_inject_server_memory_destinations", []))
    return EVERY_DESTINATION in accepted or destination_of(destination) in accepted


def _declined_for(config: Any, destination: str) -> bool:
    declined = _names(getattr(config, "chat_inject_server_memory_declined_destinations", []))
    return destination_of(destination) in declined


def memory_scope(config: Any, destination: str = SERVONAUT) -> MemoryScope:
    """The scope the user agreed to for chats sent to *destination*."""
    if getattr(config, "chat_inject_server_memory_decision", "unset") != "allowed":
        return MemoryScope.NONE
    if getattr(config, "chat_inject_server_memory", False) is not True:
        return MemoryScope.NONE
    if _version(getattr(config, "chat_inject_server_memory_version", 0)) < MEMORY_CONSENT_VERSION:
        return MemoryScope.PROBED_AND_FINDINGS
    return MemoryScope.FULL if _accepted_for(config, destination) else MemoryScope.NONE


def should_ask_current_wording(config: Any) -> bool:
    """Whether the chat should ask once about the current wording (earlier one accepted)."""
    return (
        memory_scope(config) is MemoryScope.PROBED_AND_FINDINGS
        and _version(getattr(config, "chat_inject_server_memory_asked_version", 0))
        < MEMORY_CONSENT_VERSION
    )


def should_ask_for_destination(config: Any, destination: str) -> bool:
    """Whether the current wording, accepted elsewhere, must be asked for *destination*."""
    return (
        getattr(config, "chat_inject_server_memory_decision", "unset") == "allowed"
        and getattr(config, "chat_inject_server_memory", False) is True
        and _version(getattr(config, "chat_inject_server_memory_version", 0)) >= MEMORY_CONSENT_VERSION
        and not _accepted_for(config, destination)
        and not _declined_for(config, destination)
    )


def accepted_fields(config: Any = None, destination: str = EVERY_DESTINATION) -> Dict[str, Any]:
    """The config fields that record an acceptance of the current wording for *destination*."""
    accepted = _names(getattr(config, "chat_inject_server_memory_destinations", []))
    declined = _names(getattr(config, "chat_inject_server_memory_declined_destinations", []))
    name = EVERY_DESTINATION if destination == EVERY_DESTINATION else destination_of(destination)
    return {
        "chat_inject_server_memory_decision": "allowed",
        "chat_inject_server_memory": True,
        "chat_inject_server_memory_version": MEMORY_CONSENT_VERSION,
        "chat_inject_server_memory_asked_version": MEMORY_CONSENT_VERSION,
        "chat_inject_server_memory_destinations": sorted({*accepted, name}),
        "chat_inject_server_memory_declined_destinations": [d for d in declined if d != name],
    }


def declined_destination_fields(config: Any, destination: str) -> Dict[str, Any]:
    """The config fields that keep memory out of *destination* (asked, declined)."""
    declined = _names(getattr(config, "chat_inject_server_memory_declined_destinations", []))
    return {
        "chat_inject_server_memory_declined_destinations":
            sorted({*declined, destination_of(destination)}),
    }


def kept_earlier_scope_fields() -> Dict[str, Any]:
    """The config fields that record "keep the earlier scope" (not asked again)."""
    return {"chat_inject_server_memory_asked_version": MEMORY_CONSENT_VERSION}
