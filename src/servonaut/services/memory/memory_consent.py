"""What the user agreed to send to a chat model, where, and when to ask.

The consent to put server memory into chat prompts has two wordings:

* the earlier one: the server's probed facts and the user's own findings;
* the current one (version 2): also the user's notes, and what teams share
  of the server (their notes and findings included).

The current wording is accepted for a destination, because the dialog says
where memory goes: Servonaut AI (``"servonaut"``), or one of the user's own
providers by name (``"openai"``, ``"anthropic"``, ``"gemini"``,
``"ollama"``). ``"*"`` (switching memory on in Settings, or its "Include
notes and teammates' memory" action, whose text names no destination) covers
every destination.

For a destination where the current wording is not accepted:

* a user who accepted the earlier wording (``chat_inject_server_memory_version``
  below 2) keeps that scope there, asked once per destination; declining
  keeps it;
* anyone else sends no memory there, asked once per destination; declining
  keeps memory out of that destination only.

Pure functions over the app config.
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

#: How each destination is named to the user (any other own provider: its name).
DESTINATION_LABELS = {
    SERVONAUT: "Servonaut AI",
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "gemini": "Google Gemini",
    "ollama": "Ollama",
}


class MemoryScope(str, Enum):
    """What server memory a chat prompt may carry."""

    #: Nothing: not asked yet, declined, switched off, or the current
    #: wording not accepted for this destination (without the earlier one).
    NONE = "none"
    #: Probed facts and the user's own findings (the earlier wording).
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


def own_key_destination(config: Any) -> str:
    """Where an own-key chat sends memory: the configured provider (what the request uses).

    The consent dialog and the consent check both read it here, so they
    never name different destinations.
    """
    return destination_of(getattr(getattr(config, "ai_provider", None), "provider", ""))


def destination_label(destination: Any) -> str:
    """The name the user sees for *destination* (``"Servonaut AI"``, ``"OpenAI"``, ...)."""
    name = destination_of(destination)
    return DESTINATION_LABELS.get(name, name)


def _allowed(config: Any) -> bool:
    return (
        getattr(config, "chat_inject_server_memory_decision", "unset") == "allowed"
        and getattr(config, "chat_inject_server_memory", False) is True
    )


def _earlier_wording(config: Any) -> bool:
    """Whether the user accepted the earlier wording (it still holds where not replaced)."""
    return _version(getattr(config, "chat_inject_server_memory_version", 0)) < MEMORY_CONSENT_VERSION


def accepted_everywhere(config: Any) -> bool:
    """Whether the current wording is accepted for every destination."""
    return EVERY_DESTINATION in _names(getattr(config, "chat_inject_server_memory_destinations", []))


def accepted_destinations(config: Any) -> List[str]:
    """The destinations the current wording was accepted for (``"*"``: every one)."""
    return _names(getattr(config, "chat_inject_server_memory_destinations", []))


def _accepted_for(config: Any, destination: str) -> bool:
    accepted = accepted_destinations(config)
    return EVERY_DESTINATION in accepted or destination_of(destination) in accepted


def _declined_for(config: Any, destination: str) -> bool:
    declined = _names(getattr(config, "chat_inject_server_memory_declined_destinations", []))
    return destination_of(destination) in declined


def memory_scope(config: Any, destination: str = SERVONAUT) -> MemoryScope:
    """The scope the user agreed to for chats sent to *destination*."""
    if not _allowed(config):
        return MemoryScope.NONE
    if _accepted_for(config, destination):
        return MemoryScope.FULL
    return MemoryScope.PROBED_AND_FINDINGS if _earlier_wording(config) else MemoryScope.NONE


def consent_question(config: Any, destination: str) -> str:
    """Which question the chat asks before sending memory to *destination*.

    ``"first_run"`` (nothing decided), ``"update"`` (the earlier wording holds
    there; asked once per destination), ``"destination"`` (the current
    wording was accepted elsewhere only; asked once per destination), or
    ``""`` (nothing to ask).
    """
    decision = getattr(config, "chat_inject_server_memory_decision", "unset")
    if decision == "unset":
        return "first_run"
    if not _allowed(config) or _accepted_for(config, destination) or _declined_for(config, destination):
        return ""
    return "update" if _earlier_wording(config) else "destination"


def scope_summary(config: Any) -> str:
    """What chats get while the current wording is not accepted everywhere ("" otherwise).

    Shown in Settings next to the action that includes notes and teammates'
    memory in every chat.
    """
    if not _allowed(config) or accepted_everywhere(config):
        return ""
    accepted = [destination_label(d) for d in accepted_destinations(config)]
    rest = (
        "probed facts and your findings only (the earlier consent wording)"
        if _earlier_wording(config) else "no server memory"
    )
    if not accepted:
        return f"Chats get {rest}."
    return (
        f"Chats with {', '.join(accepted)} include your notes and teammates' memory; "
        f"other chats get {rest}."
    )


def accepted_fields(config: Any = None, destination: str = EVERY_DESTINATION) -> Dict[str, Any]:
    """The config fields that record an acceptance of the current wording for *destination*.

    An acceptance for one destination leaves the earlier wording in place
    for the others (when the user accepted it); one for every destination,
    or a first acceptance, replaces it.
    """
    accepted = accepted_destinations(config)
    declined = _names(getattr(config, "chat_inject_server_memory_declined_destinations", []))
    everywhere = destination == EVERY_DESTINATION
    name = EVERY_DESTINATION if everywhere else destination_of(destination)
    keeps_earlier = not everywhere and config is not None and _allowed(config) and _earlier_wording(config)
    return {
        "chat_inject_server_memory_decision": "allowed",
        "chat_inject_server_memory": True,
        "chat_inject_server_memory_version": (
            _version(getattr(config, "chat_inject_server_memory_version", 0))
            if keeps_earlier else MEMORY_CONSENT_VERSION
        ),
        "chat_inject_server_memory_destinations": sorted({*accepted, name}),
        "chat_inject_server_memory_declined_destinations": (
            [] if everywhere else [d for d in declined if d != name]
        ),
    }


def declined_destination_fields(config: Any, destination: str) -> Dict[str, Any]:
    """The config fields that record "asked for *destination*, declined" (not asked again)."""
    declined = _names(getattr(config, "chat_inject_server_memory_declined_destinations", []))
    return {
        "chat_inject_server_memory_declined_destinations":
            sorted({*declined, destination_of(destination)}),
    }
