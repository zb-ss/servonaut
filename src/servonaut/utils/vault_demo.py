"""What the vault screens show in demo mode: one stand-in per name, everywhere.

Screens tell the redaction service which names they have read, so that every
sentence, table, dialog and notification shows the same stand-in.  With demo
mode off nothing here changes a character.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from servonaut.i18n import tr
from servonaut.services.redaction_service import LearnedNames, is_learnable_name
from servonaut.services.vault.display import (
    NAME_LENGTH, naming_words, person_label, shown_text, terminal_safe, unquoted,
)
from servonaut.services.vault.safety_numbers import numbers_masked

def learned_names(app: Any) -> LearnedNames:
    """The names read in this session, linked to the redactor demo mode uses now."""
    learned = getattr(app, "learned_names", None)
    if not isinstance(learned, LearnedNames):
        learned = app.learned_names = LearnedNames()
    redactor = getattr(app, "redaction_service", None)
    if redactor is not None and hasattr(redactor, "use_names"):
        redactor.use_names(learned)
    return learned


def _forms(name: object) -> list[str]:
    """A name as given and as the screens write it: inert, cut and unquoted."""
    if not isinstance(name, str) or not name.strip():
        return []
    shown = shown_text(name, limit=NAME_LENGTH)
    return list(dict.fromkeys((name, terminal_safe(name), shown, unquoted(shown))))


def learn(app: Any, kind: str, *names: object) -> None:
    learned = learned_names(app)
    for name in names:
        learned.learn_forms(kind, _forms(name))


def learn_ids(app: Any, *ids: object) -> None:
    learned_names(app).learn_ids(value for value in ids if isinstance(value, str))


def _demo_redactor(app: Any) -> Any:
    if not getattr(app, "demo_mode", False):
        return None
    redactor = getattr(app, "redaction_service", None)
    if redactor is not None:
        learned_names(app)
    return redactor


def exchange_names(app: Any, text: str) -> str:
    """Sentences the services built around names: in demo mode the names are exchanged as written.

    Comes before anything else edits *text*, which could leave the words unfindable.
    """
    redactor = _demo_redactor(app)
    if redactor is None:
        return text
    whole = getattr(redactor, "whole_stand_in", None)
    for words, (before, kind, names, after) in naming_words():
        if words in text:
            shown = ", ".join(whole(kind, name) if whole else tr("(hidden)") for name in names)
            text = text.replace(words, f"{before}{shown}{after}")
    return text


def person_shown(app: Any, entry: Mapping[str, Any]) -> str:
    """One vault member for a notice: in demo mode one stand-in for the whole name."""
    redactor = _demo_redactor(app)
    if redactor is None:
        return person_label(entry)
    name = next((said for key in ("display_name", "name", "email") if (said := str(entry.get(key) or "").strip())),
                f"user {entry.get('user_id')}")
    whole = getattr(redactor, "whole_stand_in", None)
    return whole("person", name) if whole else tr("(hidden)")


def vault_text(app: Any, text: str, *, loose: bool = False) -> str:
    """*text* of a vault screen as demo mode may show it.

    *loose* also replaces short hex runs, for sentences about keys.
    """
    redactor = _demo_redactor(app)
    if redactor is None:
        return text
    text = numbers_masked(exchange_names(app, text), tr("(hidden)"))
    ids = getattr(redactor, "redact_vault_ids", None)
    if ids is not None:
        swapped = ids(text, loose=loose)
        text = swapped if isinstance(swapped, str) else text
    return str(redactor.scrub_stream(text))


def stand_in(app: Any, kind: str, value: object) -> str:
    """One name, inert; in demo mode its stand-in, also where it is too short to swap."""
    name = terminal_safe(value)
    learn(app, kind, value)
    redactor = _demo_redactor(app)
    if redactor is None or not name:
        return name
    # Too short or all digits: not swapped in sentences, but hidden where it stands alone.
    plain = name.strip()
    swapped = is_learnable_name(name) and hasattr(redactor, "use_names")
    if swapped or (not is_learnable_name(name) and len(plain) >= 3 and not plain.isdigit()):
        return str(redactor.scrub_stream(name))
    by_kind = getattr(redactor, "redact_key_name", None) if kind == "key" else None
    return str((by_kind or redactor.redact_name)(name))


def vault_id_stand_in(app: Any, value: str) -> str:
    """A key id or fingerprint shown on its own."""
    redactor = _demo_redactor(app)
    if redactor is None or not value:
        return value
    swap = getattr(redactor, "redact_vault_id", None)
    shown = swap(value) if swap is not None else None
    return shown if isinstance(shown, str) else tr("(hidden)")


def sync_prefill(app: Any, field: Any, real: str, kind: str = "key") -> None:
    """A field filled in with a real name: empty in demo mode, its stand-in as the hint.

    A stand-in is never put into the field, or it could be saved as the name.
    What was typed stays.
    """
    if not real:
        return
    if getattr(app, "demo_mode", False):
        if field.value == real:
            field.value = ""
        field.placeholder = stand_in(app, kind, real)
    elif not field.value:
        field.value = real


def keep_typed(app: Any, value: str) -> None:
    """A name typed in this demo session stays as typed."""
    redactor = _demo_redactor(app)
    keep = getattr(redactor, "keep_as_authored", None)
    if keep is not None:
        keep(value)


def _mappings(rows: Any) -> Iterable[Mapping[str, Any]]:
    return (row for row in rows or () if isinstance(row, Mapping))


def learn_people(app: Any, rows: Any) -> None:
    """Members, holders and authors, with the fingerprint of their identity."""
    for row in _mappings(rows):
        learn(app, "person", *(row.get(key) for key in ("display_name", "name", "known_as")))
        identity = row.get("identity")
        if isinstance(identity, Mapping):
            learn_ids(app, identity.get("fingerprint"))


def learn_vaults(app: Any, vaults: Any) -> None:
    for row in _mappings(vaults):
        learn(app, "vault", row.get("name"))
        team = row.get("team")
        if isinstance(team, Mapping):
            learn(app, "team", team.get("name"), team.get("slug"))
        learn_ids(app, row.get("vault_id"))
        learn_people(app, row.get("roster"))


def learn_devices(app: Any, devices: Any) -> None:
    for row in _mappings(devices):
        learn(app, "device", row.get("name"), row.get("device_name"))
        learn_ids(app, row.get("device_id"))


def learn_vault_choices(app: Any, choices: Any) -> None:
    """Rows of a vault picker."""
    for choice in _mappings(choices):
        learn(app, "vault", choice.get("name"))
        learn(app, "team", choice.get("team_name"))
        learn_ids(app, choice.get("vault_id"))


def learn_team_choices(app: Any, choices: Any) -> None:
    for choice in _mappings(choices):
        learn(app, "team", choice.get("name"), choice.get("slug"))


def learn_server_choices(app: Any, choices: Any) -> None:
    for choice in _mappings(choices):
        learn(app, "server", choice.get("name"))


def learn_key_choices(app: Any, choices: Any) -> None:
    for choice in _mappings(choices):
        learn(app, "key", choice.get("name"))
        learn_ids(app, choice.get("item_id"))


def learn_create_choices(app: Any, options: Any) -> None:
    for option in _mappings(options):
        learn(app, "team", option.get("team_name"), option.get("team"))
