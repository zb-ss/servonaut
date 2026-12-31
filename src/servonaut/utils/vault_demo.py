"""What the vault screens show in demo mode: one stand-in per name, everywhere.

Screens tell the redaction service which names they have read, so that every
sentence, table, dialog and notification shows the same stand-in.  With demo
mode off nothing here changes a character.
"""
from __future__ import annotations

import copy
import re
from typing import Any, Iterable, Mapping

from servonaut.i18n import tr
from servonaut.services.redaction_service import LearnedNames, is_app_name, is_learnable_name
from servonaut.services.vault.display import (
    NAME_LENGTH, said_names, said_parts, shown_text, terminal_safe, unquoted,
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
        is_stand_in = getattr(redactor, "is_stand_in", lambda _name: False)
        for kind, name in said_names():
            if not is_stand_in(name):
                learned.learn_forms(kind, _forms(name))
    return learned


def _forms(name: object) -> list[str]:
    """A name as given and as the screens and sentences write it: inert, cut and unquoted."""
    if not isinstance(name, str) or not name.strip():
        return []
    written = (terminal_safe(name), shown_text(name, limit=NAME_LENGTH), shown_text(name))
    return list(dict.fromkeys((name, *written, *map(unquoted, written))))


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


#: Where the answers of the vault services keep a name that somebody chose, and whose it is.
_NAMES = {"display_name": "person", "known_as": "person", "team_name": "team", "label": "key"}
#: A plain ``name`` is that of a person, except below these keys.
_NAME_BELOW = {"vault": "vault", "vaults": "vault", "team": "team"}


def with_stand_ins(app: Any, data: Any) -> Any:
    """A copy of an answer of the vault services with a stand-in for every name in it.

    A sentence built from the copy needs no search for names, which would miss one that is
    very short, has an unusual address or is part of another name.
    """
    learned_names(app)
    redactor = getattr(app, "redaction_service", None)
    return _exchanged(redactor, data, "") if hasattr(redactor, "whole_stand_in") else data


def for_demo(app: Any, data: Any) -> Any:
    """*data* as it is; in demo mode the copy with stand-ins."""
    return with_stand_ins(app, data) if getattr(app, "demo_mode", False) else data


def _exchanged(redactor: Any, value: Any, below: str) -> Any:
    if isinstance(value, Mapping):
        # A row may be of a type that carries more than its keys.
        row = copy.copy(value) if isinstance(value, dict) else dict(value)
        for key, item in value.items():
            row[key] = _exchanged_field(redactor, str(key), item, below)
        return row
    if isinstance(value, (list, tuple)):
        rows = [_exchanged(redactor, item, below) for item in value]
        return rows if isinstance(value, list) else tuple(rows)
    return value


def _exchanged_field(redactor: Any, key: str, item: Any, below: str) -> Any:
    if key == "user_id" and item not in (None, ""):
        return redactor.stand_in_number(item)
    if isinstance(item, str) and item.strip():
        if key == "email":
            return redactor.whole_email(item)
        kind = _NAME_BELOW.get(below, "person") if key == "name" else _NAMES.get(key)
        if kind == "vault" and is_app_name(item):  # the list shows it so too
            return item
        return redactor.whole_stand_in(kind, item) if kind else item
    return _exchanged(redactor, item, key)


def said_with_stand_ins(app: Any, text: str) -> str:
    """*text* with every part that a service wrote whole written again, in demo mode of stand-ins.

    Comes before any other rule: an address, a link or a cut inside a name keeps the rest of it from being found.
    """
    redactor = _demo_redactor(app)
    if not hasattr(redactor, "whole_stand_in"):
        return text
    for said, write, rows in said_parts():
        if said in text:
            text = text.replace(said, write(with_stand_ins(app, rows)))
    if '"' in text:
        labels = {form for kind, name in said_names() if kind == "key" and not is_app_name(name)
                  for form in _forms(name) if form in text}
        for label in sorted(labels, key=len, reverse=True):
            shown = redactor.whole_stand_in("key", label)
            # Not the name of a field: the rule for secrets has to know it to hide the value.
            text = re.sub(f'"{re.escape(label)}"(?!\\s*[:=])', lambda _match, shown=shown: f'"{shown}"', text)
    return text


def vault_text(app: Any, text: str, *, loose: bool = False) -> str:
    """*text* of a vault screen as demo mode may show it.

    *loose* also replaces short hex runs, for sentences about keys.
    """
    redactor = _demo_redactor(app)
    if redactor is None:
        return text
    text = numbers_masked(said_with_stand_ins(app, text), tr("(hidden)"))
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
