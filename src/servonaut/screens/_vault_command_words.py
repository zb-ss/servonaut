"""Service sentences as the Vault screen says them: the button instead of the command.

The services word their sentences for the command line.  Where the screen shows
one, :func:`app_words` puts the button in place of each command that has one.
The command line, ``--json``, agents and logs keep the command.

Only what stands between backticks and begins with ``servonaut `` is replaced,
together with the few words around it that would otherwise read wrongly
("run", "in a terminal", a button the sentence already names).  The sentence
stays the service's English; a button is named as it is on screen.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any, NamedTuple, Optional

from servonaut.i18n import tr
from servonaut.services import format2_switch
from servonaut.services.vault.app_update import client_switch
from servonaut.services.vault.display import NAME_LENGTH, SENTENCE_ENDS, shown_text, terminal_safe, unquoted
from servonaut.services.vault.errors import vault_failure_reason, without_retry_advice


class _Button(NamedTuple):
    label: str
    #: The view in which the button is shown, where it is not in every view.
    view: str = ""
    #: Options that make the command do something no button does.
    keeps: tuple[str, ...] = ()


def _buttons() -> dict[str, _Button]:
    """Each command that has a button.  Looked up on every call, so the labels follow the language."""
    recovery_keys = tr("Recovery keys")
    reset = tr("Reset identity")
    return {
        "vault rotate": _Button(tr("Change vault key")),
        "vault grants process": _Button(tr("Process grants")),
        "vault upgrade": _Button(tr("Stronger encryption")),
        "vault setup": _Button(tr("Setup")),
        "vault devices add": _Button(tr("Add device")),
        "vault devices list": _Button(tr("Devices")),
        "vault recover": _Button(tr("Recover")),
        "vault create": _Button(tr("Create vault")),
        "vault start-over": _Button(tr("Start over")),
        "vault identity confirm": _Button(tr("Send a new link")),
        "vault reset-identity --reason lost_all_devices": _Button(tr("I lost every device")),
        "vault reset-identity": _Button(reset),
        "vault escrow recover": _Button(tr("Recover this vault")),
        "vault escrow setup": _Button(tr("New recovery key"), recovery_keys, ("--not-wanted",)),
        "vault escrow remove": _Button(tr("Remove key"), recovery_keys),
        "vault escrow list": _Button(recovery_keys, keeps=("--json",)),
    }


_COMMAND = r"`servonaut [^`\n]*`"
# A button the sentence names next to the command for it: said once.
_NAMED = r"(?P<named>Process grants|Rotate vault key)(?: on the Vault screen)?(?P<comma>,)? or "
_PATTERN = re.compile(
    rf"(?:{_NAMED}|(?P<run>\b[Rr]un )|(?P<colon>(?<=: )))?"
    rf"(?P<command>{_COMMAND})"
    r"(?(comma),)"
    r"(?P<also> or use Rotate vault key)?"
    r"(?P<terminal> in a terminal)?"
)
_NAMED_COMMANDS = {"Process grants": "vault grants process", "Rotate vault key": "vault rotate"}


def _button_for(command: str, buttons: dict[str, _Button]) -> Optional[tuple[str, _Button]]:
    """The button of a backticked command, by the longest words it starts with."""
    words = command.strip("`").split()[1:]
    for length in range(len(words), 0, -1):
        key = " ".join(words[:length])
        button = buttons.get(key)
        if button is not None:
            return None if set(button.keeps) & set(words) else (key, button)
    return None


# Where the rows the screen holds keep a name somebody chose.
_NAME_FIELDS = ("name", "display_name", "email", "label", "device_name", "team_name")


def names_of(*tables: Iterable[Any]) -> list[str]:
    """The names in the rows of *tables* (vaults, members, items, devices, recovery keys)."""
    names = []
    for rows in tables:
        for row in rows or ():
            if not isinstance(row, Mapping):
                continue
            team = row.get("team")
            for source in (row, team if isinstance(team, Mapping) else {}):
                names += [str(source[field]) for field in _NAME_FIELDS if source.get(field)]
    return names


def _spans_of(sentence: str, names: Iterable[str]) -> list[tuple[int, int]]:
    """Where the sentence shows one of *names*, in any of the forms a service shows a name in."""
    spans = []
    for name in names:
        forms = {name, terminal_safe(name), shown_text(name), shown_text(name, limit=NAME_LENGTH)}
        forms |= {unquoted(form) for form in forms}
        for form in forms:
            if "`servonaut " in form:
                spans += [found.span() for found in re.finditer(re.escape(form), sentence)]
    return spans


def app_words(sentence: str, *, newer: bool, names: Iterable[str] = ()) -> str:
    """*sentence* as the Vault screen shows it.

    *newer* is the screen's switch: without it nothing changes.  *names* are the
    names in view that somebody else chose (vaults, members, items, keys); what
    stands inside one of them is left as it is.
    """
    if not newer or "`servonaut " not in sentence:
        return sentence
    buttons = _buttons()
    protected = _spans_of(sentence, names)

    def replaced(match: re.Match[str]) -> str:
        start, end = match.span("command")
        if any(first < end and start < last for first, last in protected):
            return match.group(0)
        # Commands listed one after another tell apart what one button cannot.
        if match.string.startswith(", `servonaut ", end) or match.string.endswith("`, ", 0, start):
            return match.group(0)
        found = _button_for(match["command"], buttons)
        if found is None:
            return match.group(0)
        key, button = found
        words = button.label if not button.view else f"{button.label} under {button.view}"  # not-ui: English sentence
        named = match["named"]
        if named is not None and _NAMED_COMMANDS[named] != key:
            return match.group(0).replace(match["command"], words, 1)
        if match["also"] and key != "vault rotate":
            words += match["also"]
        if match["run"]:
            return f"{'Choose' if match['run'][0] == 'R' else 'choose'} {words}"  # not-ui: English sentence
        if match["colon"] is not None:
            return f"choose {words}"  # not-ui: English sentence
        return words

    return _PATTERN.sub(replaced, sentence)


# -- for the screens -----------------------------------------------------------


def newer_on(app: Any) -> bool:
    """Whether the screens of *app* take part in the newer vault format."""
    client = getattr(getattr(app, "vault_command_service", None), "vaults", None)
    return (client_switch(client) or format2_switch.release_switch()).ready


def _names_in_view(app: Any) -> list[str]:
    """The names the open screens hold; a screen with some tells them in ``vault_names()``."""
    names: list[str] = []
    for screen in getattr(app, "screen_stack", ()):
        held = getattr(screen, "vault_names", None)
        if callable(held):
            names += held()
    return names


def said_words(app: Any, sentence: str) -> str:
    """A service sentence as a screen of *app* shows it: the one way from the screens here."""
    return app_words(sentence, newer=newer_on(app), names=_names_in_view(app))


def failure_words(app: Any, exc: BaseException) -> str:
    """Why something failed, as a screen of *app* says it."""
    return said_words(app, vault_failure_reason(exc))


def cause_words(app: Any, exc: BaseException) -> str:
    """Why a computer was not added, for a sentence that says itself how to try again."""
    return said_words(app, without_retry_advice(vault_failure_reason(exc)))


def as_sentence(text: str) -> str:
    """A service's reason where it stands alone: with its capital letter and its full stop."""
    said = text[:1].upper() + text[1:]
    return said if said.endswith(SENTENCE_ENDS) else f"{said}."
