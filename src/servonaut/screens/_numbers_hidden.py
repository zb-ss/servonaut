"""Demo mode hides safety numbers, so no dialog lets anybody be approved from them.

A dialog that asks to compare a number takes its approving button away (hidden,
not greyed), says why, and keeps the focus on the button that approves nothing.
"""
from __future__ import annotations

from textual.content import Content
from textual.widgets import Button, Static

from servonaut.i18n import tr


def numbers_hidden_sentence() -> str:
    return tr("Demo mode hides the safety numbers, so nobody can be approved now. Switch it off to compare them.")


def numbers_note() -> Static:
    """Where a dialog says it; shown by ``sync_approval``."""
    note = Static(Content.styled(numbers_hidden_sentence(), "$warning"), classes="numbers-hidden-note")
    note.display = False
    return note


def numbers_hidden(app: object) -> bool:
    return bool(getattr(app, "demo_mode", False))


def approval_button(app: object, button: Button) -> Button:
    """*button* of a dialog being built: never drawn first and taken away after."""
    button.display = not numbers_hidden(app)
    return button


def sync_approval(screen, yes: str, safe: str, *, hidden: bool) -> None:
    """Take the approving button *yes* away, or bring it back."""
    button = screen.query_one(yes, Button)
    button.display = not hidden
    for note in screen.query(".numbers-hidden-note"):
        note.display = hidden
    if hidden and screen.is_attached and screen.focused in (None, button):
        screen.query_one(safe, Button).focus()


def refuse_hidden_numbers(app) -> bool:
    """True, after saying why, where nobody can be approved now."""
    if not numbers_hidden(app):
        return False
    app.notify(numbers_hidden_sentence(), severity="warning", markup=False)
    return True
