"""Safety numbers on the screens that ask: which number is shown, and none of it in demo mode."""

from __future__ import annotations

from dataclasses import replace

import pytest
from textual.widgets import Static

from tests import _vault_drawn_questions as drawn
from tests.test_vault_add_computer_screen import _HERE, _THEIRS, _asked, _new_computer, _ready, _answered
from tests.test_vault_key_change_screens import _all_text, _open
from servonaut.screens.vault_add_computer import two_lines
from servonaut.services.vault import safety_numbers
from servonaut.services.vault.key_change_questions import KeyChangeQuestion, about_items
from servonaut.services.vault.pins_blob import Conflict

_KEYS, _OTHER_KEYS = "12" * 32, "34" * 32
NUMBERS = safety_numbers.covering(bytes([1]) * 32, bytes([2]) * 32)
_HIDDEN = "(hidden)"


def _number(fingerprint: str, keys: str | None) -> str:
    return safety_numbers.covering(bytes.fromhex(fingerprint), None if keys is None else bytes.fromhex(keys)).number


def _visible(text: str, number: str) -> bool:
    """Whether any part of *number* can be read, on one line or two."""
    return number[:17] in text or number[-17:] in text


@pytest.mark.parametrize("line, said", [
    (f"Safety number: {NUMBERS.number}", f"Safety number: {_HIDDEN}"),
    (f"Your safety number: {NUMBERS.number}", f"Your safety number: {_HIDDEN}"),
    (f"Older Servonaut apps show: {NUMBERS.older}", f"Older Servonaut apps show: {_HIDDEN}"),
    (f"Safety number of Kim: {NUMBERS.number}", f"Safety number of Kim: {_HIDDEN}"),
    (f"Was reported. Safety number: {NUMBERS.number}", f"Was reported. Safety number: {_HIDDEN}"),
    (two_lines(NUMBERS.older), _HIDDEN),
    ("12345 67890 is not one", "12345 67890 is not one"),
    # A line that is a number is hidden whole, whatever form the number has.
    ("Safety number: 1111 2222", f"Safety number: {_HIDDEN}"),
    ("Your safety number: 1111 2222", f"Your safety number: {_HIDDEN}"),
    ("Older Servonaut apps show: 1111 2222", f"Older Servonaut apps show: {_HIDDEN}"),
])
def test_no_safety_number_is_left_in_a_line(line, said):
    assert safety_numbers.without_numbers(line, _HIDDEN) == said


@pytest.mark.asyncio
async def test_demo_mode_switched_on_over_an_open_question_hides_both_numbers():
    question = KeyChangeQuestion((
        "Who is asked about.",
        f"Safety number: {NUMBERS.number}",
        f"Older Servonaut apps show: {NUMBERS.older}",
        f"A report came first. Safety number: {NUMBERS.number}",
    ), "Go on?", kind="something_new")
    async with _open(demo_redactor=object()) as asked:
        asked.app.redaction_service = None
        dialog = await asked.ask(question)
        assert _visible(_all_text(dialog), NUMBERS.number) and _visible(_all_text(dialog), NUMBERS.older)

        asked.app.demo_mode = True
        dialog.refresh_after_demo_toggle()
        await asked.pilot.pause()

        said = _all_text(dialog)
        assert not _visible(said, NUMBERS.number) and not _visible(said, NUMBERS.older) and _HIDDEN in said
        await asked.pilot.press("escape")


def _by(author_number: str | None):
    entry = drawn.item(1)
    return about_items((replace(entry, author_number=author_number),), reported=False)


@pytest.mark.asyncio
@pytest.mark.parametrize("given, shown", [
    (NUMBERS.number, NUMBERS.number), (None, _number("07" * 32, None)),
], ids=["covers the keys", "identity alone"])
async def test_an_author_is_shown_with_their_one_number(given, shown):
    async with _open() as asked:
        dialog = await asked.ask(_by(given))

        assert f"Safety number: {shown}" in _all_text(dialog)
        await asked.pilot.press("escape")


@pytest.mark.asyncio
async def test_an_author_whose_keys_do_not_check_out_has_no_number():
    async with _open() as asked:
        dialog = await asked.ask(_by(""))

        said = _all_text(dialog)
        assert "No safety number" in said and "Safety number:" not in said
        assert not _visible(said, _number("07" * 32, None))
        await asked.pilot.press("escape")


@pytest.mark.asyncio
async def test_demo_mode_switched_on_hides_an_authors_number():
    async with _open(demo_redactor=object()) as asked:
        asked.app.redaction_service = None
        dialog = await asked.ask(_by(NUMBERS.number))
        assert _visible(_all_text(dialog), NUMBERS.number)

        asked.app.demo_mode = True
        dialog.refresh_after_demo_toggle()
        await asked.pilot.pause()

        said = _all_text(dialog)
        assert not _visible(said, NUMBERS.number) and f"Safety number: {_HIDDEN}" in said
        await asked.pilot.press("escape")


def _entries(dialog) -> list[str]:
    return [str(node.render()) for node in dialog.query(".vdf-values").results(Static)]


@pytest.mark.asyncio
async def test_entries_that_differ_are_compared_by_their_numbers():
    conflicts = [
        Conflict("identity", "42", _HERE, _THEIRS, keys_here=_KEYS),
        Conflict("keys", "57", _KEYS, _OTHER_KEYS, askable=False, fingerprint=_HERE),
    ]
    app = _new_computer()
    async with app.run_test(size=(160, 50)) as pilot:
        dialog, work = await _asked(app, await _ready(app), conflicts)

        identity, keys = _entries(dialog)
        assert two_lines(_number(_HERE, _KEYS)) in identity and two_lines(_number(_THEIRS, None)) in identity
        assert "Both are the same identity with different newer keys." in keys
        assert two_lines(_number(_HERE, _KEYS)) in keys and two_lines(_number(_HERE, _OTHER_KEYS)) in keys
        assert _KEYS not in keys and "Older Servonaut" not in identity + keys

        app.demo_mode = True
        dialog.refresh_after_demo_toggle()
        await pilot.pause()

        said = " ".join(_entries(dialog))
        assert not [n for n in (_number(_HERE, _KEYS), _number(_HERE, _OTHER_KEYS), _number(_THEIRS, None))
                    if _visible(said, n)]
        app.demo_mode = False
        await pilot.press("escape")
        await _answered(work)
