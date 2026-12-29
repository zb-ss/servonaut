"""The questions of a vault key change: the plain dialog and the drawn screens."""
from __future__ import annotations

from dataclasses import replace

import pytest

from servonaut.screens._vault_questions import VaultQuestionModal, VaultQuestions
from servonaut.services.vault.key_change_questions import KeyChangeQuestion, about_items
from servonaut.services.vault.safety_numbers import covering

from tests import _vault_drawn_questions as drawn
from tests._async_bounds import wait_for_layout, wait_until
from tests.test_vault_newer_switch_off import _SwitchedService
from tests.test_vault_screen import _StyledVaultHost

SIZES = pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])
_NEWER = covering(bytes([7]) * 32, bytes([9]) * 32).number

_QUESTIONS = {
    "long": KeyChangeQuestion(
        ("These items are kept only if you say so:",
         *(f"  An SSH key item written by Alex Example, number {n}, never seen on this computer:" for n in range(12))),
        "Keep them in the vault?", kind="something_new"),
    "typed": KeyChangeQuestion(
        ('Vault recovery key "office safe" (1234abcd).', "No identity of the owner known here signed it.",
         "Type its printed key to keep it."),
        "Printed recovery key to keep it, r to remove it, Enter = not now:", removes_on_no=True,
        type_to_keep=True, kind="recovery_key"),
    "giver": KeyChangeQuestion(
        ('Vault "Platform": check who gave the vault key to this recovery key.',
         "The service says it was Sam Example, an admin of this team.",
         "Safety number: 11111 22222 33333 44444 55555 66666",
         "A yes lets you back in and changes the vault key right away.",
         "Without a yes nothing is changed, and you can run this again."),
        "Go on with the recovery?", kind="giver"),
}


@SIZES
@pytest.mark.parametrize("name", list(_QUESTIONS))
def test_the_plain_question(screen_snapshot, size, name) -> None:
    app = _StyledVaultHost(_SwitchedService(on=True))

    async def scene(pilot) -> None:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "ready" and not app.screen._busy_work)
        screen = app.screen
        questions = VaultQuestions(app, vault_name="Platform", show=screen.scrub_text)
        screen.run_worker(questions.ask(_QUESTIONS[name]))
        await wait_until(lambda: isinstance(app.screen, VaultQuestionModal) and app.screen.focused is not None)
        await pilot.pause()
        await pilot.pause()

    screen_snapshot(app, size, scene)


_DRAWN = {
    "items": drawn.TWO_PEOPLE,
    "items_long": drawn.LONG_LIST,
    "items_reported": drawn.REPORTED,
    "returned": drawn.returned_question(),
    "removed_listed": drawn.returned_question("removed_listed", confirmed="2026-05-04"),
    "recovery": drawn.recovery(),
    "recovery_typed": drawn.recovery("record_changed", type_to_keep=True),
    "left_out": drawn.LEFT_OUT,
    # An author whose number covers their newer keys, and one whose keys don't check out.
    "items_numbers": about_items((
        replace(drawn.item(1, name="web-1 deploy"), author_number=_NEWER),
        replace(drawn.item(2, user=8, author="Sam Example", name="database password", kind="secret"), author_number=""),
    ), reported=False),
}


@SIZES
@pytest.mark.parametrize("name", list(_DRAWN))
def test_the_drawn_question(screen_snapshot, size, name) -> None:
    app = _StyledVaultHost(_SwitchedService(on=True))

    async def scene(pilot) -> None:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "ready" and not app.screen._busy_work)
        screen = app.screen
        questions = VaultQuestions(app, vault_name="Platform", show=screen.scrub_text)
        screen.run_worker(questions.ask(_DRAWN[name]))
        await wait_until(lambda: app.screen is not screen and app.screen.focused is not None)
        await wait_for_layout(app.screen)
        await pilot.pause()
        await pilot.pause()

    screen_snapshot(app, size, scene)
