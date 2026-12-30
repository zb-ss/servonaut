"""The dialog that asks to approve a member: both numbers, one question, none of them in demo mode."""

from __future__ import annotations

from pathlib import Path

import pytest
from textual.app import App
from textual.widgets import Button, Static

from servonaut.screens.vault import VaultMemberApprovalModal
from servonaut.services.vault import safety_numbers
from servonaut.services.vault.display import IdentityApprovalRequest
from servonaut.services.vault.identity_approval import ShownNumber
from servonaut.widgets.dialogs import DialogBody
from tests._async_bounds import wait_for_layout, wait_until

TWO = safety_numbers.covering(bytes([1]) * 32, bytes([2]) * 32)
ONE = safety_numbers.covering(bytes([1]) * 32, None)
_SEEN = safety_numbers.covering(bytes([3]) * 32, None).number
_WHO = {"user_id": 8, "display_name": "Alice Smith", "email": "alice@example.com", "role": "member"}
_CSS = (Path(__file__).parents[1] / "src/servonaut/styles/screens/vault.tcss").read_text(encoding="utf-8")


class _Host(App[None]):
    CSS = _CSS


def entry(kind: str) -> dict:
    """The kinds of question, the longest among them."""
    if kind == "member":
        return dict(_WHO, status="pending")
    if kind == "longest":
        return IdentityApprovalRequest(_WHO, retired=True, blocks_vault=True, was_reported=True, reported=True)
    return IdentityApprovalRequest(_WHO, registered_again=True, seen_for="Kim Example", seen_number=_SEEN)


def _said(modal) -> str:
    return " ".join(" ".join(str(node.render()) for node in modal.query(Static)).split())


def _visible(said: str, number: str) -> bool:
    return number[:17] in said or number[-17:] in said


async def _open(app, pilot, kind: str, number: str) -> VaultMemberApprovalModal:
    modal = VaultMemberApprovalModal(entry(kind), number, True, vault_name="prod-team")
    await app.push_screen(modal)
    await wait_until(lambda: app.screen is modal and modal.focused is not None)
    await wait_for_layout(modal)
    return modal


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("kind", ["member", "longest", "seen before"])
async def test_both_numbers_and_skip_are_in_view(size, kind) -> None:
    app = _Host()
    async with app.run_test(size=size) as pilot:
        modal = await _open(app, pilot, kind, ShownNumber(TWO))

        fixed = modal.query_one("#vault_member_sas", Static)
        said = str(fixed.render())
        assert said.index(TWO.number) < said.index("Older Servonaut apps show:") < said.index(TWO.older)
        # Each number is in the fixed block only, never a second time in the text that scrolls.
        assert _said(modal).count(TWO.number) == 1 and _said(modal).count(TWO.older) == 1
        assert "shows the second one" in _said(modal)
        # Nothing of the block is cut, and the question under it and Skip are in view.
        assert fixed.content_region.height == len(said.splitlines()) == 3
        screen_height = modal.region.height
        skip = modal.query_one("#vault_member_skip", Button)
        for node in (fixed, fixed.parent.children[-1], skip):
            assert node.region.height > 0 and node.region.bottom <= screen_height
        assert modal.focused is skip
        assert modal.query_one(DialogBody).region.height > 0


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["member", "seen before"])
async def test_demo_mode_switched_on_over_the_question_hides_every_number(kind) -> None:
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        modal = await _open(app, pilot, kind, ShownNumber(TWO))
        numbers = [TWO.number, TWO.older, *([_SEEN] if kind == "seen before" else [])]
        assert all(_visible(_said(modal), n) for n in numbers)

        app.demo_mode = True
        modal.refresh_after_demo_toggle()
        await pilot.pause()
        said = _said(modal)
        assert not [n for n in numbers if _visible(said, n)] and "(hidden)" in said

        app.demo_mode = False
        modal.refresh_after_demo_toggle()
        await pilot.pause()
        assert all(_visible(_said(modal), n) for n in numbers)


@pytest.mark.asyncio
async def test_a_dialog_opened_in_demo_mode_shows_no_number() -> None:
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        app.demo_mode = True
        modal = await _open(app, pilot, "seen before", ShownNumber(TWO))
        assert not [n for n in (TWO.number, TWO.older, _SEEN) if _visible(_said(modal), n)]


@pytest.mark.asyncio
@pytest.mark.parametrize("number", [ShownNumber(ONE), ONE.number], ids=["no newer keys", "switch off"])
async def test_demo_mode_hides_a_single_number_and_takes_the_yes_away(number) -> None:
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        app.demo_mode = True
        modal = await _open(app, pilot, "seen before", number)

        assert str(modal.query_one("#vault_member_sas", Static).render()) == "(hidden)"
        assert not _visible(_said(modal), ONE.number) and not _visible(_said(modal), _SEEN)
        assert not modal.query_one("#vault_member_approve", Button).display


@pytest.mark.asyncio
@pytest.mark.parametrize("number", [ShownNumber(ONE), ONE.number], ids=["no newer keys", "switch off"])
async def test_one_number_is_one_line_and_no_more_is_said(number) -> None:
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        modal = await _open(app, pilot, "seen before", number)

        assert str(modal.query_one("#vault_member_sas", Static).render()) == ONE.number
        assert "Older Servonaut" not in _said(modal) and "second one" not in _said(modal)


@pytest.mark.asyncio
async def test_unchecked_keys_are_said_where_the_question_is_written_on_the_screen() -> None:
    unchecked = safety_numbers.Numbers(ONE.number, state=safety_numbers.State.UNCHECKED)
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        modal = await _open(app, pilot, "seen before", ShownNumber(unchecked))

        assert safety_numbers.UNCHECKED_SENTENCE in _said(modal)
