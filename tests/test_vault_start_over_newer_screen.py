"""Starting over on screen with a personal vault of the newer format."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from textual.widgets import Button, Checkbox, Static

from servonaut.screens.vault_start_over import VaultStartOverScreen
from servonaut.services import format2_switch
from servonaut.services.redaction_service import RedactionService
from servonaut.services.vault.errors import StartOverRefused

from tests._async_bounds import wait_until
from tests.test_vault_blocked_screen import _loaded, _personal
from tests.test_vault_blocked_screen import _text as _part
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_start_over_screen import (
    SIZES,
    VAULT_ID,
    _in_view,
    _opened,
    _reach,
    _Service,
    _text,
    review,
    shows_step,
)

KEYS = (
    ("1a2b3c4d-0000-4000-8000-000000000001", "public-one", "office safe"),  # leak-guard:allow, an invented id
    ("5e6f7a8b-0000-4000-8000-000000000002", "public-two", ""),  # leak-guard:allow, an invented id
)
_CANNOT = "Servonaut cannot open this vault with that recovery key after an identity reset yet."


def newer(**changes: Any) -> Any:
    fields = dict(
        newer=True, confirm_word="START OVER", give_up=("recovery_key",), recovery_keys=KEYS,
        recovery_key_labels=("office safe",))
    return review(**{**fields, **changes})


def _boxes(screen: Any) -> list[Checkbox]:
    return list(screen.query("#vso_keys Checkbox").results(Checkbox))


def _labels(screen: Any) -> list[str]:
    return [str(box.label) for box in _boxes(screen)]


def _lower(screen: Any) -> str:
    return " ".join(str(screen.query_one("#vso_more", Static).render()).split())


def _without(screen: Any) -> Button:
    return screen.query_one("#vso_without", Button)


async def _to_keys(app: Any, pilot: Any) -> Any:
    screen = await _opened(app, pilot)
    await _reach(screen, pilot, "vso_continue", "give_up")
    return screen


async def _to_phrase(screen: Any, pilot: Any) -> None:
    for box in _boxes(screen):
        box.value = True
    await wait_until(lambda: not _without(screen).disabled)
    await _reach(screen, pilot, "vso_without", "name")


async def _type_and_remove(screen: Any, pilot: Any, typed: str = "START OVER") -> None:
    screen.query_one("#vso_name").value = typed
    await pilot.pause()
    await pilot.click("#vso_remove")


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_the_review_says_what_was_not_checked_and_the_way_to_keep_it_comes_first(size) -> None:
    app = _StyledVaultHost(_Service(newer(recovery_started=True)))
    async with app.run_test(size=size) as pilot:
        screen = await _opened(app, pilot)
        said = " ".join(str(screen.query_one("#vso_text", Static).render()).split())

        assert said.startswith("This computer could not check the vault.")
        assert "cannot be opened on this computer with your vault identity" in said
        assert said.index(_CANNOT) < said.index("Items (7)")
        assert "A recovery of this vault was started on this computer" in said
        assert "until you type START OVER" in _text(screen)
        _in_view(app, screen)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_each_printed_key_is_answered_for_before_the_phrase(size) -> None:
    service = _Service(newer())
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _to_keys(app, pilot)

        assert _labels(screen) == [
            "I no longer have the printed key of “office safe” (1a2b3c4d)",
            "I no longer have the printed key with the ID 5e6f7a8b",
            "I have no other printed recovery key for this vault (starts with SVTR2-)",
        ]
        assert screen.focused.id == "vso_keep" and _without(screen).disabled
        _in_view(app, screen)
        assert _boxes(screen)[0].region.bottom <= app.size.height
        assert "SVTR1- does not open this vault" in _text(screen) and _CANNOT in _lower(screen)

        *rest, last = _boxes(screen)
        for box in rest:
            box.value = True
        await pilot.pause()
        assert _without(screen).disabled
        _without(screen).press()
        await pilot.pause()
        assert screen._step == "give_up"

        last.focus()
        await pilot.press("space")
        await wait_until(lambda: not _without(screen).disabled)
        await _reach(screen, pilot, "vso_without", "name")
        assert "Type START OVER to continue:" in _text(screen)
        await _type_and_remove(screen, pilot)
        await shows_step(screen, pilot, "done")

        sent = service.confirmations[0]
        assert (sent.typed_name, sent.gives_up, sent.lost_keys) == ("START OVER", True, KEYS)


@pytest.mark.asyncio
async def test_a_vault_without_a_listed_key_still_asks_about_a_printed_one() -> None:
    service = _Service(newer(give_up=(), recovery_keys=(), recovery_key_labels=()))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _to_keys(app, pilot)

        assert _labels(screen) == ["I no longer have a printed recovery key for this vault (starts with SVTR2-)"]
        assert _without(screen).disabled and not _lower(screen)
        await _to_phrase(screen, pilot)
        await _type_and_remove(screen, pilot)
        await shows_step(screen, pilot, "done")
        assert service.confirmations[0].lost_keys == ()


@pytest.mark.asyncio
async def test_going_back_asks_about_the_keys_again() -> None:
    app = _StyledVaultHost(_Service(newer()))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _to_keys(app, pilot)
        await _to_phrase(screen, pilot)
        await _reach(screen, pilot, "vso_back", "review")
        await _reach(screen, pilot, "vso_continue", "give_up")

        assert [box.value for box in _boxes(screen)] == [False, False, False]
        assert len(screen.query("#vso_keys Checkbox")) == 3 and _without(screen).disabled


@pytest.mark.asyncio
@pytest.mark.parametrize(("key", "leaves"), [("enter", True), ("escape", True)])
async def test_the_harmless_answer_sends_nothing(key, leaves) -> None:
    service = _Service(newer())
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _to_keys(app, pilot)
        await pilot.press(key)
        await wait_until(lambda: app.screen is not screen)

        assert not service.confirmations


@pytest.mark.asyncio
@pytest.mark.parametrize(("blocker", "said", "again"), [
    ("identity_exposed", "no new vault can be made with this vault identity. To have one, keep this vault for now, "
                         "choose Reset identity", "No new vault can be made with this vault identity."),
    ("newer_unavailable", "a new personal vault cannot be made just now", "No new vault can be made just now."),
])
async def test_why_no_new_vault_can_follow_is_said_before_and_at_the_phrase(blocker, said, again) -> None:
    app = _StyledVaultHost(_Service(newer(can_create_new_vault=False, new_vault_blocker=blocker)))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opened(app, pilot)
        shown = _text(screen)
        assert said in shown and "your plan" not in shown.lower()

        await _reach(screen, pilot, "vso_continue", "give_up")
        await _to_phrase(screen, pilot)
        assert again in _lower(screen) and "plan" not in _lower(screen)


@pytest.mark.asyncio
async def test_a_key_listed_meanwhile_is_a_new_reading() -> None:
    service = _Service(newer(recovery_keys=KEYS[:1]), newer())
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opened(app, pilot)
        await pilot.click("#vso_continue")
        await wait_until(lambda: service.read == 2 and screen._step == "review")
        await pilot.pause()

        assert "changed while you were reading" in _text(screen) and not service.confirmations


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_a_lost_answer_leaves_it_open_whether_the_vault_is_there(size) -> None:
    service = _Service(newer(), removal=StartOverRefused("outcome_unknown"))
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _to_keys(app, pilot)
        await _to_phrase(screen, pilot)
        await _type_and_remove(screen, pilot)
        await shows_step(screen, pilot, "unknown")
        said = _text(screen)

        assert "We could not tell whether your vault was removed" in said
        assert "Nothing was removed" not in said
        assert not screen.query_one("#vso_keys").display and not _lower(screen)
        _in_view(app, screen)


@pytest.mark.asyncio
async def test_demo_mode_hides_the_labels_and_ids_of_the_keys() -> None:
    app = _StyledVaultHost(_Service(newer()))
    async with app.run_test(size=(160, 50)) as pilot:
        app.redaction_service = RedactionService()
        app.demo_mode = True
        screen = await _to_keys(app, pilot)
        shown = " ".join(_labels(screen))

        assert "office safe" not in shown and "1a2b3c4d" not in shown and "5e6f7a8b" not in shown

        app.demo_mode = False
        screen.refresh_after_demo_toggle()
        await pilot.pause()
        assert "office safe" in " ".join(_labels(screen)) and "5e6f7a8b" in " ".join(_labels(screen))


def _newer_row(**changes: Any) -> dict[str, Any]:
    return {**_personal(), "format": 2, **changes}


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_the_vault_screen_offers_it_where_the_newer_format_is_on(monkeypatch, size) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)
    service = _Service(newer())
    service.vaults = [_newer_row()]
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)
        status = _part(screen, "#vault_status")

        assert "choose Start over" in status and "start-over" not in status
        assert screen.query_one("#vault_start_over", Button).display
        await pilot.press("N")
        await wait_until(lambda: isinstance(app.screen, VaultStartOverScreen)
                         and app.screen._step == "review")
        assert app.screen._vault_id == "v-1"


@pytest.mark.asyncio
async def test_the_row_of_a_vault_with_a_recovery_key_names_the_button(monkeypatch) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)
    service = _Service(newer())
    service.vaults = [_newer_row(access_recovery={"state": "escrow", "escrow_ids": []})]
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        status = _part(screen, "#vault_status")

        assert "you can start over with an empty vault: choose Start over" in status
        assert "servonaut vault start-over" not in status


@pytest.mark.asyncio
async def test_with_the_newer_format_off_the_screen_offers_nothing_of_it(monkeypatch) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", False)
    service = _Service(review())
    service.vaults = [_newer_row()]
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert not screen.query_one("#vault_start_over", Button).display
        assert "Start over" not in _part(screen, "#vault_status")


@pytest.mark.asyncio
async def test_off_also_holds_for_a_vault_that_only_its_versions_show_as_newer(monkeypatch) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", False)
    service = _Service(review())
    service.vaults = [{**_personal(), "versions": [{"key_commitment": "newer"}]}]
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert not screen.query_one("#vault_start_over", Button).display


@pytest.mark.asyncio
async def test_an_older_vault_has_no_boxes_and_keeps_its_steps() -> None:
    app = _StyledVaultHost(_Service(review(give_up=("recovery_key",))))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _to_keys(app, pilot)

        assert not _boxes(screen) and not screen.query_one("#vso_keys").display
        assert not _without(screen).disabled and "SVTR1-" in _text(screen)
        assert "until you type" not in _text(screen)
