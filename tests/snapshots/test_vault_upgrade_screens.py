"""The upgrade of a vault: the review, the name, the new key and the result."""
from __future__ import annotations

import random

import pytest
from textual.widgets import Button, Input

from servonaut.screens.vault import scrub_for_demo  # noqa: F401 - the screen imports it lazily
from servonaut.screens.vault_recovery_keys import NewRecoveryKeyModal, VaultRecoveryLabelModal
from servonaut.screens.vault_upgrade import VaultUpgradeScreen

from tests._async_bounds import focus_arrived, wait_for_layout, wait_until
from tests._vault_upgrade_views import VAULT, VAULT_ID, UpgradeService, overview, short_overview
from tests.test_vault_screen import _StyledVaultHost

SIZES = pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])

_LONG_PEOPLE = {
    1: ("Alex Doe", "alex@example.com", "owner"),
    **{number: (f"Alexandra Maria Bartholomew-Featherstonehaugh {number}",
                f"alexandra.bartholomew.engineering{number}@example.com", "admin" if number == 2 else "member")
       for number in range(2, 16)},
}


def _long():
    return overview(
        recipients=(1, 2, 3, 4, 9, 10, 11, 12), without=(5, 6), awaiting=(7, 13), unusable=(8, 14, 15),
        member_devices=(2, 3), removed=(("Office safe", "1674d230" + "0" * 24), ("Bank box", "5b0c11aa" + "0" * 24)),
        known_since="3 Dec", people=_LONG_PEOPLE)


_REVIEWS = {
    "full": (overview, {}),
    "short": (short_overview, {"personal": True}),
    "long": (_long, {}),
    "blocked": (lambda: overview(blockers=("identity_exposed",)), {}),
}


async def _open(app, service, pilot, **options) -> VaultUpgradeScreen:
    await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "ready" and not app.screen._busy_work)
    screen = VaultUpgradeScreen(VAULT_ID, VAULT, **options)
    app.push_screen(screen)
    await wait_until(lambda: app.screen is screen and screen._step != "loading")
    await wait_for_layout(screen)
    for _ in range(3):
        await pilot.pause()
    return screen


async def _to_name(screen, pilot) -> None:
    for _ in range(80):
        if screen._read_to_end:
            break
        await pilot.press("pagedown")
        await pilot.pause()
    await wait_until(lambda: not screen.query_one("#vup_continue", Button).disabled)
    screen.query_one("#vup_continue", Button).press()
    await wait_until(lambda: screen._step == "name")
    for _ in range(3):
        await pilot.pause()


async def _to_yes(screen, pilot) -> None:
    await _to_name(screen, pilot)
    screen.query_one("#vup_name", Input).value = VAULT
    for _ in range(80):
        if screen._read_to_end:
            break
        await pilot.press("pagedown")
        await pilot.pause()
    await wait_until(lambda: not screen.query_one("#vup_upgrade", Button).disabled)
    screen.query_one("#vup_upgrade", Button).press()


async def _dialog(app, pilot, kind):
    await wait_until(lambda: isinstance(app.screen, kind) and focus_arrived(app))
    await wait_for_layout(app.screen)
    for _ in range(3):
        await pilot.pause()
    return app.screen


@SIZES
@pytest.mark.parametrize("name", list(_REVIEWS))
def test_the_review(screen_snapshot, size, name) -> None:
    found, options = _REVIEWS[name]
    service = UpgradeService(reviews=[found()])
    app = _StyledVaultHost(service)

    async def scene(pilot) -> None:
        await _open(app, service, pilot, **options)

    screen_snapshot(app, size, scene)


@SIZES
def test_the_name(screen_snapshot, size) -> None:
    service = UpgradeService()
    app = _StyledVaultHost(service)

    async def scene(pilot) -> None:
        screen = await _open(app, service, pilot)
        await _to_name(screen, pilot)
        await pilot.press("home")
        for box in screen._lists():
            box.scroll_to(y=0, animate=False)
        for _ in range(3):
            await pilot.pause()

    screen_snapshot(app, size, scene)


@SIZES
def test_the_new_key(screen_snapshot, size, monkeypatch) -> None:
    # The two groups asked for again are chosen at random.
    monkeypatch.setattr(random.SystemRandom, "sample", lambda self, population, count: [population[1], population[7]])
    service = UpgradeService()
    app = _StyledVaultHost(service)

    async def scene(pilot) -> None:
        screen = await _open(app, service, pilot)
        await _to_yes(screen, pilot)
        label = await _dialog(app, pilot, VaultRecoveryLabelModal)
        label.query_one("#vault_key_label_continue", Button).press()
        await _dialog(app, pilot, NewRecoveryKeyModal)

    screen_snapshot(app, size, scene)


@SIZES
def test_the_result(screen_snapshot, size, monkeypatch) -> None:
    monkeypatch.setattr(random.SystemRandom, "sample", lambda self, population, count: [population[1], population[7]])
    service = UpgradeService()
    app = _StyledVaultHost(service)

    async def scene(pilot) -> None:
        screen = await _open(app, service, pilot)
        await _to_yes(screen, pilot)
        label = await _dialog(app, pilot, VaultRecoveryLabelModal)
        label.query_one("#vault_key_label_continue", Button).press()
        dialog = await _dialog(app, pilot, NewRecoveryKeyModal)
        for index in dialog._checks:
            dialog.query_one(f"#vault_recovery_group_{index}", Input).value = dialog._groups[index]
        dialog.query_one("#vault_recovery_confirm", Button).press()
        await wait_until(lambda: app.screen is screen and screen._step == "done")
        for _ in range(3):
            await pilot.pause()

    screen_snapshot(app, size, scene)
