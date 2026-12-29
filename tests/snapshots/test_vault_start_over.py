"""The start over screen at each step, and the identity screen with the lost-devices action."""
from __future__ import annotations

import pytest
from textual.widgets import Input

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault_start_over import VaultStartOverScreen
from servonaut.services.vault.errors import StartOverRefused

from tests._async_bounds import wait_until
from tests.test_vault_reset_screen import _Lost
from tests.test_vault_screen import _OnboardingService, _StyledVaultHost
from tests.test_vault_start_over_newer_screen import newer
from tests.test_vault_start_over_screen import VAULT_ID, _Service, review

SIZES = pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])


class _Away(_OnboardingService):
    async def status(self):
        remote = {"identity": {"identity_id": "i", "trust_status": "confirmed"}, "devices": []}
        return {"remote": remote, "local_identity": None, "fingerprint": None}


@SIZES
@pytest.mark.parametrize("step", ["review", "give_up", "name", "done", "not_created", "unknown"])
def test_start_over_steps(screen_snapshot, size, step) -> None:
    given = ("recovery_key",) if step == "give_up" else ()
    service = _Service(
        review(give_up=given, recovery_key_labels=("paper copy",) if given else ()),
        removal=StartOverRefused("outcome_unknown") if step == "unknown" else None,
        new_vault="failed" if step == "not_created" else "created",
    )
    app = _StyledVaultHost(service)

    async def scene(pilot) -> None:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "ready" and not app.screen._busy_work)
        app.push_screen(VaultStartOverScreen(VAULT_ID))
        await wait_until(lambda: getattr(app.screen, "_step", "") == "review")
        screen = app.screen
        await pilot.pause()
        if step != "review":
            await pilot.click("#vso_continue")
            await wait_until(lambda: screen._step == ("give_up" if given else "name"))
        if step in ("done", "not_created", "unknown"):
            await pilot.pause()
            screen.query_one("#vso_name", Input).value = "Personal"
            await pilot.pause()
            await pilot.click("#vso_remove")
            await wait_until(lambda: screen._step == step)
        await pilot.pause()

    screen_snapshot(app, size, scene)


@SIZES
def test_vault_identity_screen_of_a_computer_without_an_identity(screen_snapshot, size) -> None:
    app = _StyledVaultHost(_Away())

    async def scene(pilot) -> None:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "remote_identity"
                         and not app.screen._busy_work)
        await pilot.pause()

    screen_snapshot(app, size, scene)


@SIZES
def test_the_question_for_someone_who_lost_every_device(screen_snapshot, size) -> None:
    app = _StyledVaultHost(_Lost())

    async def scene(pilot) -> None:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "remote_identity"
                         and not app.screen._busy_work)
        app.screen.action_lost_devices()
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen)
                         and bool(app.screen.query("#confirm_input")))
        await pilot.pause()
        await pilot.pause()

    screen_snapshot(app, size, scene)


@SIZES
@pytest.mark.parametrize("step", ["review", "give_up", "name", "done"])
def test_start_over_steps_of_a_newer_vault(screen_snapshot, size, step) -> None:
    app = _StyledVaultHost(_Service(newer()))

    async def scene(pilot) -> None:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "ready" and not app.screen._busy_work)
        app.push_screen(VaultStartOverScreen(VAULT_ID))
        await wait_until(lambda: getattr(app.screen, "_step", "") == "review")
        screen = app.screen
        await pilot.pause()
        if step != "review":
            await pilot.click("#vso_continue")
            await wait_until(lambda: screen._step == "give_up")
            await pilot.pause()
        if step in ("name", "done"):
            for box in screen.query("#vso_keys Checkbox"):
                box.value = True
            await pilot.pause()
            await pilot.click("#vso_without")
            await wait_until(lambda: screen._step == "name")
            await pilot.pause()
        if step == "done":
            screen.query_one("#vso_name", Input).value = "START OVER"
            await pilot.pause()
            await pilot.click("#vso_remove")
            await wait_until(lambda: screen._step == "done")
        await pilot.pause()

    screen_snapshot(app, size, scene)
