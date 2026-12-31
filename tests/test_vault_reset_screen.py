"""The Vault screen before an identity reset: what is lost, asked for by name."""
from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import Button, Static

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.services.api_client import APIError
from servonaut.services.vault.reset_impact import ResetImpact, VaultAtStake
from tests._async_bounds import wait_until
from tests.test_vault_screen import _OnboardingService, _StyledVaultHost

_AT_STAKE = ResetImpact((
    VaultAtStake("v-1", "Ops [bold]", "Ops [bold]", "web", ("Sam",), False),
    VaultAtStake("v-2", "Store", "Store", "web", (), False),
))


class _Service(_OnboardingService):
    def __init__(self, impact: ResetImpact, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.impact = impact
        self.requested = 0

    async def reset_impact(self, reason=None):
        return self.impact

    async def reset_identity(self, *, reason, recovery_confirmation):
        await recovery_confirmation("fixture-key-one")
        self.requested += 1
        raise APIError(code="rate_limited", message="", status=429)


def _status(screen) -> str:
    return " ".join(str(screen.query_one("#vault_status", Static).render()).split())


async def _ready(app):
    await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "ready"
                     and not app.screen._busy_work)
    return app.screen


def _asking(app, seen):
    async def answer(dialog):
        if isinstance(dialog, ConfirmActionScreen):
            seen.append((dialog._confirm_text, str(dialog._description)))
            return len(seen) < app.stop_at
        return True
    return answer


@pytest.mark.asyncio
@pytest.mark.parametrize("stop_at, asked, requested", [(1, 1, 0), (2, 2, 0), (9, 2, 1)])
async def test_each_vault_at_stake_is_confirmed_by_its_name(monkeypatch, stop_at, asked, requested):
    service = _Service(_AT_STAKE)
    app = _StyledVaultHost(service)
    seen: list[tuple[str, str]] = []
    async with app.run_test(size=(160, 50)):
        screen = await _ready(app)
        app.stop_at = stop_at
        monkeypatch.setattr(app, "push_screen_wait", _asking(app, seen))
        screen.action_reset()
        await wait_until(lambda: len(seen) == asked and service.requested == requested
                         and not screen._busy_work)
        assert [word for word, _text in seen] == ["Ops [bold]", "Store"][:asked]
        first = seen[0][1].splitlines()
        assert first[0].startswith('"Ops [bold]": you are the only one') and '"Sam"' in seen[0][1]
        assert '"Ops [bold]", "Store"' in seen[0][1]
        assert all(text.startswith(f'"{word}": ') for word, text in seen)
        if requested:
            await wait_until(lambda: "belongs to nothing" in _status(screen))


@pytest.mark.asyncio
async def test_with_nothing_at_stake_the_usual_word_is_asked(monkeypatch):
    service = _Service(ResetImpact(has_personal_vault=False))
    app = _StyledVaultHost(service)
    seen: list[tuple[str, str]] = []
    async with app.run_test(size=(160, 50)):
        screen = await _ready(app)
        app.stop_at = 1
        monkeypatch.setattr(app, "push_screen_wait", _asking(app, seen))
        screen.action_reset()
        await wait_until(lambda: len(seen) == 1 and not screen._busy_work)
        assert seen[0] == ("RESET", "This starts a replacement identity request.") and service.requested == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("impact, says", [
    (_AT_STAKE, "Do not reset it yet"), (ResetImpact(complete=False), "could not be checked"),
    (ResetImpact(), "Reset it to get a new one"),
])
async def test_the_status_line_says_what_to_secure_before_a_reset(impact, says):
    app = _StyledVaultHost(_Service(impact, trust="compromised"))
    async with app.run_test(size=(160, 50)):
        await wait_until(lambda: says in _status(app.screen))


_LONG = "Platform operations and incident response vault for the western region"
_THREE = ResetImpact((
    VaultAtStake("v-1", _LONG, _LONG, "web", ("Sam Example <sam@example.com>", "Kim Example <kim@example.com>"),
                 False),
    VaultAtStake("v-2", "Store", "Store", "web", (), True, ("Alex Example",)),
    VaultAtStake("v-3", "Archive", "Archive", "web", (), False, (), True),
))


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(100, 30), (160, 50)])
async def test_the_question_fits_with_a_long_name_and_three_vaults(size):
    service = _Service(_THREE)
    app = _StyledVaultHost(service)
    async with app.run_test(size=size):
        screen = await _ready(app)
        screen.action_reset()
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen)
                         and bool(app.screen.query("#confirm_input")))
        dialog = app.screen

        def fits(selector: str) -> bool:
            region = dialog.query_one(selector).region
            return bool(region.area) and dialog.region.contains_region(region)

        await wait_until(lambda: all(fits(name) for name in ("#confirm_input", "#btn_confirm", "#btn_cancel")))
        dialog.query_one("#confirm_input").value = _LONG
        await wait_until(lambda: not dialog.query_one("#btn_confirm").disabled)


@pytest.mark.asyncio
async def test_a_vault_that_could_not_be_checked_is_typed_for_as_well(monkeypatch):
    service = _Service(ResetImpact(_AT_STAKE.team_vaults, ("Lab",)))
    app = _StyledVaultHost(service)
    seen: list[tuple[str, str]] = []
    async with app.run_test(size=(160, 50)):
        screen = await _ready(app)
        app.stop_at = 9
        monkeypatch.setattr(app, "push_screen_wait", _asking(app, seen))
        screen.action_reset()
        await wait_until(lambda: service.requested == 1 and not screen._busy_work)

        assert [word for word, _text in seen] == ["Ops [bold]", "Store", "RESET"]
        assert '"Lab"' in seen[-1][1]


def _devices(count: int) -> list[dict[str, Any]]:
    return [{"name": f"device-{number}", "platform": "linux", "status": "active",
             "last_seen_at": f"2026-01-0{number}T10:00:00Z"} for number in range(1, count + 1)]


class _Lost(_OnboardingService):
    """A computer without the identity, on an account that still lists devices."""

    async def status(self):
        remote = {"identity": {"identity_id": "i", "trust_status": "confirmed"}, "devices": _devices(6)}
        return {"remote": remote, "local_identity": None, "fingerprint": None}

    async def reset_impact(self, reason=None):
        return ResetImpact((VaultAtStake("v-2", "Platform", "Platform", "web", ("Sam Example",), False),))


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(100, 30), (160, 50)])
async def test_losing_every_device_shows_what_is_at_stake_and_the_recovery_key_first(size):
    app = _StyledVaultHost(_Lost())
    async with app.run_test(size=size) as pilot:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "remote_identity"
                         and not app.screen._busy_work)
        app.screen.action_lost_devices()
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen)
                         and bool(app.screen.query("#confirm_input")))
        await pilot.pause(0.2)
        said = " ".join(str(app.screen._description).split())
        lines = str(app.screen._description).splitlines()

        assert lines[0].startswith('"Platform": you are the only one')
        assert "starts with SVRK1-" in said and "cancel and use Recover" in said
        assert said.index("SVRK1-") < said.index("6 devices still hold")
        assert "device-6, device-5, device-4 and 3 more" in said and "device-3" not in said
        assert "The reset signs them out." in said
        assert "Choose Start over on the Vault screen" in said
        # Both are on screen without scrolling.
        area = app.screen.query_one(".dialog-body").region
        strips = app.screen._compositor.render_strips()[area.y:area.bottom]
        drawn = " ".join(" ".join(
            "".join(segment.text for segment in strip)[area.x:area.right] for strip in strips).split())
        assert "you are the only one who can open it" in drawn and "cancel and use Recover" in drawn


_REQUESTED = {"requested_at": "2026-01-05T10:00:00Z", "expires_at": "2026-01-06T10:00:00Z"}
_APPROVE = "approve this one"


class _Elsewhere(_OnboardingService):
    """A computer without the identity: after a reset was asked for, or finished in the browser."""

    def __init__(self, *, used: bool, waiting: bool) -> None:
        super().__init__()
        self.used, self.waiting = used, waiting

    async def status(self):
        device = {"device_id": "d1", "name": "web-1", "status": "active",
                  "last_seen_at": "2026-01-01T10:00:00Z" if self.used else None}
        remote = {"identity": {"identity_id": "i", "trust_status": "confirmed"}, "devices": [device],
                  "pending_reset": _REQUESTED if self.waiting else None}
        return {"remote": remote, "local_identity": None, "fingerprint": None}


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(100, 30), (160, 50)])
@pytest.mark.parametrize("used, waiting", [(True, True), (False, True), (False, False), (True, False)],
                         ids=["reset-waits", "waits-unused", "nobody-can-approve", "another-device"])
async def test_a_computer_without_the_identity_names_what_can_be_done(size, used, waiting):
    app = _StyledVaultHost(_Elsewhere(used=used, waiting=waiting))
    async with app.run_test(size=size) as pilot:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "remote_identity"
                         and not app.screen._busy_work)
        await pilot.pause()
        screen = app.screen
        said = _status(screen)
        newer = screen._newer_on()
        assert ("A reset of your vault identity was requested on" in said) is waiting
        asked = ("Confirm it with the link in the e-mail, or cancel it there if you did not ask for it. Once it is "
                 f"finished, choose Recover here and enter your new {'identity ' if newer else ''}recovery key.")
        assert (asked in said) is waiting
        assert (_APPROVE in said) is (used and not waiting)
        assert ("Add device" in said) is (used and not waiting)
        if not waiting:
            assert "Choose Recover" in said
        step = str(screen.query_one("#vault_next_step", Static).render())
        if waiting:
            assert step == "Next: Confirm or cancel the reset in the e-mail"
            assert screen.focused not in list(screen.query("#vault_actions Button"))
        else:
            assert step == ("Next: Add device" if used else "Next: Recover")
            assert screen.focused is screen.query_one(f"#vault_{'add_device' if used else 'recover'}", Button)
        assert not screen.query_one("#vault_recover", Button).disabled
        add, hidden = screen.query_one("#vault_add_device", Button), not (used or waiting)
        assert add.display is not hidden and add.disabled is hidden, "nobody could approve it"
        assert (screen.check_action("press_button", ("vault_add_device",)) is False) is hidden
        status = screen.query_one("#vault_status", Static)
        assert status.region.height >= status.get_content_height(status.container_size, app.size, status.region.width)
