"""A personal vault in a newer format can be opened by a newer Servonaut: it is never offered for removal."""

from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import Button

from servonaut.cli import vault
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault_start_over import VaultStartOverScreen
from servonaut.services.vault import onboarding
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import StartOverRefused
from servonaut.services.vault.reset_impact import ResetImpact, assess
from servonaut.services.vault.start_over import offer, vault_state

from tests._async_bounds import wait_until
from tests.format2_position import SWITCHED_ON, only_off
from tests.services.vault.test_start_over_removal import World, locked_vault
from tests.test_cli_vault_start_over import Service, marker, run  # noqa: F401 - marker is a fixture
from tests.test_vault_blocked_screen import _loaded, _personal, _text
from tests.test_vault_screen import _OnboardingService, _StyledVaultHost
from tests.test_vault_start_over_screen import _Service as _StartOverService

_SENTENCE = "Your personal vault uses the new vault format. Update Servonaut on this computer to open it."
# Each way the service shows such a vault, with and without a grant or a way back.
_NEWER = [
    {"format": 2},
    {"format": 2, "access_recovery": {"state": "escrow", "escrow_ids": []}},
    {"format": 2, "my_grant": {"version": 1, "update_required": True}, "access_recovery": None},
    {"my_grant": {"version": 1, "update_required": True}},
]
_IDS = ["locked-out", "recovery-key", "placeholder-grant", "grant-only"]
_USABLE = {"remote": {"identity": {"trust_status": "confirmed"}, "pending_reset": None}, "local_identity": "fp"}


def _row(changes: dict[str, Any]) -> dict[str, Any]:
    return {**_personal(), **changes}


@only_off("an app that reads the newer format offers by what it verified")
@pytest.mark.parametrize("changes", _NEWER, ids=_IDS)
def test_nothing_offers_to_remove_it(changes: dict[str, Any]) -> None:
    row = _row(changes)

    decision = offer(row, _USABLE)

    assert (decision.kind, decision.reason) == ("not_offered", "needs_update")
    assert vault_state(row) == "needs_update"
    step = onboarding.vault_step([row], status=_USABLE, can_create_personal=True)
    assert (step.code, step.message, step.command) == ("needs_update", _SENTENCE, None)
    assert onboarding.closed_personal_code(row) == "needs_update"


@pytest.mark.asyncio
@pytest.mark.parametrize("changes", _NEWER, ids=_IDS)
async def test_the_removal_itself_refuses_it_and_sends_nothing(tmp_path, changes: dict[str, Any]) -> None:
    world = World(tmp_path, locked_vault(**changes))

    with pytest.raises(StartOverRefused) as refused:
        await world.flow.review(world.vault["vault_id"], [])

    said = str(refused.value)
    if not SWITCHED_ON:
        assert refused.value.code == "needs_update"
        assert said.startswith("nothing was removed: your personal vault uses the new vault format")
    else:  # the vault can be read here; starting over with it is refused all the same
        granted = "format" in changes and "my_grant" in changes
        assert refused.value.code == ("vault_still_openable" if granted else "newer_format")
        assert said.startswith("nothing was removed: ")
    assert "nothing was removed" not in str(refused.value.while_earlier_unanswered())
    assert world.posted == []
    world.api.request_signed.assert_not_awaited()


@pytest.mark.parametrize("argv", [("--dry-run",), ()], ids=["dry-run", "removal"])
def test_the_command_refuses_it_before_anything_is_asked(tmp_path, monkeypatch, capsys, argv) -> None:
    world = World(tmp_path, locked_vault(format=2))
    service = Service()

    async def review(vault_id: str, *, servers: Any = ()) -> Any:
        return await world.flow.review(vault_id, servers)

    service.start_over_review = review

    status, out, err = run(service, monkeypatch, capsys, *argv, typed="Personal\n")

    assert status != 0
    assert "uses the new vault format" in out + err
    assert ("update Servonaut" in out + err) is not SWITCHED_ON
    assert "Type" not in out + err
    assert service.confirmations == [] and world.posted == []


@only_off("an app that reads the newer format opens it")
def test_the_vault_list_names_no_command_that_removes_it(capsys) -> None:
    vault._print_vaults([_row({"format": 2})])

    said = capsys.readouterr().out

    assert "needs an update" in said and _SENTENCE in said
    assert "start-over" not in said


@only_off("an app that reads the newer format offers by what it verified")
@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_the_vault_screen_does_not_offer_to_start_over(size) -> None:
    service = _StartOverService()
    service.vaults = [_row({"format": 2})]
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)

        assert not screen.query_one("#vault_start_over", Button).display
        assert "Start over" not in _text(screen, "#vault_next_step")
        status = _text(screen, "#vault_status")
        assert _SENTENCE in status and "Start over" not in status
        await pilot.press("N")
        await pilot.pause()
        assert app.screen is screen and service.read == 0


@pytest.mark.asyncio
async def test_a_vault_that_turns_out_newer_cannot_be_removed_from_the_start_over_page() -> None:
    service = _StartOverService(StartOverRefused("needs_update"))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        await _loaded(app, pilot)
        app.push_screen(VaultStartOverScreen("v-1"))
        await wait_until(lambda: getattr(app.screen, "_step", "") == "failed")
        await pilot.pause()

        assert app.screen._failure == _SENTENCE
        assert not app.screen.query_one("#vso_remove", Button).display
        assert not app.screen.query_one("#vso_continue", Button).display
        assert service.confirmations == []


class _Lost(_OnboardingService):
    """Another computer holds the identity; the personal vault is in a newer format."""

    def __init__(self, impact: ResetImpact) -> None:
        super().__init__(vaults=[_row({"format": 2})])
        self.impact = impact

    async def status(self) -> dict[str, Any]:
        remote = {"identity": {"identity_id": "i", "trust_status": "confirmed"}, "devices": []}
        return {"remote": remote, "local_identity": None, "fingerprint": None}

    async def reset_impact(self, reason=None) -> ResetImpact:
        return self.impact


@only_off("an app that reads the newer format can open it")
@pytest.mark.asyncio
async def test_the_reset_check_notices_it() -> None:
    class Wire:
        class identity:
            @staticmethod
            async def status() -> dict[str, Any]:
                return {}

        class vaults:
            @staticmethod
            async def list_vaults() -> list[dict[str, Any]]:
                return [_row({"format": 2})]

        @staticmethod
        async def _user_id() -> int:
            return 7

    assert (await assess(Wire())).personal_vault_needs_update is True


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_losing_every_device_does_not_suggest_starting_over(size) -> None:
    app = _StyledVaultHost(_Lost(ResetImpact(has_personal_vault=True, personal_vault_needs_update=True)))
    async with app.run_test(size=size) as pilot:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "remote_identity"
                         and not app.screen._busy_work)
        app.screen.action_lost_devices()
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen))
        said = " ".join(str(app.screen._description).split())

        assert "uses the new vault format" in said and "Update Servonaut" in said
        assert "Start over" not in said


def test_the_command_line_reset_warning_does_not_suggest_starting_over() -> None:
    said = " ".join(vault._reset_warning(ResetImpact(has_personal_vault=True, personal_vault_needs_update=True)))

    assert "uses the new vault format" in said and "start-over" not in said


@pytest.mark.asyncio
async def test_no_remark_about_its_recovery_key_comes_before_the_update_message(capsys) -> None:
    class Newer:
        async def others_can_read(self, vault_id: str) -> bool:
            return False

        async def waits_for_update(self, vault_id: str) -> bool:
            return True

    assert await vault._accepts_recovery_key_limit(Newer(), "v-1") is True
    assert capsys.readouterr().err == ""


@only_off("an app that reads the newer format need not wait")
@pytest.mark.asyncio
@pytest.mark.parametrize(("changes", "waits"), [({"format": 2}, True), ({}, False)], ids=["newer", "current"])
async def test_the_command_service_tells_a_newer_vault(changes: dict[str, Any], waits: bool) -> None:
    class Vaults:
        @staticmethod
        async def get_vault(vault_id: str) -> dict[str, Any]:
            return _row(changes)

    class Service:
        vaults = Vaults()

    assert await VaultCommandService.waits_for_update(Service(), "v-1") is waits
