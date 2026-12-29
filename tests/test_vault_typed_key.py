"""Typing a printed recovery key: what is accepted, and what keeps the dialog open."""
from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import Button, Input, Static

from servonaut.screens.vault import VaultSecretPromptModal
from servonaut.services.vault import crypto, recovery_key_v2
from servonaut.services.vault.errors import NEWER_KEY_OLDER_VAULT
from servonaut.services.vault.identity_client import RecoveryKeyMismatchError
from servonaut.services.vault.errors import RECOVERY_KEY_TYPO, VaultUserError
from servonaut.services.vault.team_vault_client import VaultStateError
from tests._async_bounds import wait_until
from tests.test_vault_newer_status import _line, _loaded
from tests.test_vault_recover_screen import _PRINTED, _RecoverService, _on_top, _to_prompt
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _TEAM, _Service

pytestmark = pytest.mark.usefixtures("navigation_open")

_KEY = bytes(range(32))


def _typed(prefix: str, spelled) -> str:
    return spelled(crypto.format_recovery_key(_KEY, prefix))


@pytest.mark.parametrize("prefix", ["SVRK1", "SVTR1", "SVTR2"])
@pytest.mark.parametrize(
    "spelled",
    [
        lambda key: key.replace("-", " ", 1), lambda key: key.replace("-", "", 1), lambda key: key.replace("-", " - "),
        lambda key: key.replace("-", "\u00a0"), lambda key: key.lower().replace("-", "\u2011"),
        lambda key: key.replace("-", "\u2013", 1), lambda key: key.replace("-", "\u2212"),
    ],
    ids=["blank first", "no first hyphen", "blanks around", "fixed blanks", "other hyphen", "dash", "minus"],
)
def test_a_key_typed_another_way_is_the_same_key(prefix, spelled) -> None:
    assert crypto.parse_recovery_key(_typed(prefix, spelled), prefix) == _KEY


def test_another_kind_of_key_is_named_however_it_was_typed() -> None:
    with pytest.raises(recovery_key_v2.RecoveryRefused) as refused:
        recovery_key_v2.typed_key(_typed("SVTR1", lambda key: key.replace("-", "\u2013")), vault_format=2)

    assert refused.value.code == "format1_recovery_key_typed"


def test_the_length_limit_stays() -> None:
    with pytest.raises(crypto.VaultCryptoError, match="invalid length"):
        crypto.parse_recovery_key("SVRK1-" + "-" * crypto.MAX_RECOVERY_KEY_CHARACTERS)


def _said(modal) -> str:
    found = modal.query(".vault-secret-error")
    return found.first(Static).render().plain if found else ""


def _field(modal) -> Input:
    return modal.query_one("#vault_secret_input", Input)


class _Refusing(_RecoverService):
    """Refuses the typed key with each of *refusals* in turn, then takes it."""

    def __init__(self, *refusals: Exception, **options: Any) -> None:
        super().__init__(answer={"name": "Platform"}, **options)
        self.refusals = list(refusals)

    async def recover_escrow(self, *, vault_id, escrow_key, ask):
        if self.refusals:
            self.sent.append(("refused", escrow_key))
            raise self.refusals.pop(0)
        return await super().recover_escrow(vault_id=vault_id, escrow_key=escrow_key, ask=ask)


async def _continue(app, pilot, text: str):
    _field(app.screen).value = text
    before = app.screen
    await pilot.press("enter")
    return before


async def _asked_again(app, before) -> Any:
    await wait_until(lambda: app.screen is not before and isinstance(app.screen, VaultSecretPromptModal)
                     and bool(app.screen.query(".vault-secret-error")))
    return app.screen


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("refusal", "said"),
    [
        (recovery_key_v2.RecoveryRefused("recovery_key_wrong"), "This recovery key does not belong to this vault."),
        (recovery_key_v2.RecoveryRefused("recovery_key_unreadable"),
         "This is not a complete recovery key; check what you typed."),
        (crypto.RecoveryKeyTextError("recovery key must start with SVTR1-", wrong_kind=True), "This is not a recovery key of this vault: its key starts with SVTR1-."),
        (VaultStateError("the supplied escrow key is not registered for this vault"),
         "This recovery key doesn't belong to this vault, or it was removed."),
        (recovery_key_v2.RecoveryRefused("recovery_not_current"),
         "This recovery key can't open this vault since the vault key was changed."),
        (VaultStateError(NEWER_KEY_OLDER_VAULT),
         "This recovery key is newer than the vault appears to be, which should not happen. Nothing was done "
         "with it."),
    ],
    ids=["another vault's", "incomplete", "older wrong kind", "older wrong key", "older key", "newer key"],
)
@pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])
async def test_a_refused_key_leaves_the_dialog_open(refusal, said, size) -> None:
    service = _Refusing(refusal, notice=[])
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_recover_vault()
        await _on_top(app, pilot, VaultSecretPromptModal)

        modal = await _asked_again(app, await _continue(app, pilot, "SVTR2-WRONG"))

        assert _field(modal).value == "SVTR2-WRONG" and app.focused is _field(modal)
        assert _said(modal) == said
        error = modal.query_one(".vault-secret-error", Static)
        assert error.region.y >= _field(modal).region.bottom
        assert app.screen.get_widget_at(*error.region.offset)[0] is error
        assert modal.query_one("#vault_secret_continue", Button).region.height

        await _continue(app, pilot, _PRINTED)
        await wait_until(lambda: _line(screen).startswith("You have access to “Platform"))


@pytest.mark.asyncio
async def test_an_empty_field_stays_and_cancel_leaves_the_line_as_it_was() -> None:
    service = _Refusing(recovery_key_v2.RecoveryRefused("recovery_key_wrong"))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        before = _line(screen)
        await _to_prompt(app, pilot, screen)
        asked = app.screen

        await pilot.press("enter")
        await pilot.pause()
        assert app.screen is asked and service.sent == [("notice", _TEAM)]

        await _asked_again(app, await _continue(app, pilot, "SVTR2-WRONG"))
        await pilot.press("escape")
        await wait_until(lambda: app.screen is screen and not screen._busy_work)
        assert _line(screen) == before


@pytest.mark.asyncio
async def test_a_failure_that_the_key_did_not_cause_closes_the_dialog() -> None:
    service = _Refusing(VaultUserError("The vault was changed."), notice=[])
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_recover_vault()
        await _on_top(app, pilot, VaultSecretPromptModal)

        await _continue(app, pilot, _PRINTED)

        await wait_until(lambda: _line(screen) == "The vault was changed." and app.screen is screen)


class _NewComputer(_Service):
    """A computer without the identity, whose first recovery key is refused."""

    def __init__(self, refusal: Exception) -> None:
        super().__init__(local=False)
        self.refusal, self.typed = refusal, []

    async def status(self):
        return {"remote": {"identity": {"identity_id": "i", "trust_status": "confirmed"}}, "local_identity": None}

    async def recover(self, *, recovery_key, device_name, platform):
        self.typed.append(recovery_key)
        if len(self.typed) == 1:
            raise self.refusal
        return {}


@pytest.mark.asyncio
@pytest.mark.parametrize(("refusal", "starts"), [
    (VaultUserError(RECOVERY_KEY_TYPO), "This recovery key has a typo"),
    (RecoveryKeyMismatchError("it does not open this identity"), "This recovery key does not unlock your current vault identity"),
], ids=["typo", "another identity's key"])
async def test_the_identity_recovery_key_is_asked_again_too(refusal, starts) -> None:
    service = _NewComputer(refusal)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "remote_identity")
        screen = app.screen
        screen.action_recover()
        await _on_top(app, pilot, VaultSecretPromptModal)

        modal = await _asked_again(app, await _continue(app, pilot, "SVRK1-TYPO"))

        assert _field(modal).value == "SVRK1-TYPO"
        assert _said(modal).startswith(starts) and _said(modal).endswith(".")
        await _continue(app, pilot, "SVRK1-RIGHT")
        await wait_until(lambda: service.typed == ["SVRK1-TYPO", "SVRK1-RIGHT"] and app.screen is screen)


@pytest.mark.asyncio
@pytest.mark.parametrize(("given", "kept"), [("", "TYPED"), ("GIVEN", "GIVEN")], ids=["nothing given", "a key given"])
async def test_opening_the_dialog_never_empties_the_field(monkeypatch, given, kept) -> None:
    opened = VaultSecretPromptModal.on_mount

    def typed_first(modal) -> None:
        _field(modal).value = "TYPED"
        opened(modal)

    monkeypatch.setattr(VaultSecretPromptModal, "on_mount", typed_first)
    app = _StyledVaultHost(_Service())
    async with app.run_test(size=(160, 50)) as pilot:
        app.push_screen(VaultSecretPromptModal("Recover", "Type it.", printed_key=True, value=given))
        await _on_top(app, pilot, VaultSecretPromptModal)
        await wait_until(lambda: app.focused is _field(app.screen))

        assert _field(app.screen).value == kept
