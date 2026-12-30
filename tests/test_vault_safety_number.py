"""The Vault screen shows your own safety number; demo mode hides it in the details panel."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from textual.widgets import Button, DataTable, Static

from servonaut.services.redaction_service import RedactionService
from servonaut.screens.vault import VaultScreen
from servonaut.services.vault.display import safety_number
from servonaut.services.vault.safety_numbers import Numbers, State, covering
from tests._async_bounds import wait_until
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _Service

pytestmark = pytest.mark.usefixtures("navigation_open")

_OWN = "11" * 32
_OTHER = "ab" * 32
_DEVICE = "44444444-4444-4444-8444-444444444444"
_NUMBER = safety_number(_OWN)


class _Waiting(_Service):
    """A member waiting for the team vault, on a computer whose device the list shows."""

    def __init__(self, *, keys: bool = True) -> None:
        super().__init__()
        identity = SimpleNamespace(fingerprint=_OWN, device=SimpleNamespace(device_id=_DEVICE))
        self.store = SimpleNamespace(identity=identity if keys else None)

    async def status(self):
        # The service names another identity: the number must not follow it.
        return {
            "remote": {"identity": {"identity_id": "i", "trust_status": "confirmed", "fingerprint": _OTHER}},
            "local_identity": _OWN, "fingerprint": _OWN,
        }

    async def list_vaults(self):
        vaults = await super().list_vaults()
        vaults[1].update(my_role="member", my_grant=None, safety_number=safety_number(_OTHER))
        return [vaults[1]]

    async def list_devices(self):
        return [{"device_id": _DEVICE, "name": "work laptop", "platform": "linux", "status": "active",
                 "safety_number": safety_number(_OTHER)},
                {"device_id": "55555555-5555-4555-8555-555555555555", "name": "old laptop",
                 "platform": "linux", "status": "active"}]


def _text(screen: Any, selector: str) -> str:
    return " ".join(str(screen.query_one(selector, Static).render()).split())


async def _loaded(app: Any) -> VaultScreen:
    await wait_until(lambda: isinstance(app.screen, VaultScreen)
                     and "Identity fingerprint" in str(app.screen.query_one("#vault_status", Static).render()))
    return app.screen


async def _facts(screen: VaultScreen, pilot: Any) -> str:
    """The details of the selected row, once their delayed redraw has run."""
    await pilot.pause()
    await wait_until(lambda: screen._facts_timer is None)
    return _text(screen, "#vault_inspector_facts")


async def _demo(app: Any, pilot: Any, on: bool) -> None:
    app.demo_mode = on
    app.screen.refresh_after_demo_toggle()
    await pilot.pause()


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_a_waiting_member_reads_the_number_of_the_keys_held_here(size) -> None:
    app = _StyledVaultHost(_Waiting())
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app)

        facts = await _facts(screen, pilot)

        assert f"Your safety number: {_NUMBER}" in facts
        assert "asks you to read it to them" in facts
        assert safety_number(_OTHER) not in facts
        # No group of digits is cut where the line wraps.
        widget = screen.query_one("#vault_inspector_facts", Static)
        lines = [widget.render_line(row).text for row in range(widget.size.height)]
        assert [word for line in lines for word in line.split() if word.isdigit() and len(word) == 5] == _NUMBER.split()


@pytest.mark.asyncio
async def test_only_this_computers_own_row_carries_the_number() -> None:
    app = _StyledVaultHost(_Waiting())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app)
        screen.action_devices()
        await wait_until(lambda: screen._table_mode == "devices")

        assert f"Your safety number: {_NUMBER}" in await _facts(screen, pilot)

        screen.query_one("#vault_table", DataTable).move_cursor(row=1)
        await wait_until(lambda: "old laptop" in _text(screen, "#vault_inspector_facts"))
        assert "safety number" not in await _facts(screen, pilot)


@pytest.mark.asyncio
async def test_without_keys_on_this_computer_there_is_no_number() -> None:
    app = _StyledVaultHost(_Waiting(keys=False))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app)

        assert "safety number" not in await _facts(screen, pilot)


@pytest.mark.asyncio
async def test_demo_mode_hides_the_identifiers_in_the_details_panel() -> None:
    app = _StyledVaultHost(_Waiting())
    app.redaction_service = RedactionService()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app)
        await _demo(app, pilot, True)

        facts = await _facts(screen, pilot)
        assert "Your safety number: (hidden)" in facts and _NUMBER not in facts

        screen.action_devices()
        await wait_until(lambda: screen._table_mode == "devices")
        facts = await _facts(screen, pilot)
        assert "Device ID: " in facts and _DEVICE not in facts and _NUMBER not in facts

        screen._roster = [{"display_name": "Sam", "role": "member", "status": "active",
                           "identity": {"fingerprint": _OTHER}}]
        screen._table_mode = "roster"
        screen._render_roster()
        facts = await _facts(screen, pilot)
        assert "Fingerprint: " in facts and _OTHER not in facts

        await _demo(app, pilot, False)
        assert _OTHER in await _facts(screen, pilot)


@pytest.mark.asyncio
async def test_demo_mode_hides_your_fingerprint_in_the_status_line() -> None:
    app = _StyledVaultHost(_Waiting())
    app.redaction_service = RedactionService()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app)
        assert _OWN in _text(screen, "#vault_status")

        await _demo(app, pilot, True)
        await wait_until(lambda: _OWN not in _text(screen, "#vault_status"))
        assert "Identity fingerprint: " in _text(screen, "#vault_status")

        screen._wait_for_link({"fingerprint": _OWN})
        status = _text(screen, "#vault_status")
        assert "Identity fingerprint" in status and _OWN[:8] not in status

        await _demo(app, pilot, False)
        await wait_until(lambda: _OWN[:8] in _text(screen, "#vault_status"))


def _on_screen(screen: Any, selector: str) -> str:
    """What the terminal really shows inside a widget, so clipped lines are missing."""
    region = screen.find_widget(screen.query_one(selector)).visible_region
    strips = screen._compositor.render_strips()
    lines = (strips[y].crop(region.x, region.right).text for y in range(region.y, region.bottom))
    return " ".join(" ".join(lines).split())


class _ForeignKeys(_Waiting):
    """A key file that cannot be opened here, as with another account's keys."""

    async def status(self):
        return {"fingerprint": None, "local_identity": None, "remote": {"identity": {"identity_id": "i"}}}

    def unlock_existing_identity(self):
        raise RuntimeError("local vault identity belongs to a different account")


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_a_locked_identity_shows_the_way_for_another_accounts_keys_in_full(size) -> None:
    app = _StyledVaultHost(_ForeignKeys())
    async with app.run_test(size=size) as pilot:
        await wait_until(lambda: isinstance(app.screen, VaultScreen))
        screen = app.screen
        sentence = "If these are another Servonaut account's keys, sign in as that account to use them."
        await wait_until(lambda: sentence in _text(screen, "#vault_status"))
        await pilot.pause()

        assert sentence in _on_screen(screen, "#vault_status")
        assert "Setup and device enrollment are unavailable." in _on_screen(screen, "#vault_status")


class _OtherAccountsKeys(_ForeignKeys):
    async def keys_belong_to_another_account(self):
        return True


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_another_accounts_keys_are_said_in_full(size) -> None:
    app = _StyledVaultHost(_OtherAccountsKeys())
    async with app.run_test(size=size) as pilot:
        await wait_until(lambda: isinstance(app.screen, VaultScreen))
        screen = app.screen
        sentence = (
            "The vault keys on this computer belong to another Servonaut account. "
            "Sign in as that account, or move ~/.servonaut/vault/vault_keys.json somewhere safe to use "
            "this account here. To switch back, swap the two files."
        )
        await wait_until(lambda: sentence in _text(screen, "#vault_status"))
        await pilot.pause()

        assert sentence in _on_screen(screen, "#vault_status")
        assert "could not be unlocked" not in _text(screen, "#vault_status")
        assert not screen.query_one("#vault_workspace").display
        for button_id in ("vault_setup", "vault_recover", "vault_add_device"):
            assert screen.query_one(f"#{button_id}", Button).disabled


# -- with keys of the newer format ------------------------------------------

_TWO = covering(bytes.fromhex(_OWN), bytes([2]) * 32)
_UNCHECKED = Numbers("", older=_TWO.older, state=State.OWN_UNCHECKED)


class _WithKeys(_Waiting):
    """The same, where the service layer knows the number that covers the newer keys."""

    def __init__(self, numbers: Any = _TWO) -> None:
        super().__init__()
        self.numbers = numbers

    async def own_numbers(self, remote=None):
        assert remote["identity"]["fingerprint"] == _OTHER, "the status already read is passed on"
        if isinstance(self.numbers, Exception):
            raise self.numbers
        return self.numbers


def _parts(number: str) -> tuple[str, str]:
    """The start and the end of a number: it may be wrapped anywhere in between."""
    return number[:11], number[-11:]


def _shown(text: str, number: str) -> bool:
    return all(part in text for part in _parts(number))


async def _own_device(screen: VaultScreen, pilot: Any) -> str:
    screen.query_one("#vault_devices", Button).press()
    table = screen.query_one("#vault_table", DataTable)
    await wait_until(lambda: screen._table_mode == "devices" and table.row_count == 2)
    return await _facts(screen, pilot)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_both_own_numbers_are_shown_and_demo_mode_hides_both(size) -> None:
    app = _StyledVaultHost(_WithKeys())
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app)
        said = await _facts(screen, pilot)
        assert said.index("Your safety number:") < said.index("Older Servonaut apps show:")
        assert _shown(said, _TWO.number) and _shown(said, _TWO.older)
        assert "read them the second number" in said
        assert screen.query_one("#vault_inspector").has_class("-two-numbers")

        for _view in range(2):
            await _demo(app, pilot, True)
            said = await _facts(screen, pilot)
            assert "Older Servonaut apps show: (hidden)" in said and "Your safety number: (hidden)" in said
            assert not any(part in said for n in (_TWO.number, _TWO.older) for part in _parts(n))
            await _demo(app, pilot, False)
            device = await _own_device(screen, pilot)
            assert _shown(device, _TWO.number) and _shown(device, _TWO.older)
            assert "read them the second number" not in device


@pytest.mark.asyncio
async def test_without_two_numbers_nothing_about_a_second_one_is_said() -> None:
    app = _StyledVaultHost(_WithKeys(covering(bytes.fromhex(_OWN), None)))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app)
        said = await _facts(screen, pilot)
        assert _shown(said, _NUMBER) and "second number" not in said and "Older Servonaut" not in said
        assert not screen.query_one("#vault_inspector").has_class("-two-numbers")


@pytest.mark.asyncio
async def test_a_number_this_computer_cannot_show_is_not_replaced_by_the_older_one() -> None:
    app = _StyledVaultHost(_WithKeys(_UNCHECKED))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app)
        said = await _facts(screen, pilot)
        assert "Your safety number:" not in said and _shown(said, _TWO.older)
        assert "can't show your current safety number" in said


@pytest.mark.asyncio
@pytest.mark.parametrize("numbers", [RuntimeError("unreadable"), Numbers("", state=State.OWN_ALARM)],
                         ids=["not read", "own keys differ"])
async def test_no_number_rather_than_a_wrong_one(numbers) -> None:
    app = _StyledVaultHost(_WithKeys(numbers))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app)
        said = await _facts(screen, pilot)
        assert "safety number" not in said.lower() and not _shown(said, _NUMBER)


@pytest.mark.asyncio
async def test_numbers_read_for_another_identity_are_not_shown() -> None:
    app = _StyledVaultHost(_WithKeys())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app)
        app.vault_command_service.store.identity.fingerprint = "22" * 32
        screen._sync_facts()
        said = await _facts(screen, pilot)
        assert "safety number" not in said.lower()
