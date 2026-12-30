"""The Vault screen says and offers what to do next, where the newer format has something to do."""
from __future__ import annotations

from typing import Any

from types import SimpleNamespace

import pytest
from textual.widgets import Button, DataTable

from servonaut.screens._vault_next_part import NextStepPart
from servonaut.screens.vault_recovery_keys import VaultRecoveryLabelModal
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import onboarding
from servonaut.services.vault.team_vault_client import VaultIdentityApprovalNeeded
from tests._async_bounds import wait_until
from tests.test_vault_newer_status import _NewerService, _facts, _line, _loaded, _next, _note
from tests.test_vault_recover_screen import _RecoverService
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _PERSONAL, _TEAM

pytestmark = pytest.mark.usefixtures("navigation_open")

_SIZES = pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])
_NO_KEY = ("has no recovery key: if every owner and admin loses access, nobody can open it again.")


def _newer_row(row: dict[str, Any], **more: Any) -> dict[str, Any]:
    return {**row, "format": 2, "my_role": "owner", "my_grant": {"version": 1}, "escrow": [], **more}


class _KeylessService(_NewerService):
    """A team vault of the newer format that its owner can open and no recovery key can."""

    def __init__(self, *, keys: Any = (), unwanted: bool = False, role: str = "owner", **options: Any) -> None:
        super().__init__(**options)
        self.listed, self.unwanted, self.role = list(keys), unwanted, role

    async def list_vaults(self):
        rows = await super().list_vaults()
        return [rows[0], _newer_row(rows[1], escrow=list(self.listed), my_role=self.role)]

    def recovery_key_unwanted(self, vault_id: str) -> bool:
        return self.unwanted


class _AwaitingService(_NewerService):
    """A team vault whose items wait for an identity approval on this computer."""

    waits = True

    async def list_items(self, *, vault_id, **kwargs):
        if self.waits:
            raise VaultIdentityApprovalNeeded(vault_id, ())
        return await super().list_items(vault_id=vault_id, **kwargs)


def _button(screen, button_id: str) -> Button:
    return screen.query_one(f"#{button_id}", Button)


def _in_view(app, screen, button_id: str) -> bool:
    button = _button(screen, button_id)
    region = button.region
    return bool(region.height) and app.screen.get_widget_at(*region.center)[0] is button


def _selected(screen) -> str:
    return screen._vaults[screen.query_one("#vault_table", DataTable).cursor_row]["vault_id"]


@pytest.mark.asyncio
@_SIZES
async def test_recovering_is_the_next_step_of_a_vault_its_printed_key_opens(size) -> None:
    app = _StyledVaultHost(_RecoverService(personal="closed"))
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)

        # The team vault is listed first here; the cursor goes to it wherever it is.
        assert _selected(screen) == _TEAM
        assert _line(screen).startswith("“Platform [team]” can be opened with its printed vault recovery key.") \
            or _line(screen).startswith("“Platform team” can be opened with its printed vault recovery key.")
        assert _next(screen) == "Next: Recover this vault"
        button = _button(screen, "vault_recover_vault")
        assert button.variant == "primary" and "V" in str(button.label)
        offered = [b for b in screen.query("#vault_actions Button") if b.display and b.parent.parent.display]
        assert offered.index(button) < offered.index(_button(screen, "vault_create"))
        await wait_until(lambda: _in_view(app, screen, "vault_recover_vault"))


@pytest.mark.asyncio
async def test_another_vault_leaves_the_recover_button_where_it_was() -> None:
    app = _StyledVaultHost(_RecoverService())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        row = _button(screen, "vault_recover_vault").parent
        assert row is row.parent.children[1]

        screen.query_one("#vault_table", DataTable).move_cursor(row=1)
        await wait_until(lambda: not _button(screen, "vault_recover_vault").display)

        assert row is row.parent.children[-1] and _next(screen) == ""


@pytest.mark.asyncio
async def test_the_key_starts_the_recovery() -> None:
    service = _RecoverService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        await _loaded(app, pilot)

        await pilot.press("V")

        await wait_until(lambda: ("notice", _TEAM) in service.sent)


def _paper_team() -> dict[str, Any]:
    return {"vault_id": "t", "kind": "team", "name": "Keys", "my_role": "owner", "my_grant": None,
            "access_recovery": {"state": "escrow", "escrow_ids": ["e0000000-0000-4000-8000-000000000001"]}}  # leak-guard:allow, an invented id


def _dead_end() -> dict[str, Any]:
    return {"vault_id": "p", "kind": "personal", "name": "Personal", "my_role": "owner", "my_grant": None,
            "access_recovery": {"state": "cannot_tell"}}


@pytest.mark.parametrize("ready", [True, False], ids=["newer", "older"])
def test_what_can_be_done_comes_before_what_only_waits(ready) -> None:
    switch = Format2Switch(ready, usable=lambda: True)

    step = onboarding.vault_step(
        [_dead_end(), _paper_team()], status={"remote": {"identity": {"trust_status": "confirmed"}},
                                              "local_identity": True},
        can_create_personal=False, switch=switch)

    if ready:
        assert step.code == "team_escrow" and step.command.startswith("servonaut vault escrow recover")
        assert step.message.index("team vault") < step.message.index("personal vault")
    else:
        assert step.code != "team_escrow" and step.message.startswith("Your personal vault")
        assert "team vault" not in step.message


@pytest.mark.asyncio
@_SIZES
async def test_a_team_vault_without_a_recovery_key_is_said_and_shown(size) -> None:
    app = _StyledVaultHost(_KeylessService())
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)

        assert _line(screen).startswith(f"“Platform team” {_NO_KEY}")
        assert _selected(screen) == _TEAM
        await wait_until(lambda: _next(screen) == "Next: New recovery key")
        assert "Recovery key: none" in _facts(screen)
        assert _button(screen, "vault_new_recovery_key").variant == "primary"
        assert not _button(screen, "vault_remove_recovery_key").display
        await wait_until(lambda: _in_view(app, screen, "vault_new_recovery_key"))

        screen.query_one("#vault_table", DataTable).move_cursor(row=0)
        await wait_until(lambda: not _button(screen, "vault_new_recovery_key").display)


@pytest.mark.asyncio
async def test_back_from_a_changed_key_the_list_is_read_again() -> None:
    service = _KeylessService()

    async def list_recovery_keys(*, vault_id):
        return {"vault_id": vault_id, "recovery_keys": list(service.listed), "may_remove": True}

    service.list_recovery_keys = list_recovery_keys
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        service.listed = [{"escrow_id": "e", "revoked_at": None}]
        await screen._after_recovery_change(_TEAM, "Made.")
        read, listing = [], service.list_vaults

        async def counted():
            read.append(True)
            return await listing()

        service.list_vaults = counted

        screen.action_vaults()

        await wait_until(lambda: read and not screen._busy_work and _NO_KEY not in _line(screen))
        assert "Recovery key: none" not in _facts(screen)


@pytest.mark.asyncio
async def test_the_key_of_the_next_step_asks_for_the_new_key() -> None:
    app = _StyledVaultHost(_KeylessService())
    async with app.run_test(size=(160, 50)) as pilot:
        await _loaded(app, pilot)

        await pilot.press("h")

        await wait_until(lambda: isinstance(app.screen, VaultRecoveryLabelModal))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "options", [{"keys": [{"escrow_id": "e", "revoked_at": None}]}, {"role": "admin"}, {"unwanted": True}],
    ids=["a key is listed", "not the owner", "none wanted"],
)
async def test_the_line_says_nothing_of_a_key_nobody_misses(options) -> None:
    app = _StyledVaultHost(_KeylessService(**options))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert _NO_KEY not in _line(screen)


@pytest.mark.asyncio
async def test_something_more_urgent_keeps_the_line() -> None:
    app = _StyledVaultHost(_KeylessService(exposed=True))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert _NO_KEY not in _line(screen)
        screen.query_one("#vault_table", DataTable).move_cursor(row=1)
        await wait_until(lambda: "Recovery key: none" in _facts(screen))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("code", "starts", "step"),
    [
        ("not_changed", "The key of “Platform team” wasn't changed yet", "Change vault key"),
        ("half", "It isn't certain yet that a recovery key of “Platform team” opens it", "Process grants"),
        ("changed", "A recovery key of “Platform team” doesn't match the printed one", "Change vault key"),
        ("not_unasked", "A recovery key of “Platform team” can't open it until you confirm it", "Change vault key"),
        ("waits", "A recovery key of “Platform team” kept on this computer waits", ""),
        ("unfinished", "A recovery key of “Platform team” doesn't seem to have been finished", "New recovery key"),
    ],
)
async def test_what_a_vault_still_owes_is_said_from_the_notes(code, starts, step) -> None:
    app = _StyledVaultHost(_KeylessService(keys=[{"escrow_id": "e", "revoked_at": None}],
                                           notes=[_note(code, _TEAM, "e")]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert _line(screen).startswith(starts)
        await wait_until(lambda: _next(screen) == (f"Next: {step}" if step else ""))


@pytest.mark.asyncio
async def test_a_personal_vault_is_never_reminded() -> None:
    app = _StyledVaultHost(_NewerService(notes=[_note("owed", _PERSONAL)]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert "recovery key" not in _line(screen)


@pytest.mark.asyncio
async def test_a_vault_that_waits_for_an_approval_does_not_say_open() -> None:
    service = _AwaitingService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        screen = await _loaded(app, pilot)
        assert "State: open" in _facts(screen)

        screen.action_items()
        await wait_until(lambda: "State: waits for your approval" in _facts(screen))
        assert _next(screen) == "Next: Process grants"
        assert _button(screen, "vault_grants").variant == "primary"
        screen.action_vaults()
        await wait_until(lambda: screen._table_mode == "vaults" and not screen._busy_work)
        await wait_until(lambda: _in_view(app, screen, "vault_grants"))

        service.waits = False
        screen.action_items()
        await wait_until(lambda: screen._table_mode == "items" and not screen._busy_work)
        screen.action_vaults()
        await wait_until(lambda: "State: open" in _facts(screen))
        assert _next(screen) == ""


@pytest.mark.asyncio
async def test_a_narrow_screen_has_name_and_state_on_the_one_line() -> None:
    app = _StyledVaultHost(_RecoverService())
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _loaded(app, pilot)
        facts = screen.query_one("#vault_inspector_facts")

        shown = [strip.text for strip in screen._compositor.render_strips()]
        assert facts.region.height == 1
        assert "Platform team · vault recovery key only" in shown[facts.region.y]
        assert "State:" not in _facts(screen)


@pytest.mark.asyncio
async def test_a_long_name_gives_way_to_the_state() -> None:
    class _Long(_RecoverService):
        async def list_vaults(self):
            rows = await super().list_vaults()
            return [{**rows[0], "name": "Platform " * 20}, rows[1]]

    app = _StyledVaultHost(_Long())
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _loaded(app, pilot)

        await wait_until(lambda: _facts(screen).splitlines()[0].endswith("… · vault recovery key only"))
        shown = [strip.text for strip in screen._compositor.render_strips()]
        row = screen.query_one("#vault_inspector_facts").region.y
        assert "vault recovery key only" in shown[row]


@pytest.mark.asyncio
@pytest.mark.parametrize(("on", "size"), [(True, (160, 50)), (False, (100, 30))], ids=["wide", "older format"])
async def test_elsewhere_the_state_is_its_own_fact(on, size) -> None:
    app = _StyledVaultHost(_NewerService(on=on))
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)

        assert "State: open" in _facts(screen)


@pytest.mark.asyncio
@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
async def test_after_a_confirmed_reset_the_line_says_what_is_next(on) -> None:
    service = _RecoverService(on=on)

    async def reset_identity(**kwargs):
        return {}

    async def poll_reset_identity():
        return {"state": "confirmed", "device_id": "device-7"}

    service.reset_identity, service.poll_reset_identity = reset_identity, poll_reset_identity
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        loads = service.loads

        screen.run_worker(screen._reset_identity(lambda key: None, "compromised"), group="vault")
        await wait_until(lambda: "Identity reset confirmed" in _line(screen) and not screen._busy_work)

        if on:
            assert service.loads > loads
            assert _line(screen).startswith(
                "Identity reset confirmed. “Platform team” can be opened with its printed vault recovery key.")
            assert "device-7" not in _line(screen)
        else:
            assert _line(screen) == "Identity reset confirmed for device device-7."
            assert service.loads == loads


@pytest.mark.asyncio
async def test_a_skipped_approval_keeps_the_wait_and_an_approval_ends_it() -> None:
    service = _AwaitingService()
    left: list[dict[str, Any]] = [{"user_id": 7}]

    async def process_grants(*, vault_id, approval, **kwargs):
        return [{"vault": {"vault_id": vault_id}, "accepted": [], "skipped": [],
                 "pending_confirmation": list(left)}]

    service.process_grants = process_grants
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_items()
        await wait_until(lambda: "State: waits for your approval" in _facts(screen))
        waiting = screen._selected_vault_id

        await screen._process_grants(waiting)

        await wait_until(lambda: not screen._busy_work)
        assert "State: waits for your approval" in _facts(screen)
        assert _next(screen) == "Next: Process grants"

        left.clear()
        await screen._process_grants(waiting)

        await wait_until(lambda: "State: open" in _facts(screen))
        assert _next(screen) != "Next: Process grants"


@pytest.mark.parametrize(("waits", "quiet"), [({"gone"}, True), (set(), True), ({"listed"}, False)])
def test_only_a_listed_vault_that_waits_keeps_the_reminder_back(waits, quiet) -> None:
    screen = SimpleNamespace(
        _identity_action=None, _approval_waits=frozenset(waits), _vaults=[{"vault_id": "listed"}],
        _identity_status={}, _format_switch=lambda: None, _key_change_line=lambda vault: "")

    assert NextStepPart._nothing_more_urgent(screen) is quiet


@pytest.mark.parametrize(("code", "live", "reported", "said"), [
    ("owed", True, False, "This computer can't confirm that any recovery key opens “Ops”."),
    ("half", True, False, "It isn't certain yet that a recovery key of “Ops” opens it (ID ab). Choose Process grants."),
    ("not_unasked", True, False, "until you confirm it (ID ab). Choose Change vault key."),
    ("changed", True, False, "doesn't match the printed one, so the printed key can't open it (ID ab)."),
    ("unfinished", True, False, "doesn't seem to have been finished (ID ab). Choose New recovery key:"),
    ("waits", True, True, "waits (ID ab): your vault identity was reported compromised. Reset it to get a new one."),
    ("waits", True, False, "one that may not be given a key."),
])
def test_an_owed_recovery_key_is_said_as_what_is_up_and_what_to_do(code, live, reported, said) -> None:
    screen = SimpleNamespace(_reported_in=lambda vault: reported, _no_key_sentence=str)
    vault = {"escrow": [{"escrow_id": "e", "revoked_at": None}] if live else []}

    sentence, _button = NextStepPart._owed_notice(screen, code, vault, "Ops", "ab")

    assert said in sentence


@pytest.mark.parametrize(("trust", "reported"), [("compromised", True), ("confirmed", False)])
def test_a_reported_identity_is_known_from_the_status(trust, reported) -> None:
    screen = SimpleNamespace(_identity_status={"remote": {"identity": {"user_id": 1, "trust_status": trust}}})

    assert NextStepPart._reported_in(screen, {"roster": []}) is reported
