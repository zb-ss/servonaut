"""The Vault screen tells whoever can let people in that somebody waits for access."""
from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import DataTable

from servonaut.screens.vault import VaultScreen
from tests._async_bounds import wait_until
from tests.test_vault_newer_status import _NewerService, _facts, _line, _loaded, _next, _note, _reload
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _PERSONAL, _TEAM

pytestmark = [pytest.mark.asyncio, pytest.mark.usefixtures("navigation_open")]

_SIZES = pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])
_ONE = "“Platform team”: 1 person waits for access. Open Members to see what is missing."
_THREE = "“Platform team”: 3 people wait for access. Open Members to see what is missing."
_STEP = "Next: Members (m)"


class _WaitingService(_NewerService):
    """A team vault that somebody waits for."""

    def __init__(self, waiting: Any = 1, *, team: Any = None, more: Any = (), **options: Any) -> None:
        super().__init__(**options)
        self.waiting, self.team, self.more = waiting, dict(team or {}), list(more)

    async def list_vaults(self):
        rows = await super().list_vaults()
        counts = {"items": 0, "open_exposures": 0}
        if self.waiting is not None:
            counts["pending_recipients"] = self.waiting
        return [rows[0], {**rows[1], "counts": counts, **self.team}, *self.more]


def _newer(**more: Any) -> dict[str, Any]:
    """A team vault of the newer format that lists a recovery key to nobody."""
    return {"format": 2, "my_role": "owner", "my_grant": {"version": 1}, "escrow": [], **more}


async def _to_team(screen) -> None:
    screen.query_one("#vault_table", DataTable).move_cursor(row=1)
    await wait_until(lambda: "Platform team" in _facts(screen))


def _fact_said(screen) -> str:
    return next((line for line in _facts(screen).splitlines() if line.startswith("Waiting for access")), "")


@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
@pytest.mark.parametrize(("waiting", "said"), [
    (1, "Waiting for access: 1 person"), (3, "Waiting for access: 3 people"), (0, ""), (None, ""), ("3", ""),
])
async def test_the_facts_say_how_many_wait(on, waiting, said) -> None:
    app = _StyledVaultHost(_WaitingService(waiting, on=on))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await _to_team(screen)

        assert _fact_said(screen) == said
        if said:  # directly under the state
            lines = _facts(screen).splitlines()
            assert lines[lines.index(said) - 1].startswith("State:")
        if not (on and said):
            assert "access. Open Members" not in _line(screen) and _next(screen) != _STEP


@pytest.mark.parametrize("team", [
    {"my_role": "member"},
    {"my_grant": None},
    {"permissions": {"grant": False}},
    {"format": 99},
    {"my_grant": {"version": 1, "update_required": True}, "format": 2},
    {"kind": "personal"},
], ids=["member", "no access", "may not grant", "newer app's format", "update asked for", "personal"])
async def test_nobody_else_is_told_who_waits(team) -> None:
    app = _StyledVaultHost(_WaitingService(3, team=team))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.query_one("#vault_table", DataTable).move_cursor(row=1)
        await wait_until(lambda: "Platform team" in _facts(screen))

        assert _fact_said(screen) == ""
        assert "for access. Open Members" not in _line(screen) and _next(screen) != _STEP


@_SIZES
async def test_the_screen_leads_to_the_members(size) -> None:
    app = _StyledVaultHost(_WaitingService(3))
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)

        # The second vault of the list: the cursor goes to it.
        await wait_until(lambda: _next(screen) == _STEP)
        assert screen._selected_vault()["vault_id"] == _TEAM
        assert _line(screen).startswith(_THREE)
        tab = screen.query_one("#vault_roster")
        # The line says it; only the open view's tab is ever marked.
        assert tab.variant != "primary" and not screen.query(".-next-action")
        # One line for the vault on a small terminal: the next step says it there.
        assert bool(_fact_said(screen)) is (size == (160, 50))

        screen.query_one("#vault_table", DataTable).move_cursor(row=0)
        await wait_until(lambda: _next(screen) != _STEP)

        await _to_team(screen)
        await pilot.press("m")
        await wait_until(lambda: screen._table_mode == "roster" and not screen._busy_work)


async def test_of_several_vaults_the_first_is_named() -> None:
    second = {"vault_id": "t-2", "kind": "team", "name": "Data team", **_newer(format=1),
              "counts": {"pending_recipients": 5}}
    app = _StyledVaultHost(_WaitingService(1, more=[second]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen  # three rows: the shared helpers wait for two
        await wait_until(lambda: screen.query_one("#vault_table", DataTable).row_count == 3
                         and not screen._busy_work and "Platform team" in _facts(screen))

        assert _line(screen).startswith(_ONE) and "Data team" not in _line(screen)
        assert screen._selected_vault()["vault_id"] == _TEAM


@pytest.mark.parametrize("code", ["changed", "half", ""], ids=["key changed", "key not certain", "no key"])
async def test_a_member_who_waits_comes_before_a_recovery_key(code) -> None:
    notes = [_note(code, _TEAM, "k-1")] if code else []
    app = _StyledVaultHost(_WaitingService(1, team=_newer(), notes=notes))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        await wait_until(lambda: _next(screen) == _STEP)
        assert _line(screen).startswith(_ONE) and "recovery key" not in _line(screen)


async def test_an_older_vault_reminder_about_a_key_change_comes_first() -> None:
    app = _StyledVaultHost(_WaitingService(1, team=_newer(), notes=[_note("not_changed", _TEAM, "k-1")]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        await wait_until(lambda: _next(screen) == "Next: Change vault key")
        assert "wasn't changed yet" in _line(screen) and "waits for access" not in _line(screen)


@pytest.mark.parametrize("reason", ["reported", "required"])
async def test_a_key_change_that_is_due_comes_first(reason) -> None:
    team = {"rotation": {"required": True}} if reason == "required" else {}
    service = _WaitingService(1, team=team)
    if reason == "reported":
        service.key_change_due_ids = lambda: [_TEAM]
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await _to_team(screen)

        assert _fact_said(screen) == "Waiting for access: 1 person"
        assert _next(screen) != _STEP and "waits for access" not in _line(screen)


@pytest.mark.parametrize("before", ["identity", "approval", "device"])
async def test_the_steps_that_come_first(before) -> None:
    app = _StyledVaultHost(_WaitingService(1))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await wait_until(lambda: _next(screen) == _STEP)

        if before == "identity":
            screen._identity_summary("Recovery needed", "vault_reset")
        elif before == "approval":
            screen._approval_waits = frozenset({_TEAM})
        else:
            screen._note_waiting_devices([{"device_id": "d-2", "status": "pending"}])
        screen._redraw_next_step()
        screen._apply_action_state()

        assert _next(screen) != _STEP
        assert screen.query_one("#vault_roster").variant != "primary"
        if before == "approval":
            assert _next(screen) == "Next: Process grants"
        if before == "device":
            assert _next(screen) == "Next: Approve device in Devices"


async def test_a_grant_run_that_left_nobody_to_approve_is_not_offered_again_until_the_number_changes() -> None:
    service = _WaitingService(2)
    left: list[dict[str, Any]] = [{"user_id": 7}]

    async def process_grants(*, vault_id, approval, **kwargs):
        return [{"vault": {"vault_id": vault_id}, "accepted": [], "skipped": [], "pending_confirmation": list(left)}]

    service.process_grants = process_grants
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await wait_until(lambda: _next(screen) == _STEP)

        await screen._process_grants(_TEAM)  # somebody is still to be approved
        assert _next(screen) == _STEP
        left.clear()
        await screen._process_grants(_TEAM)
        await wait_until(lambda: _next(screen) != _STEP)
        assert _fact_said(screen) == "Waiting for access: 2 people"

        await _reload(screen, service)
        await _to_team(screen)
        assert _next(screen) != _STEP and _fact_said(screen)
        assert "wait for access" not in _line(screen)

        app.pop_screen()  # the next visit makes a new screen
        await app.push_screen(VaultScreen())
        screen = await _loaded(app, pilot)
        await _to_team(screen)
        assert _next(screen) != _STEP and _fact_said(screen)
        assert "wait for access" not in _line(screen)

        for number in (3, 2):  # another number is news, and so is this one after it
            service.waiting = number
            await _reload(screen, service)
            await _to_team(screen)
            await wait_until(lambda: _next(screen) == _STEP)


async def test_nothing_more_is_asked_of_the_service_for_it() -> None:
    plain, waiting = _WaitingService(None), _WaitingService(2)
    for service in (plain, waiting):
        app = _StyledVaultHost(service)
        async with app.run_test(size=(160, 50)) as pilot:
            await _loaded(app, pilot)
    assert (waiting.loads, waiting.calls) == (plain.loads, plain.calls)


class _GrantingService(_WaitingService):
    """Process grants lets everybody who waits in, and the service lists them so."""

    def __init__(self, *, accepts: bool = True, failing: str = "", **options: Any) -> None:
        super().__init__(2, **options)
        self.accepts, self.failing, self.asked = accepts, failing, []

    async def list_vaults(self):
        self.asked.append("list_vaults")
        if self.failing == "list_vaults" and self.asked.count("get_grants"):
            raise RuntimeError("unreachable")
        return await super().list_vaults()

    async def get_vault(self, *, vault_id, **kwargs):
        self.asked.append("get_vault")
        if self.failing == "get_vault" and "get_grants" in self.asked:
            raise RuntimeError("unreachable")
        status = "granted" if self.waiting == 0 else "awaiting_grant"
        people = [("u-1", "Sam Roe", "granted"), ("u-2", "Kim Poe", status)]
        if self.waiting == 0:  # the same person is found in another row
            people.insert(1, ("u-3", "Alex Doe", "granted"))
        return {"roster": [{"user_id": user, "display_name": name, "role": "member", "status": state,
                            "identity": {"fingerprint": "SHA256:member"}} for user, name, state in people]}

    async def process_grants(self, *, vault_id, approval, **kwargs):
        self.asked.append("get_grants")  # everything after this is read for the run
        accepted = [{"user_id": "u-2"}] if self.accepts else []
        if self.accepts:
            self.waiting = 0
        return [{"vault": {"vault_id": vault_id}, "accepted": accepted, "skipped": [], "pending_confirmation": []}]

    def read_after_the_run(self) -> list[str]:
        return self.asked[self.asked.index("get_grants") + 1:]


async def _open_members(screen) -> None:
    await _to_team(screen)
    screen.action_roster()
    await wait_until(lambda: screen._table_mode == "roster" and not screen._busy_work)
    screen.query_one("#vault_table", DataTable).move_cursor(row=1)


def _rows(screen) -> str:
    table = screen.query_one("#vault_table", DataTable)
    return " | ".join(" ".join(str(cell) for cell in table.get_row_at(row)) for row in range(table.row_count))


_GRANTED = "Granted access to 1 member"


@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
async def test_the_open_member_list_is_read_again_after_somebody_was_let_in(on) -> None:
    service = _GrantingService(on=on)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await _open_members(screen)
        assert "Waiting for access" in _rows(screen)

        await screen._process_grants(_TEAM)

        assert "Waiting for access" not in _rows(screen)
        assert service.read_after_the_run() == ["list_vaults", "get_vault"]
        assert _GRANTED in _line(screen) and "Roster loaded" not in _line(screen)
        assert screen._selected_row(screen._roster)["user_id"] == "u-2"
        screen.action_vaults()
        await _to_team(screen)
        assert not _fact_said(screen) and _next(screen) != _STEP
        assert "waits for access" not in _line(screen) and "wait for access" not in _line(screen)


@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
async def test_the_number_of_the_vault_list_follows_the_run(on) -> None:
    service = _GrantingService(on=on)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await _to_team(screen)
        assert _fact_said(screen) == "Waiting for access: 2 people"

        await screen._process_grants(_TEAM)

        assert not _fact_said(screen) and _next(screen) != _STEP
        assert service.read_after_the_run() == ["list_vaults"]
        assert screen._selected_vault()["vault_id"] == _TEAM and _GRANTED in _line(screen)


@pytest.mark.parametrize("failing", ["list_vaults", "get_vault"])
async def test_a_read_that_fails_after_the_run_says_nothing_more(failing) -> None:
    service = _GrantingService(failing=failing)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        screen = await _loaded(app, pilot)
        await _open_members(screen)
        told = len(app._notifications)

        await screen._process_grants(_TEAM)

        assert _GRANTED in _line(screen) and "unreachable" not in _line(screen)
        assert len(app._notifications) == told and not screen._busy_work
        # Three rows after the new read of the members, the two from before where that read failed.
        rows = 2 if failing == "get_vault" else 3
        assert screen._table_mode == "roster" and screen.query_one("#vault_table", DataTable).row_count == rows


async def test_a_run_that_let_nobody_in_reads_nothing() -> None:
    service = _GrantingService(accepts=False)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await _open_members(screen)

        await screen._process_grants(_TEAM)

        assert service.read_after_the_run() == []


async def test_a_looked_at_number_gives_way_to_the_missing_recovery_key() -> None:
    service = _WaitingService(1, team=_newer())

    async def process_grants(**_kwargs):
        return [{"vault": {"vault_id": _TEAM}, "accepted": [], "skipped": [], "pending_confirmation": []}]

    service.process_grants = process_grants
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await wait_until(lambda: _next(screen) == _STEP)

        await screen._process_grants(_TEAM)

        await wait_until(lambda: _next(screen) == "Next: New recovery key")
        standing = screen._standing_status  # what the line says once the run's result is over
        assert "has no recovery key" in standing and "waits for access" not in standing


@pytest.mark.parametrize(("state", "news"), [("awaiting_update", False), ("awaiting_grant", True)])
async def test_members_of_whom_nobody_can_be_let_in_have_been_looked_at(state, news) -> None:
    app = _StyledVaultHost(_WaitingService(1, members=[("Sam Roe", state)]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await wait_until(lambda: _next(screen) == _STEP)
        screen.action_roster()
        await wait_until(lambda: screen._table_mode == "roster" and not screen._busy_work)

        screen.action_vaults()
        await _to_team(screen)

        assert (_next(screen) == _STEP) is news
        assert ("waits for access" in screen._standing_status) is news
        assert _fact_said(screen) == "Waiting for access: 1 person"


@pytest.mark.parametrize("removed", [False, True], ids=["made", "removed"])
async def test_with_the_newer_format_off_a_recovery_key_change_reads_no_vault_list(removed) -> None:
    service = _WaitingService(1, on=False)

    async def list_recovery_keys(**_kwargs):
        return []

    service.list_recovery_keys = list_recovery_keys
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await _to_team(screen)
        loads = service.loads

        await screen._after_recovery_change(_TEAM, "Removed." if removed else "Made.")

        assert service.loads == loads
