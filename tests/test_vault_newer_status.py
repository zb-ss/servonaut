"""What the Vault screen says about the newer format: notices, faults and waiting members."""
from __future__ import annotations

from unittest.mock import Mock

import pytest
from textual.widgets import Button, DataTable, Input, Static

from servonaut.screens._vault_recovery_keys_part import RecoveryKeysPart
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.services import format2_switch
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.errors import CONTACT_URL
from servonaut.services.vault.team_vault_client import VaultStateError
from servonaut.services.vault.upgrade import StepRefused
from servonaut.services.vault.own_keys import OwnKeysResult, OwnKeysState
from servonaut.services.vault.reset_impact import ResetImpact
from tests._async_bounds import wait_until
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _PERSONAL, _TEAM, _Service, _facts, _ready

pytestmark = pytest.mark.usefixtures("navigation_open")

_KEY = "77777777-7777-4777-8777-777777777777"  # leak-guard:allow, an invented id
_FINGERPRINT_PART = "Identity fingerprint"
_KEY_ACTIONS = ("vault_rotate", "vault_grants", "vault_import", "vault_bind_key", "vault_reveal")


class _NewerService(_Service):
    """The views service with a switch of its own and the newer format's readings."""

    def __init__(
        self, *, on: bool = True, usable: bool = True, own=OwnKeysState.PUBLISHED, exposed: bool = False,
        notes=(), reduced: bool = False, members=(), refuses: str = "", personal: str = "open",
        trust: str = "confirmed",
    ) -> None:
        super().__init__()
        self.vaults = type("Client", (), {"_switch": Format2Switch(on, usable=lambda: usable)})()
        self.own, self.exposed, self.notes = own, exposed, list(notes)
        self.reduced, self.members, self.refuses = reduced, list(members), refuses
        self.loads = 0
        self.personal, self.trust = personal, trust

    async def reset_impact(self, reason=None):
        return ResetImpact()

    async def status(self):
        status = await super().status()
        status["remote"]["identity"]["trust_status"] = self.trust
        return status

    async def check_own_keys(self):
        return OwnKeysResult(self.own)

    def identity_exposed(self):
        return self.exposed

    async def recovery_key_notes(self):
        return list(self.notes)

    async def list_vaults(self):
        self.loads += 1
        rows = await super().list_vaults()
        if self.reduced:
            rows[1] = {**rows[1], "format": 2, "my_grant": {"version": 1, "update_required": True}}
            rows.reverse()  # the fault is the row under the cursor
        if self.personal == "none":
            return [row for row in rows if row["kind"] != "personal"] + [{**rows[1], "vault_id": "t-2"}]
        if self.personal == "closed":
            rows[0] = {**rows[0], "my_grant": None}
        return rows

    async def get_vault(self, *, vault_id, **kwargs):
        if self.refuses:
            raise VaultStateError("refused") from VaultRefused(self.refuses)
        if not self.members:
            return await super().get_vault(vault_id=vault_id, **kwargs)
        return {"roster": [
            {"user_id": f"u-{number}", "display_name": name, "role": "member", "status": status,
             "identity": {"fingerprint": "SHA256:member"}}
            for number, (name, status) in enumerate(self.members)
        ]}


def _note(code: str, vault_id: str = _PERSONAL, key: str = "") -> dict[str, str]:
    return {"vault_id": vault_id, "code": code, "key": key}


def _line(screen) -> str:
    return screen.query_one("#vault_status", Static).render().plain


def _state(screen) -> str:
    return screen.query_one("#vault_identity_state", Static).render().plain


def _next(screen) -> str:
    widget = screen.query_one("#vault_next_step", Static)
    return widget.render().plain if widget.has_class("-shown") else ""


async def _reload(screen, service) -> None:
    loads = service.loads
    screen.action_refresh()
    await wait_until(lambda: service.loads > loads and not screen._busy_work)


async def _loaded(app, pilot):
    screen = await _ready(app)
    await pilot.pause(0)
    await wait_until(lambda: bool(_facts(screen)) and "Nothing selected" not in _facts(screen))
    return screen


@pytest.mark.asyncio
async def test_without_a_notice_the_line_stays_and_the_keys_are_a_fact() -> None:
    app = _StyledVaultHost(_NewerService())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        assert _line(screen).startswith("Identity fingerprint: local-fingerprint")
        assert "Encryption: standard" in _facts(screen) and "Stronger encryption keys" not in _facts(screen)
        assert _FINGERPRINT_PART not in _facts(screen)
        assert _state(screen) == "Identity available"
        assert _next(screen) == ""


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("options", "state", "starts", "word"),
    [
        ({"own": OwnKeysState.ALARM, "exposed": True}, "Keys need attention",
         "The service holds encryption keys for you", None),
        ({"exposed": True, "notes": [_note("listed_unwanted", key=_KEY)]}, "Recovery key needs attention",
         "You said that “Personal” stays without a recovery key, but the service lists one (ID 77777777).", None),
        ({"exposed": True, "usable": False, "own": OwnKeysState.NOT_PUBLISHED},
         "Reset needed for stronger encryption", "This vault identity was handed to an older Servonaut",
         "not possible on this installation"),
        ({"usable": False, "own": OwnKeysState.SKIPPED, "notes": [_note("owed")]}, "Identity available",
         "This installation can't open vaults that use stronger encryption",
         "not possible on this installation"),
        ({"notes": [_note("owed", _TEAM)], "own": OwnKeysState.NOT_PUBLISHED},
         "Identity available", "“Platform team” has no recovery key:", "waiting for the service"),
    ],
)
async def test_one_notice_stands_before_the_line(options, state, starts, word) -> None:
    app = _StyledVaultHost(_NewerService(**options))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        line = _line(screen)
        assert line.startswith(starts), line
        assert _state(screen) == state
        assert _FINGERPRINT_PART not in line
        if state == "Keys need attention":
            assert line.endswith(f"Contact support at {CONTACT_URL}."), line
        assert "Identity fingerprint: local-fingerprint" in _facts(screen)
        if word is not None:
            assert f"Stronger encryption keys: {word}" in _facts(screen)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize(("personal", "warned"), [("open", True), ("none", False), ("closed", False)])
async def test_an_exposed_identity_is_not_led_to_a_reset(size, personal, warned) -> None:
    app = _StyledVaultHost(_NewerService(exposed=True, own=OwnKeysState.NOT_PUBLISHED, personal=personal))
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)
        await pilot.pause()
        line = _line(screen)
        assert "the identity has to be reset first." in line
        assert ("A reset makes what is in your personal vault unreadable" in line) is warned, line
        assert "Stronger encryption keys" not in _facts(screen)  # waiting would not help
        assert "Reset identity" not in _next(screen)
        assert not screen.query_one("#vault_reset", Button).has_class("-next-action")
        assert not screen.query_one("#vault_reset", Button).variant == "primary"
        assert not screen.query("#vault_actions .-lead")
        assert screen.query_one("#vault_action_scroll").scroll_offset.y == 0


@pytest.mark.asyncio
async def test_a_reset_that_is_due_stays_the_next_step_for_an_exposed_identity() -> None:
    app = _StyledVaultHost(_NewerService(exposed=True, trust="compromised"))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        assert _next(screen) == "Next: Reset identity"
        assert _state(screen) == "Recovery needed"
        assert screen.query_one("#vault_reset", Button).has_class("-next-action")
        assert "the identity has to be reset first." in _line(screen)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("notes", "offered", "said"),
    [
        ([_note("owed", _TEAM)], "vault_new_recovery_key", "Next: New recovery key"),
        ([_note("listed_unwanted", key=_KEY)], "vault_remove_recovery_key", "Next: Recovery keys"),
    ],
)
async def test_the_next_step_is_named_only_where_its_button_works(notes, offered, said, monkeypatch) -> None:
    for working, expected in (((), ""), ((offered,), said)):
        monkeypatch.setattr(RecoveryKeysPart, "SHOWN", working)
        app = _StyledVaultHost(_NewerService(notes=notes))
        async with app.run_test(size=(160, 50)) as pilot:
            screen = await _loaded(app, pilot)
            assert _next(screen) == expected


@pytest.mark.asyncio
async def test_a_warning_given_once_stands_until_something_newer_is_said_about_the_key() -> None:
    service = _NewerService(notes=[_note("listed_unwanted", key=_KEY)])
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        service.notes = []  # the service gives this warning once
        await _reload(screen, service)
        assert _line(screen).startswith("You said that “Personal” stays without a recovery key")

        service.notes = [_note("half", key=_KEY)]
        await _reload(screen, service)
        assert _line(screen).startswith("Identity fingerprint:")


@pytest.mark.asyncio
async def test_a_removed_key_ends_its_warning() -> None:
    service = _NewerService(notes=[_note("listed_unwanted", key=_KEY)])
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        service.notes = []
        screen.forget_recovery_key_note(_PERSONAL, _KEY)
        await _reload(screen, service)
        assert _line(screen).startswith("Identity fingerprint:")


@pytest.mark.asyncio
async def test_a_reading_that_fails_says_nothing() -> None:
    service = _NewerService()

    async def fails():
        raise RuntimeError("secret detail")

    service.check_own_keys = service.recovery_key_notes = fails
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        assert _line(screen).startswith("Identity fingerprint: local-fingerprint")
        assert "secret detail" not in _line(screen) + _facts(screen)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("members", "starts", "open_grants"),
    [
        ([("Sam Roe", "awaiting_update")],
         "Members loaded. 1 member waits for an update of Servonaut: nobody can be let in now.", False),
        ([("Sam Roe", "awaiting_update"), ("Kim Poe", "awaiting_update")],
         "Members loaded. 2 members wait for an update of Servonaut: nobody can be let in now.", False),
        ([("Sam Roe", "awaiting_update"), ("Kim Poe", "awaiting_grant")],
         "Members loaded. 1 member waits for an update of Servonaut. Roster loaded.", True),
        ([("Sam Roe", "awaiting_grant"), ("Kim Poe", "granted")], "Roster loaded.", True),
    ],
)
async def test_members_who_wait_for_an_update(members, starts, open_grants) -> None:
    service = _NewerService(members=members)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_roster()
        await wait_until(lambda: screen._table_mode == "roster" and not screen._busy_work)
        await wait_until(lambda: "Sam Roe" in _facts(screen))
        assert _line(screen).startswith(starts), _line(screen)
        assert screen.query_one("#vault_grants", Button).disabled is not open_grants
        assert screen.check_action("grants", ()) is open_grants
        if not open_grants:
            screen.query_one("#vault_table", DataTable).focus()
            await pilot.press("g")
            await pilot.pause()
            assert not [call for call in service.calls if call.startswith("process_grants")]
        waits = members[0][1] == "awaiting_update"
        assert ("Sam Roe cannot open this vault until Servonaut is updated" in _facts(screen)) is waits
        assert ("After the update Sam Roe shows as “Waiting for access”" in _facts(screen)) is waits


@pytest.mark.asyncio
async def test_a_reduced_vault_is_shown_as_the_services_fault() -> None:
    app = _StyledVaultHost(_NewerService(reduced=True, refuses="server_fault"))
    app.notify = Mock()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        facts = _facts(screen)
        assert "State: service fault" in facts
        assert "The Servonaut service describes the team vault “Platform team” in a way" in facts
        assert f"contact support at {CONTACT_URL}." in facts.replace("\n", " ")
        for button_id in _KEY_ACTIONS:
            assert screen.query_one(f"#{button_id}", Button).disabled, button_id
        assert screen.check_action("grants", ()) is False
        assert screen.check_action("reveal", ()) is False

        screen.action_roster()
        await wait_until(lambda: app.notify.called and not screen._busy_work)
        sentence, options = app.notify.call_args.args[0], app.notify.call_args.kwargs
        assert sentence == _line(screen)
        assert sentence.startswith("The Servonaut service describes the team vault")
        assert options == {"severity": "error", "markup": False}
        assert screen._table_mode == "vaults"
        assert "Update Servonaut" not in facts + _line(screen) + _state(screen) + _next(screen)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("options", "starts"),
    [
        ({}, "The Servonaut service describes the team vault “Platform team”"),
        ({"exposed": True, "notes": [_note("owed")]}, "The Servonaut service describes the team vault"),
        ({"own": OwnKeysState.ALARM}, "The service holds encryption keys for you"),
        ({"notes": [_note("listed_unwanted", key=_KEY)]}, "You said that “Personal” stays without a recovery key"),
    ],
)
async def test_a_vault_with_a_service_fault_is_named_in_the_status_line(options, starts) -> None:
    app = _StyledVaultHost(_NewerService(reduced=True, **options))
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _loaded(app, pilot)
        assert _line(screen).startswith(starts), _line(screen)
        assert _FINGERPRINT_PART not in _line(screen)
        assert "describes the team vault" in _facts(screen)


@pytest.mark.asyncio
async def test_the_fault_leaves_the_status_line_once_the_row_is_right() -> None:
    service = _NewerService(reduced=True)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        assert "describes the team vault" in _line(screen)
        assert _state(screen) == "Identity available"
        assert _next(screen) == ""
        service.reduced = False
        await _reload(screen, service)
        assert _line(screen) == "Identity fingerprint: local-fingerprint"


@pytest.mark.asyncio
async def test_the_next_step_of_a_load_follows_the_screens_switch(monkeypatch) -> None:
    """A reduced row is no reason to update, whatever the released switch says."""
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", False)
    app = _StyledVaultHost(_NewerService(reduced=True))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        assert "Update Servonaut" not in _line(screen), _line(screen)


@pytest.mark.asyncio
async def test_a_reduced_vault_is_shown_as_an_installation_problem() -> None:
    app = _StyledVaultHost(_NewerService(reduced=True, usable=False))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        facts = _facts(screen)
        assert "service fault" not in facts and "describes the team vault" not in facts
        assert "This installation can't open vaults that use stronger encryption" in facts
        assert "Update Servonaut" not in facts + _line(screen)


@pytest.mark.asyncio
async def test_a_reduced_vault_is_shown_as_needing_an_update() -> None:
    """With the switch off nothing of this is said."""
    app = _StyledVaultHost(_NewerService(on=False, reduced=True, exposed=True, own=OwnKeysState.ALARM))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        facts = _facts(screen)
        assert "State: needs a newer Servonaut" in facts
        assert "Stronger encryption" not in facts and "service fault" not in facts
        assert _line(screen).startswith("Identity fingerprint: local-fingerprint")
        assert _state(screen) == "Identity available"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("code", "starts"),
    [
        ("rolled_back", "The service showed an older state of “Personal”"),
        ("server_fault", "The Servonaut service describes your personal vault"),
        ("format_label", "The Servonaut service describes your personal vault"),
        ("keys_vanished", "The service holds encryption keys for you"),
        ("keys_changed", "The service holds encryption keys for you"),
        ("kem_unavailable", "This installation can't open vaults that use stronger encryption"),
    ],
)
async def test_a_refusal_is_said_in_the_screens_words(code, starts) -> None:
    app = _StyledVaultHost(_NewerService())
    app.notify = Mock()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        assert screen._selected_vault()["vault_id"] != _TEAM
        refusal = VaultStateError("outer")
        # An installation that lacks the library is refused by the step that needs it.
        refusal.__cause__ = (StepRefused if code == "kem_unavailable" else VaultRefused)(code)
        screen._report_vault_failure(lambda reason: reason, refusal)
        assert _line(screen).startswith(starts), _line(screen)
        if code != "kem_unavailable":
            assert f"support at {CONTACT_URL}." in _line(screen)
            assert "report" not in _line(screen).lower()
        assert app.notify.call_args.args[0] == _line(screen)


@pytest.mark.asyncio
async def test_another_failure_keeps_its_own_words() -> None:
    app = _StyledVaultHost(_NewerService())
    app.notify = Mock()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        before = _line(screen)
        screen._report_vault_failure(lambda reason: f"Failed ({reason}).", VaultRefused("signature"))
        assert _line(screen) == before
        assert app.notify.call_args.args[0].startswith("Failed (")


@pytest.mark.asyncio
@pytest.mark.parametrize("exposed", [True, False])
async def test_the_reset_dialog_says_what_a_reset_gives_an_exposed_identity(exposed) -> None:
    app = _StyledVaultHost(_NewerService(exposed=exposed))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_reset()
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen) and isinstance(app.focused, Input))
        shown = " ".join(str(widget.render()) for widget in app.screen.query(Static))
        assert ("Afterwards your identity can be used with stronger encryption." in shown) is exposed
        await pilot.press("escape")
        await wait_until(lambda: app.screen is screen)


@pytest.mark.asyncio
async def test_demo_mode_hides_the_fingerprint_that_moved_to_the_facts() -> None:
    app = _StyledVaultHost(_NewerService(exposed=True))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        app.demo_mode = True
        screen.refresh_after_demo_toggle()
        await wait_until(lambda: "Identity fingerprint: (hidden)" in _facts(screen))
        assert "local-fingerprint" not in _facts(screen) + _line(screen)
