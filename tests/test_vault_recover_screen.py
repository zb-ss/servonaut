"""The Vault screen's recovery with a printed key, and who gets a new vault key for the first time."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest
from textual.widgets import Button, Input, Static

from servonaut.screens.vault import VaultSecretPromptModal
from servonaut.screens.vault_first_recipients import NamingConfirmScreen
from servonaut.screens.vault_recover import VaultRecoveryGiverScreen, VaultRecoveryNoticeModal
from servonaut.screens.vault_recovery_keys import RemoveRecoveryKeyScreen
from servonaut.services.vault import recovery_use
from servonaut.services.vault.crypto_v2 import format_vault_recovery_key
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.key_change_questions import about_giver
from servonaut.services.vault.recovery_trust import GiverFacts
from servonaut.services.vault.recovery_use import Recovered
from servonaut.services.vault.team_vault_client import VaultRecoveryUnknown
from tests._async_bounds import wait_until
from tests.test_vault_newer_status import _NewerService, _line, _loaded, _next
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _TEAM

pytestmark = pytest.mark.usefixtures("navigation_open")

_PRINTED = format_vault_recovery_key(bytes(range(32)))
_NUMBER = " ".join(f"{index:05d}" for index in range(12))
_OLDER = " ".join(f"{index + 40:05d}" for index in range(12))
_NOTICE = [
    "Another owner or admin can let you back in: ask them to approve your vault identity.",
    "The vault key is changed right after the recovery.",
]


def _facts_of(**more: Any) -> GiverFacts:
    given = {
        "identity_id": "giver-1", "user_id": 7, "fingerprint": b"\x01" * 32, "keys_fingerprint": None,
        "safety_number": _NUMBER, "name": "Sam Roe", "role": "admin", "whose": "owner_or_admin",
        "known_before": False, "reported": False, "tag": "none", "registered_the_key": False,
        "nothing_known": False, "identity": None, **more,
    }
    return GiverFacts(**given)


def _people(count: int) -> list[dict[str, Any]]:
    return [
        {"user_id": 100 + index, "name": f"Person {index}", "safety_number": _NUMBER,
         "first_seen": "2026-12-20", "new_since": "2026-12-20" if index == 0 else None}
        for index in range(count)
    ]


class _RecoverService(_NewerService):
    """A team vault its owner can only reach with the printed key, and each answer a recovery can give."""

    def __init__(
        self, *, role: str = "owner", access: str | None = "escrow", grant: bool = False, waiting: bool = False,
        notice: Any = None, answer: Any = None, giver: GiverFacts | None = None, people: Any = (),
        **options: Any,
    ) -> None:
        super().__init__(**options)
        self.role, self.access, self.grant, self.waiting = role, access, grant, waiting
        self.notice = _NOTICE if notice is None else notice
        self.answer = answer
        self.giver = giver
        self.people = people
        self.said_yes: Any = None
        self.sent: list[tuple[str, Any]] = []
        self.keys: list[dict[str, Any]] = []

    async def list_vaults(self):
        rows = await super().list_vaults()
        team = {**rows[1], "my_role": self.role, "my_grant": {"version": 1} if self.grant else None}
        if self.access:
            team["access_recovery"] = {"state": self.access, "escrow_ids": ["e0000000-0000-4000-8000-000000000001"]}  # leak-guard:allow, an invented id
        return [team, rows[0]]

    def recovery_waiting(self, vault_id: str) -> bool:
        return self.waiting

    async def recovery_notice(self, vault_id):
        self.sent.append(("notice", vault_id))
        if isinstance(self.notice, Exception):
            raise self.notice
        return list(self.notice)

    async def recover_escrow(self, *, vault_id, escrow_key, ask):
        self.sent.append(("recover", escrow_key))
        if self.giver is not None:
            self.said_yes = await ask(about_giver(self.giver, "Platform", others_can_help=False))
            if self.said_yes is not True:
                raise VaultUserError("Nothing was recovered and nothing was changed.")
        if isinstance(self.answer, Exception):
            raise self.answer
        self.access, self.grant = None, True
        return self.answer if self.answer is not None else _changed(vault_id)

    async def first_recipients(self, *, vault_id):
        self.sent.append(("first", vault_id))
        if isinstance(self.people, Exception):
            raise self.people
        return self.people

    async def rotate(self, *, vault_id, ask, recovery_key):
        self.sent.append(("rotate", vault_id))
        return {"current_version": 2, "vault": {"name": "Platform", "kind": "team"}}

    async def list_recovery_keys(self, *, vault_id):
        return {"vault_id": vault_id, "recovery_keys": list(self.keys), "may_remove": True}


def _changed(vault_id: str, **more: Any) -> Recovered:
    return Recovered(
        vault_id=vault_id, recovered=True, vault_key_changed=True,
        rotation={"current_version": 2, "grants_created": 1, "vault": {"name": "Platform", "kind": "team"}}, **more)


def _unchanged(vault_id: str) -> Recovered:
    return Recovered(
        vault_id=vault_id, recovered=True, vault_key_changed=False, reason="the service did not answer",
        next=f"servonaut vault rotate --vault {vault_id}")


def _plain(widget: Any) -> str:
    return widget.render().plain


def _offered(screen) -> bool:
    return screen.query_one("#vault_recover_vault", Button).display


async def _on_top(app, pilot, kind):
    await wait_until(lambda: isinstance(app.screen, kind) and app.screen.is_mounted)
    await pilot.pause()
    return app.screen


async def _done(screen) -> None:
    await wait_until(lambda: screen.app.screen is screen and not screen._busy_work)


async def _to_prompt(app, pilot, screen) -> None:
    screen.action_recover_vault()
    notice = await _on_top(app, pilot, VaultRecoveryNoticeModal)
    notice.query_one("#vault_notice_continue", Button).press()
    await _on_top(app, pilot, VaultSecretPromptModal)


async def _type_key(app, pilot) -> None:
    app.screen.query_one("#vault_secret_input", Input).value = _PRINTED
    await pilot.press("enter")


async def _read_to_end(app, pilot, button: str) -> None:
    for _ in range(80):
        if not app.screen.query_one(button, Button).disabled:
            return
        await pilot.press("down")
        await pilot.pause()


# Whom it is offered ------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(("options", "offered"), [
    ({"access": "escrow"}, True),
    ({"access": "another_admin"}, True),
    ({"access": "held_by_member"}, True),
    ({"access": None, "grant": True, "waiting": True}, True),
    ({"access": None, "grant": True}, False),
    ({"access": "locked_out"}, False),
    ({"role": "admin", "access": "escrow"}, False),
    ({"access": "escrow", "on": False}, False),
])
async def test_recovering_is_offered_to_the_owner_where_the_paper_leads_on(options, offered) -> None:
    app = _StyledVaultHost(_RecoverService(**options))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await pilot.pause(0.2)
        assert _offered(screen) is offered


# The way to the key --------------------------------------------------------


@pytest.mark.asyncio
async def test_the_notice_comes_first_and_cancel_sends_nothing_further() -> None:
    service = _RecoverService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_recover_vault()
        notice = await _on_top(app, pilot, VaultRecoveryNoticeModal)
        assert "Recover “Platform" in _plain(notice.query_one("#vault_notice_heading", Static))
        assert all(line in _plain(notice.query_one("#vault_notice_lines", Static)) for line in _NOTICE)
        assert app.focused.id == "vault_notice_cancel"
        await pilot.press("enter")
        await _done(screen)
        assert service.sent == [("notice", _TEAM)]


@pytest.mark.asyncio
async def test_a_notice_that_refuses_says_why_and_asks_for_no_key() -> None:
    service = _RecoverService(notice=VaultUserError("This vault has no recovery key."))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_recover_vault()
        await wait_until(lambda: _line(screen) == "This vault has no recovery key.")
        assert app.screen is screen


@pytest.mark.asyncio
async def test_a_vault_with_nothing_to_say_asks_for_the_key_at_once() -> None:
    service = _RecoverService(notice=[], answer={"name": "Platform"})
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_recover_vault()
        await _on_top(app, pilot, VaultSecretPromptModal)
        await _type_key(app, pilot)
        await wait_until(lambda: _line(screen).startswith("You have access to “Platform"))
        assert ("recover", _PRINTED) in service.sent


@pytest.mark.asyncio
async def test_no_key_typed_means_no_recovery() -> None:
    service = _RecoverService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        await _to_prompt(app, pilot, screen)
        await pilot.press("escape")
        await _done(screen)
        assert [name for name, _ in service.sent] == ["notice"]


# What is said afterwards ---------------------------------------------------


async def _recovered(app, pilot, screen, starts: str) -> str:
    await _to_prompt(app, pilot, screen)
    await _type_key(app, pilot)
    await wait_until(lambda: _line(screen).startswith(starts) and not screen._busy_work)
    await pilot.pause(0.2)
    return _line(screen)


@pytest.mark.asyncio
async def test_a_recovery_says_that_the_key_was_changed_and_the_list_is_read_again() -> None:
    service = _RecoverService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        said = await _recovered(app, pilot, screen, "Recovered.")
        assert "The key of “Platform” was replaced (now version 2)." in said
        assert not _offered(screen)


@pytest.mark.asyncio
async def test_a_key_that_was_not_changed_keeps_its_reason_and_names_the_next_step() -> None:
    service = _RecoverService(answer=_unchanged(_TEAM))
    app = _StyledVaultHost(service)
    notes: list[tuple[str, str]] = []
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        app.notify = lambda message, **kwargs: notes.append((str(message), kwargs.get("severity", "")))
        said = await _recovered(app, pilot, screen, "Recovered, but changing the vault key did not finish.")
        assert "the service did not answer" in said and said.endswith("Choose Change vault key.")
        assert _next(screen) == "Next: Change vault key"
        assert [severity for _, severity in notes] == ["error"]


@pytest.mark.asyncio
async def test_a_newer_key_of_unknown_origin_is_looked_at_before_anything_else() -> None:
    answer = _unchanged(_TEAM)
    answer.update(vault_key_changed=None, reason=recovery_use._NEWER_KEY_SHOWN.format(vault=_TEAM))
    del answer["next"]
    app = _StyledVaultHost(_RecoverService(answer=answer))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        said = await _recovered(app, pilot, screen, "Recovered, but changing the vault key did not finish.")
        assert "Only if it still doesn't open, choose Recover this vault again." in said
        assert _next(screen) == "Next: Refresh"


@pytest.mark.asyncio
async def test_a_key_change_nobody_knows_the_outcome_of_is_left_open() -> None:
    answer = _unchanged(_TEAM)
    answer.update(vault_key_changed=None, reason="It is not known yet whether it went through.")
    del answer["next"]
    app = _StyledVaultHost(_RecoverService(answer=answer))
    notices: list[str] = []
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        app.notify = lambda message, **_kwargs: notices.append(str(message))
        said = await _recovered(app, pilot, screen, "Recovered, but changing the vault key did not finish.")
        assert said.endswith("It is not known yet whether it went through.")
        assert _next(screen) == "Next: Refresh"
        assert notices and not [notice for notice in notices if "not changed" in notice]


@pytest.mark.asyncio
async def test_removed_recovery_keys_lead_to_a_new_one() -> None:
    service = _RecoverService(answer=_changed(
        _TEAM, recovery_keys_removed=["e-2"], notes=["The other recovery key was removed."]))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        said = await _recovered(app, pilot, screen, "The other recovery key was removed.")
        assert "Recovered." in said
        assert screen._table_mode == "recovery_keys"
        assert _next(screen) == "Next: New recovery key"


@pytest.mark.asyncio
@pytest.mark.parametrize(("failure", "said"), [
    (VaultUserError("Nothing was recovered and nothing was changed."),
     "Nothing was recovered and nothing was changed."),
    (OSError("boom"), "The recovery did not finish ("),
])
async def test_a_recovery_that_stops_says_why(failure, said) -> None:
    service = _RecoverService(answer=failure)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        assert (await _recovered(app, pilot, screen, said)).startswith(said)


@pytest.mark.asyncio
async def test_a_lost_answer_is_said_and_recovering_stays_on_offer() -> None:
    said = ("No answer came to the recovery, so it is not known whether it went through. "
            "Run it again with the same recovery key: it goes on from there.")
    service = _RecoverService(answer=VaultRecoveryUnknown(said))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        def went_through() -> None:  # the list read afterwards shows the grant, the note still waits
            service.access, service.grant, service.waiting = None, True, True

        recover = service.recover_escrow

        async def lost(**kwargs):
            went_through()
            return await recover(**kwargs)

        service.recover_escrow = lost
        assert await _recovered(app, pilot, screen, "No answer came") == said
        assert _offered(screen)


_RUN_ROTATE = f"Run `servonaut vault rotate --vault {_TEAM}`."


@pytest.mark.asyncio
@pytest.mark.parametrize(("starts", "answer"), [
    ("Nothing was recovered.", VaultUserError(f"Nothing was recovered. {_RUN_ROTATE}")),
    ("One key was left out.", _changed(_TEAM, notes=[f"One key was left out. {_RUN_ROTATE}"])),
    ("Recovered, but", Recovered(
        vault_id=_TEAM, recovered=True, vault_key_changed=False, reason=f"It changed meanwhile. {_RUN_ROTATE}")),
], ids=["stopped", "note", "reason"])
async def test_what_the_service_says_names_the_button_and_not_the_command(starts, answer) -> None:
    service = _RecoverService(notice=[f"Not finished yet. {_RUN_ROTATE}"], answer=answer)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_recover_vault()
        notice = await _on_top(app, pilot, VaultRecoveryNoticeModal)
        assert "Not finished yet. Choose Change vault key." in _plain(notice.query_one("#vault_notice_lines", Static))
        await pilot.press("escape")
        await _done(screen)

        said = await _recovered(app, pilot, screen, starts)
        assert "Choose Change vault key." in said and "servonaut vault rotate" not in said


@pytest.mark.asyncio
async def test_the_question_about_the_giver_names_the_button_too() -> None:
    service = _RecoverService(giver=_facts_of())
    ask_first = service.recover_escrow

    async def with_a_command(*, vault_id, escrow_key, ask):
        async def longer(question):
            return await ask(replace(question, lines=(*question.lines, _RUN_ROTATE)))

        return await ask_first(vault_id=vault_id, escrow_key=escrow_key, ask=longer)

    service.recover_escrow = with_a_command
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        dialog = await _to_giver(app, pilot, screen)
        assert _plain(dialog.query_one("#vrg_after", Static)).endswith("Choose Change vault key.")
        await pilot.press("escape")


# Who gave the key ------------------------------------------------------------


async def _to_giver(app, pilot, screen) -> Any:
    await _to_prompt(app, pilot, screen)
    await _type_key(app, pilot)
    dialog = await _on_top(app, pilot, VaultRecoveryGiverScreen)
    await pilot.pause(0.2)
    return dialog


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_the_giver_is_shown_and_not_now_is_the_answer_at_hand(size) -> None:
    service = _RecoverService(giver=_facts_of())
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)
        dialog = await _to_giver(app, pilot, screen)
        assert app.focused.id == "vrg_later"
        assert "Recover “Platform" in _plain(dialog.query_one("#vrg_heading", Static))
        number = _plain(dialog.query_one("#vrg_number", Static))
        assert number == ("Safety number:\n00000 00001 00002 00003 00004 00005\n"
                          "00006 00007 00008 00009 00010 00011")
        assert "Sam Roe" in _plain(dialog.query_one("#vrg_before", Static))
        assert "approves nobody" in _plain(dialog.query_one("#vrg_after", Static))
        await pilot.press("enter")
        await wait_until(lambda: service.said_yes is not None)
        assert service.said_yes is False


@pytest.mark.asyncio
async def test_a_yes_opens_only_after_everything_was_on_screen_and_has_no_key() -> None:
    service = _RecoverService(giver=_facts_of(reported=True, older_number=_OLDER))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _loaded(app, pilot)
        dialog = await _to_giver(app, pilot, screen)
        go_on = dialog.query_one("#vrg_go_on", Button)
        assert go_on.disabled
        assert _plain(dialog.query_one("#vrg_hint", Static)) == "Read to the end before you continue."
        before = dialog.query_one("#vrg_before", Static).render()
        warned = [before.plain[span.start:span.end] for span in before.spans if str(span.style) == "$warning"]
        assert len(warned) == 1 and warned[0].startswith("That identity was reported as lost or stolen.")
        await _read_to_end(app, pilot, "#vrg_go_on")
        assert not go_on.disabled
        for key in ("y", "g"):  # no key is a yes
            await pilot.press(key)
        await pilot.pause()
        assert service.said_yes is None and app.focused.id == "vrg_later"
        go_on.press()
        await wait_until(lambda: service.said_yes is not None)
        assert service.said_yes is True


def _everything(dialog: Any) -> str:
    return " ".join(_plain(node) for node in dialog.query(Static))


@pytest.mark.asyncio
async def test_an_older_number_has_its_own_lines() -> None:
    service = _RecoverService(giver=_facts_of(older_number=_OLDER))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        dialog = await _to_giver(app, pilot, screen)
        number = _plain(dialog.query_one("#vrg_number", Static))
        assert "\nOlder Servonaut apps show:\n00040 00041" in number
        said = _everything(dialog)
        assert said.count("Older Servonaut apps show:") == 1 and said.count("00040 00041") == 1
        assert "it shows the second one" in said
        await pilot.press("escape")


@pytest.mark.asyncio
@pytest.mark.parametrize(("nothing", "warned"), [(True, True), (False, False)])
async def test_with_nothing_to_compare_the_first_words_are_a_warning(nothing, warned) -> None:
    service = _RecoverService(giver=_facts_of(nothing_known=nothing))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        dialog = await _to_giver(app, pilot, screen)
        spans = dialog.query_one("#vrg_first", Static).render().spans
        assert [str(span.style) for span in spans] == (["$warning"] if warned else [])
        await pilot.press("escape")


@pytest.mark.asyncio
async def test_demo_mode_hides_the_giver_s_numbers() -> None:
    service = _RecoverService(giver=_facts_of(older_number=_OLDER))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        dialog = await _to_giver(app, pilot, screen)
        app.demo_mode = True
        dialog.refresh_after_demo_toggle()
        await pilot.pause()
        number = _plain(dialog.query_one("#vrg_number", Static))
        assert number == "Safety number:\n(hidden)\nOlder Servonaut apps show:\n(hidden)"
        assert "00040" not in _everything(dialog) and "00001" not in _everything(dialog)
        await pilot.press("escape")


@pytest.mark.asyncio
async def test_the_sidebar_waits_for_the_answer() -> None:
    service = _RecoverService(giver=_facts_of())
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        dialog = await _to_giver(app, pilot, screen)
        assert dialog.navigation_hold_reason() == "Answer the question first, or choose Not now."
        await pilot.press("escape")


# For the first time ----------------------------------------------------------


async def _to_rotate(app, pilot, screen) -> Any:
    screen.action_rotate()
    dialog = await _on_top(app, pilot, NamingConfirmScreen)
    await pilot.pause(0.2)
    return dialog


def _named(dialog) -> str:
    rows = dialog.query("#first_recipients")
    return _plain(rows.first(Static)) if rows else ""


@pytest.mark.asyncio
async def test_a_key_change_names_eight_and_counts_the_rest() -> None:
    service = _RecoverService(access=None, grant=True, people=_people(10))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _loaded(app, pilot)
        dialog = await _to_rotate(app, pilot, screen)
        named = _named(dialog)
        assert named.startswith("These people get this vault's key from this computer for the first time:")
        assert "Person 0 (user 100) · new on this computer since 20 Dec 2026\n00000 00001" in named
        assert "Person 7 (user 107)" in named and "Person 8" not in named
        assert "and 2 more" in named
        assert named.endswith("Compare a safety number with the person if you don't expect them here.")
        dialog.query_one("#confirm_input", Input).value = dialog._confirm_text
        await pilot.pause()
        confirm = dialog.query_one("#btn_confirm", Button)
        assert confirm.disabled, "typed, but the list has not been read"
        await _read_to_end(app, pilot, "#btn_confirm")
        assert not confirm.disabled
        confirm.press()
        await wait_until(lambda: ("rotate", _TEAM) in service.sent)


@pytest.mark.asyncio
@pytest.mark.parametrize("people", [[], OSError("no")], ids=["nobody", "unread"])
async def test_with_nobody_to_name_the_confirmation_is_the_plain_one(people) -> None:
    service = _RecoverService(access=None, grant=True, people=people)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        dialog = await _to_rotate(app, pilot, screen)
        assert _named(dialog) == "" and not dialog.query("#first_recipients_hint")
        dialog.query_one("#confirm_input", Input).value = dialog._confirm_text
        await pilot.pause()
        assert not dialog.query_one("#btn_confirm", Button).disabled


@pytest.mark.asyncio
async def test_with_the_format_off_nobody_is_looked_up() -> None:
    service = _RecoverService(access=None, grant=True, people=_people(2), on=False)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_rotate()
        await wait_until(lambda: app.screen is not screen)
        assert not [name for name, _ in service.sent if name == "first"]


@pytest.mark.asyncio
async def test_removing_a_recovery_key_names_them_too() -> None:
    service = _RecoverService(access=None, grant=True, people=_people(1))
    service.keys = [{
        "id": "e1111111", "escrow_id": "e1111111-1111-4111-8111-111111111111", "label": "Office safe",  # leak-guard:allow, an invented id
        "added": "2026-03-04T10:00:00Z", "opens_current_vault_key": True, "state": "listed",
        "state_code": "listed", "day": "",
    }]

    async def remove_recovery_key(*, vault_id, key, confirm):
        await confirm("Office safe", key[:8], False)
        return None

    service.remove_recovery_key = remove_recovery_key
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_recovery_keys()
        await wait_until(lambda: screen._table_mode == "recovery_keys" and not screen._busy_work)
        await pilot.pause()
        screen.action_remove_recovery_key()
        dialog = await _on_top(app, pilot, RemoveRecoveryKeyScreen)
        await pilot.pause(0.2)
        assert "Person 0 (user 100)" in _named(dialog)
        dialog.query_one("#btn_cancel", Button).press()
        await _done(screen)


async def _to_exposed_rotation(app, pilot, service, *, due: bool) -> Any:
    screen = await _loaded(app, pilot)
    screen._selected_vault_id = _TEAM
    for row in screen._vaults:
        row["rotation"] = {"required": due}
    screen._selected_exposure = lambda: {"item_id": "i-1", "item_type": "ssh_key"}
    screen.action_rotate_exposure()
    await wait_until(lambda: app.screen is not screen)
    await pilot.pause()
    app.screen.dismiss({"team": "crew", "servers": "a"})
    dialog = await _on_top(app, pilot, NamingConfirmScreen)
    await pilot.pause(0.2)
    return dialog


@pytest.mark.asyncio
@pytest.mark.parametrize("due", [True, False])
async def test_an_exposed_ssh_key_names_them_only_when_the_vault_key_is_due(due) -> None:
    service = _RecoverService(access=None, grant=True, people=_people(1))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        dialog = await _to_exposed_rotation(app, pilot, service, due=due)
        assert bool(_named(dialog)) is due
        assert (("first", _TEAM) in service.sent) is due


@pytest.mark.asyncio
async def test_demo_mode_hides_the_numbers_of_those_named() -> None:
    service = _RecoverService(access=None, grant=True, people=_people(1))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        dialog = await _to_rotate(app, pilot, screen)
        app.demo_mode = True
        dialog.refresh_after_demo_toggle()
        await pilot.pause()
        named = _named(dialog)
        assert "(hidden)" in named and "00000" not in named
