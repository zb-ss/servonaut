"""The line about who is no longer listed, on the Vault screen and in ``vault rotate --json``."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from textual.widgets import DataTable, Static

from servonaut.app import ServonautApp
from servonaut.cli import vault
from servonaut.screens.vault import _hide_device_name, scrub_for_demo
from servonaut.services.redaction_service import RedactionService
from servonaut.services.vault import key_holders, recovery_setup, removed_keys, rotation2
from servonaut.services.vault.removed_keys import quoted_label
from servonaut.services.vault.command_service import _after_key_change
from servonaut.services.vault.display import grant_summary, rotation_summary
from servonaut.services.vault.errors import VaultUserError
from tests._async_bounds import wait_until
from tests.test_cli_vault import VAULT_ID, _parser
from tests.test_vault_demo_mode import _Host
from tests.test_vault_role_actions import _SIZES, _open, _vault
from tests.test_vault_screen import _OnboardingService

_GONE = [{"user_id": 7, "display_name": "Ingrid Falkenberg", "email": "ingrid@example.com"}]
_RESULT = {"current_version": 2, "vault": {"name": "Ops", "kind": "team"}, "no_longer_listed": _GONE}


@pytest.mark.asyncio
@pytest.mark.usefixtures("navigation_open")
@pytest.mark.parametrize("demo", [False, True], ids=["as it is", "demo mode"])
@pytest.mark.parametrize("size", _SIZES)
async def test_the_screen_names_them_and_demo_mode_hides_the_name(size, demo: bool) -> None:
    service = _OnboardingService(vaults=[_vault("owner")])
    service.rotate = AsyncMock(return_value=dict(_RESULT))
    app = _Host(service, demo=demo)

    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)

        await screen._rotate("v-team-owner")

        status = screen.query_one("#vault_status", Static)
        await wait_until(lambda: "is no longer listed" in str(status.render()))
        said = str(status.render())
        assert ("Ingrid Falkenberg" in said) is not demo and ("ingrid@example.com" in said) is not demo


def test_the_json_of_a_key_change_has_the_field(capsys) -> None:
    service = SimpleNamespace(rotate=AsyncMock(return_value=dict(_RESULT)),
                              first_recipients=AsyncMock(return_value=[]))
    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "--json", "rotate", "--vault", VAULT_ID, "--yes"]))
    finally:
        vault.set_vault_service_factory(None)

    assert code == 0
    assert json.loads(capsys.readouterr().out)["no_longer_listed"] == _GONE


def test_demo_mode_hides_them_in_a_failure_said_after_the_key_change() -> None:
    state = SimpleNamespace(load=lambda: {key_holders.SECTION: {"v1": {
        "version": 1, "people": {"3": {"name": "Zelda Quill", "email": "zelda.quill@example.org"}}}}})
    rows = key_holders.no_longer_listed(state, {"vault_id": "v1", "current_version": 1, "roster": []}, 1)
    with pytest.raises(VaultUserError) as raised, _after_key_change({"no_longer_listed": rows}):
        raise VaultUserError("the server could not be reached")
    assert "Zelda Quill" in str(raised.value)  # real outside demo mode
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())

    shown = scrub_for_demo(app, str(raised.value))

    assert "no longer listed" in shown
    assert "Zelda" not in shown and "zelda.quill" not in shown


def test_demo_mode_hides_the_vault_and_the_person_in_the_toast_of_an_automatic_run() -> None:
    host = SimpleNamespace(notify=MagicMock(), demo_mode=True, redaction_service=RedactionService())
    run = {"vault": {"kind": "team", "name": "Quillworks Production"}, "granted_members": [],
           "no_longer_listed": [{"user_id": 3, "display_name": "Zelda Quill", "email": "zelda.quill@example.org"}]}

    ServonautApp._announce_vault_grants(host, [run])

    shown = host.notify.call_args.args[0]
    assert "no longer listed" in shown
    assert "Quillworks" not in shown and "Zelda" not in shown and "zelda.quill" not in shown


# Each of these can't be picked out of a finished sentence: too short, all digits, an unusual or cut address.
_HARD_PEOPLE = [("Qx", ""), ("4711", ""), ("张伟", ""), ("Zelda Quill", "zelda@corp"),
                ("", "zelda@localhost"), ("Zelda Quill", "q" * 90 + "@example.org")]
_HARD_VAULTS = [{"name": "QZ"}, {"name": "42"}, {"name": "Q" * 90 + " tail"}, {"team_name": "Zz"}]


@pytest.mark.parametrize("person", _HARD_PEOPLE, ids=["short", "digits", "two signs", "no dot", "address only", "cut"])
@pytest.mark.parametrize("named", _HARD_VAULTS, ids=["short vault", "number vault", "long vault", "team"])
def test_demo_mode_leaves_nothing_of_a_hard_name_address_or_vault(person, named) -> None:
    host = SimpleNamespace(notify=MagicMock(), demo_mode=True, redaction_service=RedactionService())
    name, email = person
    row = {"user_id": 3, "display_name": name, "email": email}
    run = {"vault": {"kind": "team", **named}, "granted_members": [], "no_longer_listed": [row]}

    ServonautApp._announce_vault_grants(host, [run])
    said = [host.notify.call_args.args[0],
            scrub_for_demo(host, rotation_summary({"current_version": 2, "no_longer_listed": [row]})),
            scrub_for_demo(host, grant_summary([run, {"vault": {"kind": "team", "name": "Other vault"}}]))]

    real = [value for value in (name, email, *named.values()) if value]
    for shown in said:
        assert "no longer listed" in shown
        for value in real:
            assert value[:12] not in shown, shown


@pytest.mark.parametrize("person", _HARD_PEOPLE, ids=["short", "digits", "two signs", "no dot", "address only", "cut"])
@pytest.mark.parametrize("named", _HARD_VAULTS, ids=["short vault", "number vault", "long vault", "team"])
def test_demo_mode_leaves_nothing_of_a_hard_name_in_the_access_notice(person, named) -> None:
    name, email = person
    row = {"user_id": 3, "display_name": name, "email": email}
    other = {"user_id": 4, "display_name": "Quillworks Zed", "email": "zed@example.org"}

    shown = _access_notices([row], [row, other], [other, row], vault=named)

    assert [" now has access to " in line for line in shown] == [True, False, False]
    assert all(" and " in line and " now have access to " in line for line in shown[1:])
    for value in filter(None, (name, email, other["display_name"], other["email"], *named.values())):
        assert all(value[:12] not in line for line in shown), shown


def _access_notices(*groups: list[dict], vault: dict) -> list[str]:
    """What one app in demo mode says when these groups of people get access, one after the other."""
    host = SimpleNamespace(notify=MagicMock(), demo_mode=True, redaction_service=RedactionService())
    for members in groups:
        ServonautApp._announce_vault_grants(host, [{"vault": {"kind": "team", **vault}, "granted_members": members}])
    return [call.args[0] for call in host.notify.call_args_list]


@pytest.mark.parametrize("earlier", ["Alex and Kim", "Alex, Lee and Kim", "Kim", "Kim Lee"])
@pytest.mark.parametrize("now", [["Alex Kim"], ["Lee", "Alex", "Kim"], ["Alex", "Kim Lee"], ["Kim", "Alex Kim", "Lee"]],
                         ids=lambda names: "+".join(names))
def test_a_notice_is_not_mixed_up_with_an_earlier_one_of_similar_names(earlier: str, now: list[str]) -> None:
    first, second = _access_notices(
        [{"user_id": 1, "display_name": earlier}],
        [{"user_id": 2 + at, "display_name": name} for at, name in enumerate(now)], vault={"name": "Other vault"})

    for line in (first, second):
        assert not {"Alex", "Kim", "Lee"} & set(line.replace(",", " ").split()), line
    assert second.count(", ") + second.count(" and ") == len(now) - 1


# A name is exchanged as a whole: scrubbing it as text would keep the words beside an address or a link.
_NAMES_WITH_MORE_IN_THEM = ["quill@example.org (Zelda Quill)", "https://example.org/z Zelda Quill", "Personal", "Vault"]


@pytest.mark.parametrize("name", _NAMES_WITH_MORE_IN_THEM, ids=["address", "link", "app word", "vault word"])
def test_demo_mode_exchanges_the_whole_name(name: str) -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    row = {"user_id": 3, "display_name": name, "email": ""}
    run = {"vault": {"kind": "team", "name": name}, "no_longer_listed": [row]}

    toast = scrub_for_demo(app, grant_summary([run, {"vault": {"kind": "team", "name": "Other"}}]))
    line = scrub_for_demo(app, rotation_summary({"current_version": 2, "no_longer_listed": [row]}))

    for shown in (toast, line):
        assert "Zelda" not in shown
    assert f"key: {name}." not in line and f'the vault "{name}"' not in toast


def test_demo_mode_exchanges_the_names_before_the_computer_name_is_taken_out() -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    row = {"user_id": 3, "display_name": "Zelda Quill thinkbox", "email": ""}
    said = rotation_summary({"current_version": 2, "no_longer_listed": [row]})

    shown = scrub_for_demo(app, _hide_device_name(app, said, "thinkbox"))

    assert "Zelda" not in shown


# Everything a key change says of people, about somebody who has left the list by now: no screen saw them.
_LEFT = {"user_id": 3, "name": "Zelda Quill <zelda@corp>"}
_SAID_OF_PEOPLE = {
    "no longer listed": {"no_longer_listed": [{"user_id": 3, "display_name": "Zelda Quill", "email": "zelda@corp"}]},
    "no key": {"skipped": [{**_LEFT, "reason": "not_eligible"}]},
    "app too old": {"skipped": [{"user_id": 3, "name": "Zelda Quill", "reason": "client_update_required"}]},
    "first time": {"first_recipients": [{"user_id": 3, "name": "Zelda Quill"}]},
    "short name": {"skipped": [{"user_id": 3, "name": "Qx", "reason": "not_eligible"}]},
    # Recovery keys are recipients of the vault key too, and somebody chose their labels.
    "recovery key": {"reported_recovery_keys": [{"label": "Zelda paper", "remove_command": "servonaut x"}]},
    "recovery keys": {"reported_recovery_keys": [
        {"label": f"Zelda {number}", "check_command": "servonaut x"} for number in range(5)]},
    "recovery key gone": {"reported_recovery_keys": [{"label": "Qx", "change_command": "servonaut x"}]},
}


@pytest.mark.asyncio
@pytest.mark.usefixtures("navigation_open")
@pytest.mark.parametrize("how", ["the run stops", "a host fails"])
@pytest.mark.parametrize("said_of", _SAID_OF_PEOPLE)
async def test_demo_mode_hides_everybody_in_the_notice_of_a_failed_ssh_key_rotation(said_of, how) -> None:
    key_change = _SAID_OF_PEOPLE[said_of]

    async def fail(**_kwargs):
        if how == "a host fails":
            return {"rotated": False, "vault_key_rotated": True, "item_written": False, "hosts": [],
                    "error": "the server could not be reached",
                    "members_skipped": key_change.get("skipped"), **{
                        key: value for key, value in key_change.items() if key != "skipped"}}
        with _after_key_change(key_change):
            raise VaultUserError("the server could not be reached")

    service = _OnboardingService(vaults=[_vault("admin")])
    service.rotate_ssh_key = fail
    app = _Host(service, demo=True)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        app.notify = MagicMock()

        await screen._rotate_exposure({"item_id": "item"}, {"team": "ops", "servers": "web-1"})

        said = [app.notify.call_args.args[0]]
        if how == "a host fails":
            status = screen.query_one("#vault_status", Static)
            said.append(str(status.render()))
            # Whatever is put before it later, and after switching demo mode off and on again.
            screen._status(f"One more thing. {screen._status_raw}")
            said.append(str(status.render()))
        for shown in said:
            assert "Demo mode hides the details." in shown
            assert "Zelda" not in shown and "zelda@" not in shown and "Qx" not in shown, shown
            assert "server could not be reached" not in shown, shown


@pytest.mark.asyncio
@pytest.mark.usefixtures("navigation_open")
@pytest.mark.parametrize("rotated", [True, False], ids=["rotated", "not finished"])
async def test_demo_mode_switched_on_later_hides_the_outcome_of_an_ssh_key_rotation(rotated: bool) -> None:
    label = "Zelda paper"

    async def outcome(**_kwargs):
        return {"rotated": rotated, "vault_key_rotated": True, "item_written": rotated, "hosts": [],
                "reported_recovery_keys": [{"label": label, "remove_command": "servonaut x"}]}

    service = _OnboardingService(vaults=[_vault("admin")])
    service.rotate_ssh_key = outcome
    app = _Host(service, demo=False)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _open(app, pilot)
        await screen._rotate_exposure({"item_id": "item"}, {"team": "ops", "servers": "web-1"})
        status = screen.query_one("#vault_status", Static)
        assert label in str(status.render())  # real outside demo mode

        app.demo_mode, app.redaction_service = True, RedactionService()
        screen.refresh_after_demo_toggle()

        assert "Demo mode hides the details." in str(status.render()) and label not in str(status.render())


def test_demo_mode_hides_the_label_of_a_recovery_key_in_the_notes_of_a_key_change() -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    record = {"escrow_id": "11111111-2222-4333-8444-555555555555", "label": "Zelda paper"}  # leak-guard:allow
    notes = [
        recovery_setup.kept_sentence(SimpleNamespace(records=lambda: [record]), record["escrow_id"]),
        rotation2.other_keys_removed_note(quoted_label("Zelda paper"), "vault"),
        removed_keys.describe(record),
    ]
    assert all("Zelda" in note for note in notes)  # real outside demo mode

    shown = scrub_for_demo(app, rotation_summary({"current_version": 2, "recovery_key_change_notes": notes}))

    assert "Zelda" not in shown, shown


@pytest.mark.asyncio
@pytest.mark.usefixtures("navigation_open")
@pytest.mark.parametrize("switched_on_later", [False, True], ids=["from the start", "switched on later"])
async def test_demo_mode_hides_what_the_server_rows_of_an_ssh_key_rotation_say(switched_on_later: bool) -> None:
    host = {"server_id": "Qx", "status": "failed", "error": "login zelda@quillbox refused for Zelda paper"}

    async def outcome(**_kwargs):
        return {"rotated": False, "item_written": False, "hosts": [host]}

    service = _OnboardingService(vaults=[_vault("admin")])
    service.rotate_ssh_key = outcome
    app = _Host(service, demo=not switched_on_later)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        await screen._rotate_exposure({"item_id": "item"}, {"team": "ops", "servers": "Qx"})
        if switched_on_later:
            app.demo_mode, app.redaction_service = True, RedactionService()
            screen.refresh_after_demo_toggle()
        table = screen.query_one("#vault_table", DataTable)
        row = " ".join(str(cell_) for cell_ in table.get_row_at(0))
        panel = "\n".join(str(fact) for fact in screen._rotation_facts(screen._rotation_hosts[0]))

        for shown in (row, panel):
            assert "(hidden)" in shown
            assert "Qx" not in shown and "zelda" not in shown.lower() and "quillbox" not in shown, shown
