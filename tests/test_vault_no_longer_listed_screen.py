"""The line about who is no longer listed, on the Vault screen and in ``vault rotate --json``."""
from __future__ import annotations

import json
import re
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
from servonaut.services.vault.display import KeyWithheld, grant_summary, rotation_summary
from servonaut.services.vault.errors import VaultUserError
from servonaut.utils.vault_demo import for_demo, learn, with_stand_ins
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
                ("", "zelda@localhost"), ("Zelda Quill", "q" * 90 + "@example.org"),
                ("Zelda O'Quill", "zelda.o'quill@example.org"), ("", "zelda!quill@example.org")]
_HARD_PEOPLE_IDS = ["short", "digits", "two signs", "no dot", "address only", "cut", "apostrophe", "other sign"]
_HARD_VAULTS = [{"name": "QZ"}, {"name": "42"}, {"name": "Q" * 90 + " tail"}, {"team_name": "Zz"}]


@pytest.mark.parametrize("person", _HARD_PEOPLE, ids=_HARD_PEOPLE_IDS)
@pytest.mark.parametrize("named", _HARD_VAULTS, ids=["short vault", "number vault", "long vault", "team"])
def test_demo_mode_leaves_nothing_of_a_hard_name_address_or_vault(person, named) -> None:
    host = SimpleNamespace(notify=MagicMock(), demo_mode=True, redaction_service=RedactionService())
    name, email = person
    row = {"user_id": 3, "display_name": name, "email": email}
    run = {"vault": {"kind": "team", **named}, "granted_members": [], "no_longer_listed": [row]}

    ServonautApp._announce_vault_grants(host, [run])
    grants = [run, {"vault": {"kind": "team", "name": "Other vault"}}]
    said = [host.notify.call_args.args[0],
            scrub_for_demo(host, rotation_summary(for_demo(host, {"current_version": 2, "no_longer_listed": [row]}))),
            scrub_for_demo(host, grant_summary(for_demo(host, grants)))]

    real = [value for value in (name, email, *named.values()) if value]
    for shown in said:
        assert "no longer listed" in shown
        for value in real:
            assert value[:12] not in shown, shown
        assert not re.search("zelda|quill|corp", shown, re.IGNORECASE), shown


@pytest.mark.parametrize("person", _HARD_PEOPLE, ids=_HARD_PEOPLE_IDS)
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
    assert not re.search("zelda|quill|corp", " ".join(shown), re.IGNORECASE), shown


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


@pytest.mark.parametrize("failed", [False, True], ids=["it went on", "it stopped"])
@pytest.mark.parametrize("person", [("Li", ""), ("Qx", "zed@corp"), ("Zelda O'Quill", "zelda.o'quill@example.org"),
                                    ("Bo and Kim", ""), ("42", ""), ("zed@example.org (Zelda Quill)", ""),
                                    ("https://example.org/z Zelda Quill", ""), ("Zelda Quill 0123456789abcdef", ""),
                                    ("Zelda Quill thinkbox", "zed@corp")], ids=lambda person: person[0])
def test_a_finished_sentence_of_the_services_hides_everybody_too(person: tuple[str, str], failed: bool) -> None:
    """Said by the making of a recovery key and by a failure after the key change: only the text reaches a screen."""
    name, email = person
    change = {"first_recipients": [{"user_id": 17243, "name": name}, {"user_id": 9, "name": "Kim"}],
              "no_longer_listed": [{"user_id": 17244, "display_name": name, "email": email},
                                   {"user_id": 9, "display_name": "Bo", "email": ""}],
              "reported_recovery_keys": [{"label": "Qx", "remove_command": "servonaut x"}]}
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    if failed:
        with pytest.raises(VaultUserError) as raised, _after_key_change(change):
            raise VaultUserError("the server could not be reached")
        said = str(raised.value)
    else:
        said = recovery_setup._removed_and_changed(["the paper key"], change)
    assert f"{name} (user 17243)" in said  # real outside demo mode

    shown = scrub_for_demo(app, _hide_device_name(app, said, "thinkbox"))

    assert "For the first time from this computer" in shown and "is no longer listed" in shown
    left = {name, "Kim", "Bo", "Li", "Qx", "Zelda", "Quill", "zed", "corp", "17243", "17244"}
    assert not left & set(re.findall(r"\w+", shown)), shown


@pytest.mark.parametrize("label", ["Quill " + "x" * 95, "Quill 'spare' " + "x" * 95, "Quill SHA256:" + "a" * 43],
                         ids=["cut", "quoted and cut", "fingerprint"])
def test_a_long_label_of_a_recovery_key_is_hidden_where_a_sentence_cuts_it(label: str) -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    said = recovery_setup._removed_and_changed(
        ["the paper key"], {"reported_recovery_keys": [{"label": label, "remove_command": "servonaut x"}]})
    assert "Quill" in said

    assert "Quill" not in scrub_for_demo(app, said)


@pytest.mark.parametrize(("name", "text"), [
    ("password", "password=EXAMPLEONLY"), ("password", "password: EXAMPLEONLY"),
    ("token", "https://example.org/z?token=EXAMPLEONLY"),
    ("https://example.org/z", "https://example.org/z?token=EXAMPLEONLY"),
    ("zed@corp", "zed@corp.EXAMPLEONLY.example"),  # leak-guard:allow, an invented address
    ("zed@example.org", "zed@example.org.EXAMPLEONLY.example"),
    ("home", "/home/EXAMPLEONLY/notes"),  # leak-guard:allow, an invented folder
    ("Users", "/Users/EXAMPLEONLY/notes"), ("aws", "/aws/lambda/EXAMPLEONLY"), ("lambda", "/aws/lambda/EXAMPLEONLY"),
])
def test_a_name_never_uncovers_what_another_rule_hides(name: str, text: str) -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    assert "EXAMPLEONLY" not in RedactionService().scrub_stream(text)
    change = {"first_recipients": [{"user_id": 3, "name": name}],
              "no_longer_listed": [{"user_id": 4, "display_name": name, "email": name if "@" in name else ""}],
              "reported_recovery_keys": [{"label": name, "remove_command": "servonaut x"}]}
    said = recovery_setup._removed_and_changed(["the paper key"], change)

    shown = scrub_for_demo(app, _hide_device_name(app, f"{said} {text}", "thinkbox"))

    assert "EXAMPLEONLY" not in shown, shown


@pytest.mark.parametrize(("name", "text"), [
    ("/home/zelda/.ssh/quill-prod", "/home/zelda/.ssh/quill-prod"),  # leak-guard:allow, an invented folder
    ("Zelda https://example.org/z", "Zelda https://example.org/z?token=quill"),
    ("Zelda zed@example.org", "Zelda zed@example.org.quill.example"),
    ("z Zelda", "https://quill.example.org/z Zelda"), ("/aws/lambda/zelda quill", "/aws/lambda/zelda quill"),
    ("/aws/zelda/quill", "/aws/zelda/quill"), ("/aws/zelda", "/aws/zelda/quill"), ("zelda", "/aws/zelda/quill"),
    ("s3://zelda", "s3://zelda.quill"), ("203.0.113.7", "203.0.113.7"),
], ids=["folder", "link goes on", "address goes on", "begins in a link", "log group", "whole log group",
        "start of a log group", "inside a log group", "start of a bucket", "example address"])
def test_a_name_with_a_folder_a_link_or_an_address_in_it_goes_as_a_whole(name: str, text: str) -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    learn(app, "key", name)

    shown = scrub_for_demo(app, f"The key ({text}) is ready.")

    assert not re.search("zelda|quill", shown, re.IGNORECASE) and name not in shown, shown
    assert re.fullmatch(r"The key \(\S+\)? is ready\.", shown), shown
    assert scrub_for_demo(app, shown) == shown


@pytest.mark.parametrize(("names", "text"), [
    (["example.org."], "zelda.o'quill@example.org."),
    (["quill@example", "example.org"], "zelda.o'quill@example.org"),
    (["Zelda and Quill", "Quill and Mutton", "Mutton GmbH"], "Zelda and Quill and Mutton GmbH"),
    (["Zelda https://z.example.org/a?token"], "Zelda https://z.example.org/a?token=quill"),
    (["a?token"], "https://zelda.example.org/a?token=quill"),
    (["quill"], "https://zelda.example.org/quill/a?quill=quill"),
    (["at 10.20"], "at 10.20.30.40"),
], ids=["end of an address", "parts of an address", "names that overlap", "link", "query", "path", "IP address"])
def test_nothing_stays_of_what_a_name_cuts(names: list[str], text: str) -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    learn(app, "person", *names)

    shown = scrub_for_demo(app, f"The key {text} is ready.")

    assert not re.search(r"zelda|quill|mutton|10\.20|30\.40", shown, re.IGNORECASE), shown
    assert re.fullmatch(r"The key (at )?\S+ is ready\.", shown), shown
    assert scrub_for_demo(app, shown) == shown


def test_a_name_that_begins_like_a_stand_in_is_hidden_whole() -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    learn(app, "person", "Kim")
    stand_in = scrub_for_demo(app, "Kim")
    learn(app, "server", f"{stand_in} Zelda")

    shown = scrub_for_demo(app, f"Kim and {stand_in} Zelda")

    assert "Kim" not in shown and "Zelda" not in shown and f"{stand_in} " not in shown
    assert scrub_for_demo(app, shown) == shown


def test_a_stand_in_never_spells_a_real_name_with_the_text_after_it() -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    learn(app, "key", "10.0.0.1")
    stand_in = scrub_for_demo(app, "10.0.0.1")
    learn(app, "key", f"{stand_in}.pem", f"~/.ssh/{stand_in}.pub")

    shown = scrub_for_demo(app, "Use 10.0.0.1.pem or ~/.ssh/10.0.0.1.pub.")

    assert f"{stand_in}.pem" not in shown and f"{stand_in}.pub" not in shown and "10.0.0.1" not in shown
    assert scrub_for_demo(app, shown) == shown


def test_an_address_that_begins_like_a_stand_in_keeps_no_domain() -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    learn(app, "key", "10.0.0.1")
    stand_in = scrub_for_demo(app, "10.0.0.1")

    shown = scrub_for_demo(app, f"Write to {stand_in}@zelda.example.org.")

    assert shown == f"Write to {stand_in}@example.com." and scrub_for_demo(app, shown) == shown


def test_an_address_with_an_apostrophe_is_hidden_whole_and_quotation_marks_stay() -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())

    shown = scrub_for_demo(app, "Ask zelda.o'quill@example.org or 'mia@example.org'.")

    assert "zelda" not in shown and "quill" not in shown and "mia" not in shown
    assert re.fullmatch(r"Ask \S+@example\.com or '\S+@example\.com'\.", shown), shown


def test_every_notice_of_a_run_over_many_vaults_is_without_names() -> None:
    host = SimpleNamespace(notify=MagicMock(), demo_mode=True, redaction_service=RedactionService())
    runs = [{"vault": {"kind": "team", "name": f"Quill {at}"},
             "granted_members": [{"user_id": at, "display_name": "Li"}],
             "first_recipients": [{"user_id": at, "name": "Li"}],
             "no_longer_listed": [{"user_id": at, "display_name": "Bo"}]} for at in range(1, 700)]

    ServonautApp._announce_vault_grants(host, runs)

    shown = [call.args[0] for call in host.notify.call_args_list]
    assert len(shown) == 3 * len(runs)
    assert not [line for line in shown if "Li" in line or "Bo" in line or "Quill" in line]


def test_the_copy_with_stand_ins_keeps_all_but_the_names() -> None:
    app = SimpleNamespace(demo_mode=False, redaction_service=RedactionService())
    held = KeyWithheld("their app is too old", user_id=3, name="Zelda Quill", reason="held")
    run = {"vault": {"kind": "team", "name": "Ops", "vault_id": "v1"}, "skipped": [held], "accepted": [{"user_id": 3}],
           "current_version": 2, "pending_confirmation": ()}

    copy = with_stand_ins(app, run)

    assert run["skipped"][0]["name"] == "Zelda Quill" and run["vault"]["name"] == "Ops"  # the answer itself stays
    row = copy["skipped"][0]
    assert type(row) is KeyWithheld and row.words == held.words and row["reason"] == "held"
    assert row["name"] != "Zelda Quill" and row["user_id"] == copy["accepted"][0]["user_id"] != 3
    assert copy["vault"]["name"] != "Ops" and copy["vault"]["vault_id"] == "v1" and copy["current_version"] == 2
    assert copy["pending_confirmation"] == ()
    assert for_demo(app, run) is run


@pytest.mark.parametrize("label", ["Recovery key", "Identity recovery key"])
def test_the_label_the_app_suggests_stays_readable(label: str) -> None:
    """It says nothing about anybody, and the same words are on the screens."""
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    text = f"{label}: the key {quoted_label(label)} opens the vault."

    assert scrub_for_demo(app, text) == text


@pytest.mark.parametrize("name", ["Qx", "42", "张伟"])
@pytest.mark.parametrize("quotes", ['""', "“”"])
def test_a_very_short_name_is_hidden_between_quotation_marks(name: str, quotes: str) -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    quoted_label(name)  # said somewhere, read by no screen

    shown = scrub_for_demo(app, f"The 5\" disk's recovery key {quotes[0]}{name}{quotes[1]} opens it, 2 others don't.")

    assert name not in shown and shown.startswith(f"The 5\" disk's recovery key {quotes[0]}")
    assert shown.endswith(f"{quotes[1]} opens it, 2 others don't.")


@pytest.mark.asyncio
@pytest.mark.usefixtures("navigation_open")
@pytest.mark.parametrize("switched_on_later", [False, True], ids=["from the start", "switched on later"])
@pytest.mark.parametrize("what", ["grants", "key change"])
async def test_the_outcome_on_the_screen_is_without_names_of_any_kind(what: str, switched_on_later: bool) -> None:
    rows = [{"user_id": 3, "display_name": name} for name in ("Bo and Kim", "Bo", "Qx")]
    held = [{"user_id": 4, "name": "Kim", "reason": "not_eligible"}]
    result = {"vault": {"kind": "team", "name": "Ops"}, "current_version": 2, "no_longer_listed": rows,
              "skipped": held, "first_recipients": [{"user_id": 23, "name": "Li"}]}
    service = _OnboardingService(vaults=[_vault("owner")])
    service.rotate = AsyncMock(return_value=result)
    service.process_grants = AsyncMock(return_value=[result])
    app = _Host(service, demo=not switched_on_later)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _open(app, pilot)
        status = screen.query_one("#vault_status", Static)
        await (screen._rotate("v-team-owner") if what == "key change" else screen._process_grants("v-team-owner"))
        await wait_until(lambda: "is no longer listed" in str(status.render()))
        if switched_on_later:
            assert "Bo and Kim (user 3), Bo (user 3), Qx (user 3)" in str(status.render())  # real outside demo mode
            app.demo_mode, app.redaction_service = True, RedactionService()
            screen.refresh_after_demo_toggle()

        said = str(status.render())
        assert "is no longer listed" in said and "For the first time from this computer" in said
        assert not {"Bo", "Kim", "Qx", "Li", "23"} & set(re.findall(r"\w+", said)), said


# A name is exchanged as a whole: scrubbing it as text would keep the words beside an address or a link.
_NAMES_WITH_MORE_IN_THEM = ["quill@example.org (Zelda Quill)", "https://example.org/z Zelda Quill", "Personal", "Vault"]


@pytest.mark.parametrize("name", _NAMES_WITH_MORE_IN_THEM, ids=["address", "link", "app word", "vault word"])
def test_demo_mode_exchanges_the_whole_name(name: str) -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    row = {"user_id": 3, "display_name": name, "email": ""}
    run = {"vault": {"kind": "team", "name": name}, "no_longer_listed": [row]}

    toast = scrub_for_demo(app, grant_summary(for_demo(app, [run, {"vault": {"kind": "team", "name": "Other"}}])))
    line = scrub_for_demo(app, rotation_summary(for_demo(app, {"current_version": 2, "no_longer_listed": [row]})))

    for shown in (toast, line):
        assert "Zelda" not in shown
    assert not re.search(rf"key: {re.escape(name)}\b", line)
    # A vault called by a word of the app keeps that name, as in the list of vaults.
    assert (f'the vault "{name}"' in toast) is (name in ("Personal", "Vault"))


def test_demo_mode_exchanges_the_names_before_the_computer_name_is_taken_out() -> None:
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService())
    row = {"user_id": 3, "display_name": "Zelda Quill thinkbox", "email": ""}
    said = rotation_summary(for_demo(app, {"current_version": 2, "no_longer_listed": [row]}))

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
