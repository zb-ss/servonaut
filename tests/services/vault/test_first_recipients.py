"""Saying who gets a vault key for the first time: the sentences, the command line and the note."""
from __future__ import annotations

import argparse
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.cli import vault as cli_vault
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.display import (
    first_recipients_sentence,
    grant_summary,
    granted_access_lines,
    rotation_summary,
    vault_key_rotated_first,
)
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.local_state import VaultLocalState

from test_command_service import _rotate_on, _RotationWorld
from test_formats import ALICE, BOB
from test_newer_grants import VAULT
from test_recovery_owner_tag import sent_and_lost
from test_recovery_setup import Maker

SAM = {"user_id": 52, "name": "Sam Roe", "safety_number": "12345 67890", "first_seen": "2026-03-05", "new_since": "2026-03-05"}
KIM = {"user_id": 7, "name": "Kim Bo", "safety_number": "23456 78901", "first_seen": "2025-01-02", "new_since": None}
NAMELESS = {"user_id": 9, "name": "", "safety_number": "34567 89012", "first_seen": None}
SENTENCE = "For the first time from this computer: Sam Roe (user 52), Kim Bo (user 7)."


def test_the_sentence_names_them_and_is_empty_without_anybody() -> None:
    assert first_recipients_sentence([SAM, KIM]) == SENTENCE
    assert first_recipients_sentence([NAMELESS]) == "For the first time from this computer: user 9."
    assert first_recipients_sentence([]) == "" and first_recipients_sentence(None) == ""


def test_more_than_five_are_counted() -> None:
    people = [{"user_id": number, "name": f"P{number}"} for number in range(1, 8)]

    assert first_recipients_sentence(people[:5]).endswith("P5 (user 5).")
    assert first_recipients_sentence(people).endswith("P5 (user 5) and 2 more.")
    assert "P6" not in first_recipients_sentence(people)


def test_every_place_that_says_what_a_change_did_names_them() -> None:
    run = {"vault": {"team_name": "Example team"}, "first_recipients": [SAM, KIM]}
    member = {"user_id": 7, "name": "Kim Bo"}

    assert SENTENCE in rotation_summary({"first_recipients": [SAM, KIM]})
    assert SENTENCE in grant_summary([run])
    assert SENTENCE in grant_summary([{**run, "accepted": [{}]}])
    assert granted_access_lines([run]) == [SENTENCE]
    assert granted_access_lines([{**run, "granted_members": [member]}]) == [
        "Kim Bo now has access to Example team's vault.", SENTENCE]
    assert SENTENCE in vault_key_rotated_first({"vault_key_rotated": True, "first_recipients": [SAM, KIM]})


class _Commands:
    def __init__(self, people: Any) -> None:
        self.people = people

    async def first_recipients(self, *, vault_id: str) -> Any:
        if isinstance(self.people, Exception):
            raise self.people
        return self.people


async def said_before(monkeypatch: Any, capsys: Any, people: Any, *, ready: bool = True,
                      yes: bool = False, output: bool = False) -> Any:
    monkeypatch.setattr(cli_vault, "release_switch", lambda: SimpleNamespace(ready=ready))
    await cli_vault._say_first_recipients(_Commands(people), argparse.Namespace(vault=VAULT, yes=yes), output)
    return capsys.readouterr()


@pytest.mark.asyncio
async def test_the_list_before_the_question(monkeypatch: Any, capsys: Any) -> None:
    said = await said_before(monkeypatch, capsys, [SAM, KIM])

    assert said.err == ""
    assert said.out.splitlines() == [
        "These people get this vault's key from this computer for the first time:",
        "  Sam Roe (user 52)  safety number 12345 67890  new on this computer since 5 Mar",
        "  Kim Bo (user 7)  safety number 23456 78901",
        "Compare a safety number with the person if you don't expect them here: "
        "`servonaut vault verify-member <user id>`.",
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("how", [{"yes": True}, {"output": True}], ids=["yes", "json"])
async def test_a_script_has_the_list_on_standard_error(monkeypatch: Any, capsys: Any, how: dict) -> None:
    said = await said_before(monkeypatch, capsys, [SAM], **how)

    assert said.out == "" and "Sam Roe (user 52)" in said.err


@pytest.mark.asyncio
@pytest.mark.parametrize("people", [[], ConnectionError("offline")], ids=["nobody", "no look"])
async def test_nothing_to_show_prints_nothing(monkeypatch: Any, capsys: Any, people: Any) -> None:
    said = await said_before(monkeypatch, capsys, people)

    assert said.out == said.err == ""


@pytest.mark.asyncio
async def test_with_the_switch_off_nothing_is_looked_up(monkeypatch: Any, capsys: Any) -> None:
    asked: list[str] = []

    class Commands(_Commands):
        async def first_recipients(self, *, vault_id: str) -> Any:
            asked.append(vault_id)
            return [SAM]

    monkeypatch.setattr(cli_vault, "release_switch", lambda: SimpleNamespace(ready=False))
    await cli_vault._say_first_recipients(Commands(None), argparse.Namespace(vault=VAULT, yes=False), False)

    said = capsys.readouterr()
    assert asked == [] and said.out == said.err == ""


@pytest.mark.asyncio
async def test_the_service_does_not_read_a_vault_with_the_switch_off() -> None:
    service = SimpleNamespace(vaults=SimpleNamespace(_switch=SimpleNamespace(ready=False)))

    assert await VaultCommandService.first_recipients(service, vault_id=VAULT) == []


@pytest.mark.asyncio
async def test_removing_a_recovery_key_shows_the_list_before_its_question(monkeypatch: Any, capsys: Any) -> None:
    monkeypatch.setattr(cli_vault, "release_switch", lambda: SimpleNamespace(ready=True))

    class Commands(_Commands):
        async def remove_recovery_key(self, *, vault_id: str, key: str, confirm: Any) -> None:
            print("THE QUESTION")

    await cli_vault._remove_recovery_key(
        Commands([SAM]), argparse.Namespace(vault=VAULT, key="k", yes=False), False)

    out = capsys.readouterr().out
    assert out.index("Sam Roe (user 52)") < out.index("THE QUESTION")


def test_each_account_and_vault_has_its_own_note(tmp_path: Path) -> None:
    state = VaultLocalState(tmp_path / "state.json")

    state.note_named_recipients(VAULT, ALICE.user_id, ["2:aa"])
    state.note_named_recipients(VAULT, ALICE.user_id, ["3:bb"])

    assert state.named_recipients(VAULT, ALICE.user_id) == {"2:aa", "3:bb"}
    assert state.named_recipients(VAULT, BOB.user_id) == frozenset()
    assert state.named_recipients("another", ALICE.user_id) == frozenset()
    state.discard_vault(VAULT)
    assert state.named_recipients(VAULT, ALICE.user_id) == frozenset()


@pytest.mark.parametrize("took", [True, False])
def test_the_names_sent_with_a_change_count_only_if_it_took_effect(tmp_path: Path, took: bool) -> None:
    state = VaultLocalState(tmp_path / "state.json")
    state.note_sent_key_change(VAULT, user_id=1, version=2, record_hash="h", sent_at=0.0, named=["2:aa"])
    assert state.named_recipients(VAULT, 1) == frozenset()

    state.forget_sent_key_change(VAULT, user_id=1, took=took)

    assert state.sent_key_change(VAULT, 1) is None
    assert state.named_recipients(VAULT, 1) == ({"2:aa"} if took else frozenset())


@pytest.mark.asyncio
async def test_a_vault_key_changed_for_an_ssh_key_names_them(monkeypatch: Any) -> None:
    world = _RotationWorld(("server-1",))
    world.vault["rotation"] = {"required": True, "reasons": ["member_removed"]}
    service = world.service(monkeypatch)

    async def rotate(*args: Any, **kwargs: Any) -> Any:
        return {**(await world.rotate(*args, **kwargs) or {}), "first_recipients": [SAM]}

    service.rotation.rotate = rotate

    result = await _rotate_on(service, "server-1")

    assert result["first_recipients"] == [SAM]


@pytest.mark.asyncio
async def test_a_stop_after_that_change_still_names_them(monkeypatch: Any) -> None:
    world = _RotationWorld(("server-1",))
    world.vault["rotation"] = {"required": True, "reasons": ["member_removed"]}
    service = world.service(monkeypatch)

    async def rotate(*args: Any, **kwargs: Any) -> Any:
        return {**(await world.rotate(*args, **kwargs) or {}), "first_recipients": [SAM, KIM]}

    async def stopped(*_args: Any, **_kwargs: Any) -> Any:
        raise VaultUserError("the server is not bound")

    service.rotation.rotate = rotate
    service._rotation_targets = stopped

    with pytest.raises(VaultUserError, match="not bound") as caught:
        await _rotate_on(service, "server-1")

    assert SENTENCE in str(caught.value)


def changing(maker: Maker, **found: Any) -> None:
    """The key change of a recovery key setup, which answers that SAM got the key."""
    async def key_change() -> dict[str, Any]:
        await Maker.key_change(maker)
        return {"first_recipients": [SAM], **found}

    maker.key_change = key_change


@pytest.mark.asyncio
async def test_a_setup_that_removes_a_key_first_names_them(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.recovery_key("old sheet", proven=False)
    changing(maker)

    result = await maker.make(ask=maker.answering(False))

    assert any(note.endswith("was changed. For the first time from this computer: Sam Roe (user 52).")
               for note in result["notes"]), result["notes"]


@pytest.mark.asyncio
async def test_a_setup_that_takes_a_kept_key_back_names_them(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    await sent_and_lost(maker)
    changing(maker)

    result = await maker.make("spare")

    assert any(note.endswith("so the vault key was changed. For the first time from this computer: "
                             "Sam Roe (user 52).") for note in result["notes"]), result["notes"]


@pytest.mark.parametrize("takes_back", [False, True])
@pytest.mark.asyncio
async def test_a_setup_says_what_else_its_key_change_found(tmp_path: Path, takes_back: bool) -> None:
    maker = Maker(tmp_path)
    await sent_and_lost(maker) if takes_back else maker.recovery_key("old sheet", proven=False)
    changing(maker, reported_recovery_keys=[{"escrow_id": "k", "label": "Office safe"}],
             state_note="Not all of it was noted.", recovery_key_change_notes=["Another key stays."])

    result = await maker.make(ask=None if takes_back else maker.answering(False))

    said = " ".join(result["notes"])
    assert said.count('"Office safe" opens the vault with the new vault key too') == 1
    assert "Not all of it was noted. Another key stays." in said
