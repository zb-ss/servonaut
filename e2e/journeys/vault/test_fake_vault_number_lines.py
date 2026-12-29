"""With the newer vault format on, every command shows the number that covers the published keys."""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from e2e.harness.fake_cloud.routes_vault_format2 import signed_keys_record
from e2e.journeys.vault.test_fake_vault_first_recipients import THIRD, join
from e2e.journeys.vault.test_fake_vault_format2 import MEMBER, OWNER, World
from e2e.journeys.vault.test_numbers_switch_off import _service
from servonaut.cli import vault as cli_vault
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import crypto, crypto_v2, safety_numbers
from tests.format2_position import only_on

pytestmark = [pytest.mark.e2e_pr, only_on("the numbers that cover the published keys")]


class Commands:
    """The signed-in owner's command line over one team vault with a third member waiting."""

    def __init__(self, fake_cloud: Any, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
        self.capsys, self.monkeypatch = capsys, monkeypatch
        self.world = World(fake_cloud)
        for user_id in (OWNER, MEMBER):
            self.world.publish(user_id)
        self.vault_id = self.world.team()
        join(self.world, self.vault_id, status="awaiting_approval")
        self.world.publish(THIRD)
        cli_vault.set_vault_service_factory(
            lambda: _service(fake_cloud, Path.home(), monkeypatch, self.world))

    def __call__(self, *command: str) -> tuple[str, str]:
        parser = argparse.ArgumentParser()
        cli_vault.add_vault_parser(parser.add_subparsers(dest="command"))
        self.capsys.readouterr()
        cli_vault.handle_vault_command(parser.parse_args(["vault", *command]))
        out, err = self.capsys.readouterr()
        return out, err

    def json(self, *command: str) -> Any:
        return json.loads(self(*command, "--json")[0])

    def answering(self, answer: str) -> None:
        self.monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True, fileno=lambda: 0))
        self.monkeypatch.setattr(cli_vault, "read_line", lambda _prompt: answer)

    def numbers(self, user_id: int = THIRD) -> tuple[str, str, str]:
        """The number of a member, the one an older app shows, and their keys fingerprint."""
        fingerprint = bytes.fromhex(self.world.identity(user_id)["fingerprint"])
        keys = self.world.keys_fp(user_id)
        return crypto_v2.safety_number(fingerprint, keys), crypto.safety_number(fingerprint), keys.hex()

    def wrong_record(self, user_id: int = THIRD) -> None:
        record = self.world.cloud._keys_records[self.world.identity(user_id)["identity_id"]]
        record["signature"] = base64.b64encode(bytes(64)).decode()


@pytest.fixture
def commands(fake_cloud, monkeypatch, capsys):
    try:
        yield Commands(fake_cloud, monkeypatch, capsys)
    finally:
        cli_vault.set_vault_service_factory(None)


def test_verify_member_shows_both_numbers(commands):
    number, older, keys = commands.numbers()

    out, _err = commands("verify-member", str(THIRD))

    assert f"Safety number of User {THIRD}: {number}" in out.splitlines()
    assert f"Older Servonaut apps show: {older}" in out.splitlines()
    answer = commands.json("verify-member", str(THIRD))
    assert (answer["safety_number"], answer["safety_number_older"], answer["keys_fingerprint"]) == (
        number, older, keys)


def test_verify_member_shows_no_number_for_a_wrong_record(commands):
    """A changed identity: the read goes on, so the member is listed with what can be said of them."""
    commands("verify-member", str(MEMBER))  # the first identity is pinned
    world = commands.world
    world.cloud._identities.pop(MEMBER)
    world.cloud.seed_identity(MEMBER)
    world.publish(MEMBER)
    new = world.identity(MEMBER)
    for entry in world.cloud._vaults[commands.vault_id]["roster"]:
        if entry["user_id"] == MEMBER:
            entry.update(identity_id=new["identity_id"], fingerprint=new["fingerprint"],
                         identity=world.cloud._public_identity(new), status="identity_changed",
                         grant_status="identity_changed")
    world.cloud._vaults[commands.vault_id]["grants"].pop(MEMBER, None)
    commands.wrong_record(MEMBER)

    out, err = commands("verify-member", str(MEMBER))

    assert safety_numbers.WRONG_SENTENCE in out.splitlines(), err
    assert f"Safety number of User {MEMBER}:" not in out
    answer = commands.json("verify-member", str(MEMBER))
    assert (answer["safety_number"], answer["safety_number_older"], answer["keys_fingerprint"]) == (None, None, None)


def test_verify_member_says_when_this_installation_cannot_check(commands, monkeypatch):
    monkeypatch.setattr(Format2Switch, "usable", lambda _self: False)
    _number, older, _keys = commands.numbers()

    out, _err = commands("verify-member", str(THIRD))

    assert f"Safety number of User {THIRD}: {older}" in out.splitlines()
    assert safety_numbers.UNCHECKED_SENTENCE in out and "Older Servonaut apps show" not in out


def test_a_waiting_approval_carries_both_numbers(commands):
    number, older, keys = commands.numbers()

    [run] = commands.json("grants", "process", "--vault", commands.vault_id)

    [row] = run["pending_confirmation"]
    assert (row["safety_number"], row["safety_number_older"], row["keys_fingerprint"]) == (number, older, keys)


def test_the_question_shows_both_numbers(commands):
    number, older, _keys = commands.numbers()
    commands.answering("n")

    _out, err = commands("grants", "process", "--vault", commands.vault_id)

    said = err.splitlines()
    at = said.index(f"Safety number: {number}")
    assert said[at + 1:at + 3] == [f"Older Servonaut apps show: {older}", safety_numbers.COMPARE_FIRST]


def test_status_shows_our_own_number(commands):
    number, older, _keys = commands.numbers(OWNER)

    out, _err = commands("status")

    assert f"Your safety number: {number}" in out
    assert f"Older Servonaut apps show: {older}" in out


def test_whoever_gets_the_key_for_the_first_time_carries_the_older_number(commands):
    number, older, _keys = commands.numbers(MEMBER)

    answer = commands.json("rotate", "--vault", commands.vault_id, "--yes")

    [person] = [row for row in answer["first_recipients"] if row["user_id"] == MEMBER]
    assert (person["safety_number"], person["safety_number_older"]) == (number, older)


def list_keys(commands, user_id: int, seed: bytes) -> None:
    """The service lists another, validly signed keys record for this person's identity."""
    world = commands.world
    identity = world.identity(user_id)
    signing_seed, _encryption_secret = world.cloud._fixture_keys[user_id]
    world.cloud._keys_records[identity["identity_id"]] = signed_keys_record(
        identity["identity_id"], user_id, signing_seed, seed, bytes.fromhex(identity["fingerprint"]))


def test_status_shows_no_number_when_our_listed_keys_differ(commands):
    list_keys(commands, OWNER, b"z" * 32)

    out, _err = commands("status")

    assert "Your safety number:" not in out


def test_status_shows_the_older_number_only_where_ours_cannot_be_checked(commands, monkeypatch):
    monkeypatch.setattr(Format2Switch, "usable", lambda _self: False)
    _number, older, _keys = commands.numbers(OWNER)

    out, _err = commands("status")

    assert "Your safety number:" not in out
    assert f"Older Servonaut apps show: {older}" in out and safety_numbers.OWN_UNCHECKED_SENTENCE in out


def test_a_waiting_row_says_that_the_keys_would_not_hold_still(commands, monkeypatch):
    seeds = iter((b"r" * 32, b"s" * 32, b"t" * 32))

    def yes_while_the_keys_change(_prompt: str) -> str:
        list_keys(commands, THIRD, next(seeds))
        return "y"

    commands.answering("y")
    monkeypatch.setattr(cli_vault, "read_line", yes_while_the_keys_change)

    [run] = commands.json("grants", "process", "--vault", commands.vault_id)

    [row] = run["pending_confirmation"]
    assert row["reason"] == "keys_changed" and run["accepted"] == []
