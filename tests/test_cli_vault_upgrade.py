"""The upgrade of a vault on the command line."""

from __future__ import annotations

import json
import asyncio
import argparse
import io
from itertools import combinations
from types import SimpleNamespace
from typing import Any

import pytest

from tests.format2_position import only_off
from servonaut.services.vault import format_upgrade
from servonaut.services.vault import upgrade
from servonaut.cli import vault as cli_vault
from servonaut.services import format2_switch

VAULT = "11111111-1111-4111-8111-111111111111"  # leak-guard:allow, an invented id


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser()
    cli_vault.add_vault_parser(root.add_subparsers(dest="command"))
    return root


@pytest.fixture
def switched_on(monkeypatch):
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)


@only_off("with it on the command exists")
def test_there_is_no_such_command_while_the_switch_is_off():
    with pytest.raises(SystemExit):
        parser().parse_args(["vault", "upgrade", "--vault", VAULT])


@pytest.mark.parametrize("options", [
    ["--dry-run", "--review", "CODE"], ["--yes"], ["--accept-only-holder"], ["--accept-lost-access"],
], ids=["dry-run-with-a-code", "yes", "only-holder", "lost-access"])
def test_the_only_yes_without_a_terminal_is_the_code(switched_on, options):
    with pytest.raises(SystemExit):
        parser().parse_args(["vault", "upgrade", "--vault", VAULT, *options])


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def overview(*warnings: str, blockers: tuple[str, ...] = ()) -> SimpleNamespace:
    return SimpleNamespace(
        review=SimpleNamespace(warnings=warnings, blockers=blockers, vault_id=VAULT, loses_access=()),
        items_problem=None, code=lambda: "THE-CODE", agreed_by=lambda code: code == "THE-CODE",
        recipients=lambda: [])


@pytest.fixture(autouse=True)
def review_text(monkeypatch):
    monkeypatch.setattr(cli_vault.upgrade_rules, "describe", lambda shown: ["THE REVIEW"])
    monkeypatch.setattr(cli_vault.upgrade_rules, "grave", lambda shown: [
        (code, f"Bob: {code}.") for code in shown.review.warnings])


def confirmed(shown: Any, *options: str, typed: str | None = None, monkeypatch: Any) -> bool:
    stdin = io.StringIO() if typed is None else Terminal(typed)
    monkeypatch.setattr(cli_vault.sys, "stdin", stdin)
    args = parser().parse_args(["vault", "upgrade", "--vault", VAULT, *options])
    return cli_vault._confirm_upgrade(args, shown)


def test_the_code_of_the_review_is_a_yes_to_all_of_it(switched_on, monkeypatch, capsys):
    grave = overview("sole_holder", "members_lose_access")

    assert confirmed(grave, "--review", "THE-CODE", monkeypatch=monkeypatch)
    assert "THE REVIEW" in capsys.readouterr().err
    assert not confirmed(grave, "--review", "ANOTHER", monkeypatch=monkeypatch)
    assert "something changed since that review" in capsys.readouterr().err


def test_without_a_terminal_and_without_a_code_nothing_happens(switched_on, monkeypatch, capsys):
    assert not confirmed(overview(), monkeypatch=monkeypatch)
    assert "--dry-run" in capsys.readouterr().err


@pytest.mark.parametrize("typed, said", [("y\ny\n", True), ("y\nn\n", False), ("n\n", False), ("\n", False)])
def test_at_a_terminal_a_grave_warning_has_its_own_question(switched_on, monkeypatch, typed, said):
    assert confirmed(overview("sole_holder"), typed=typed, monkeypatch=monkeypatch) is said


class Services:
    def __init__(self, shown: Any, result: Any = None) -> None:
        self.shown, self.result, self.upgrades = shown, result, []

    async def review_upgrade(self, *, vault_id: str) -> Any:
        return self.shown

    async def upgrade_vault(self, **given: Any) -> Any:
        self.upgrades.append(given)
        return self.result


@pytest.mark.asyncio
async def test_a_dry_run_shows_the_review_and_upgrades_nothing(switched_on, capsys):
    args = parser().parse_args(["vault", "upgrade", "--vault", VAULT, "--dry-run"])
    services = Services(overview())

    assert await cli_vault._upgrade(services, args, False) == 0
    assert capsys.readouterr().out.splitlines() == [
        "THE REVIEW", "Without a terminal, upgrade exactly this review with: --review THE-CODE",
        "Nothing was changed."]
    assert not services.upgrades

    assert await cli_vault._upgrade(Services(overview(blockers=("cannot_upgrade",))), args, False) != 0
    assert "--review" not in capsys.readouterr().out


@pytest.mark.asyncio
async def test_a_no_ends_as_aborted(switched_on, monkeypatch, capsys):
    monkeypatch.setattr(cli_vault.sys, "stdin", io.StringIO())
    args = parser().parse_args(["vault", "upgrade", "--vault", VAULT])
    services = Services(overview())

    assert await cli_vault._upgrade(services, args, False) == cli_vault._EXIT_ABORTED
    assert "was not upgraded" in capsys.readouterr().err
    # Nobody can be asked about an item without a terminal.
    assert "ask" not in services.upgrades[0]


# --- The vault recovery key after the upgrade ----------------------------------


class Keys:
    def __init__(self, made: dict | None = None) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.made = made or {"label": "safe", "escrow_id": VAULT, "can_open_vault": True,
                             "recovery_keys_line": "THE LINE"}

    async def setup_escrow(self, **given: Any) -> dict:
        self.calls.append(("setup", given))
        return self.made

    async def recovery_reminders(self) -> list[str]:
        return ["REMINDER"]

    async def others_can_read(self, vault_id: str) -> bool:
        return False


def test_the_way_to_want_none_exists_only_with_the_switch(switched_on):
    args = parser().parse_args(["vault", "escrow", "setup", "--vault", VAULT, "--not-wanted"])
    assert args.not_wanted is True and args.label is None


@only_off("with it on a key can be declared not wanted, which the test above checks")
def test_without_the_switch_a_label_is_still_required_and_none_cannot_be_unwanted():
    for options in (["--not-wanted"], []):
        with pytest.raises(SystemExit):
            parser().parse_args(["vault", "escrow", "setup", "--vault", VAULT, *options])


@pytest.mark.parametrize("answers, label", [("y\n\n", "Recovery key"), ("yes\nsafe\n", "safe")],
                         ids=["default", "named"])
@pytest.mark.asyncio
async def test_a_yes_after_the_upgrade_makes_a_key(switched_on, monkeypatch, capsys, answers, label):
    monkeypatch.setattr(cli_vault.sys, "stdin", Terminal(answers))
    services = Keys()

    assert await cli_vault._offer_recovery_key(services, VAULT, ask=True) == 0

    ((_, given),) = services.calls
    assert given["label"] == label and given["vault_id"] == VAULT
    said = capsys.readouterr()
    assert "THE LINE" in said.out
    # A personal vault: what its key cannot do yet is said before it is made.
    assert "cannot yet open a personal vault with it after an identity reset" in said.err


@pytest.mark.parametrize("ask, typed", [(True, "\n"), (True, "n\n"), (False, "y\n")],
                         ids=["enter", "no", "nobody to ask"])
@pytest.mark.asyncio
async def test_without_a_yes_one_line_says_how(switched_on, monkeypatch, capsys, ask, typed):
    monkeypatch.setattr(cli_vault.sys, "stdin", Terminal(typed))
    services = Keys()

    assert await cli_vault._offer_recovery_key(services, VAULT, ask=ask) == 0

    printed = capsys.readouterr()
    command = f'servonaut vault escrow setup --vault {VAULT} --label "Recovery key"'
    assert not services.calls and printed.out == "" and command in printed.err
    assert parser().parse_args(["vault", "escrow", "setup", "--vault", VAULT, "--label", "Recovery key"])


@pytest.mark.parametrize("options, at_terminal, said", [
    (["rotate", "--vault", VAULT], True, True),
    (["rotate", "--vault", VAULT], False, False),
    (["escrow", "setup", "--vault", VAULT, "--label", "a"], True, False),
    (["upgrade", "--vault", VAULT], True, False),
], ids=["terminal", "no terminal", "setup", "upgrade"])
@pytest.mark.asyncio
async def test_what_is_owed_is_said_at_a_terminal_only(
    switched_on, monkeypatch, capsys, options, at_terminal, said,
):
    stream = Terminal if at_terminal else io.StringIO
    monkeypatch.setattr(cli_vault.sys, "stdin", stream())
    monkeypatch.setattr(cli_vault.sys, "stderr", errors := stream())
    args = parser().parse_args(["vault", *options])

    await cli_vault._say_recovery_reminders(Keys(), args)

    assert ("REMINDER" in errors.getvalue()) is said


@pytest.mark.parametrize("prefix", ["SVRK1", "SVTR1", "SVTR2"])
def test_the_fixed_first_group_is_never_typed_back(monkeypatch, prefix):
    asked: list[int] = []
    offered: list[list[int]] = []

    class Every:
        def __init__(self, pair: tuple[int, int] | None) -> None:
            self.pair = pair

        def sample(self, population: list[int], count: int) -> list[int]:
            offered.append(list(population))
            return list(self.pair or population[:count])

    groups = [prefix, *(f"GRP{index:02d}" for index in range(11))]
    monkeypatch.setattr(cli_vault.sys, "stdin", Terminal())
    monkeypatch.setattr(cli_vault, "_ask_recovery_group", lambda number, _group: asked.append(number) or True)
    for pair in combinations(range(1, len(groups)), 2):
        monkeypatch.setattr(cli_vault.secrets, "SystemRandom", lambda pair=pair: Every(pair))
        assert cli_vault._confirm_recovery_key("-".join(groups)) is True
    # Group 1 as a person counts it is the fixed one.
    assert 1 not in asked and all(population == list(range(1, len(groups))) for population in offered)


@pytest.mark.parametrize("code, said", [(0, True), (1, False)], ids=["went through", "failed"])
@pytest.mark.asyncio
async def test_a_reminder_follows_only_what_went_through(switched_on, monkeypatch, code, said):
    monkeypatch.setattr(cli_vault.sys, "stdin", Terminal())
    monkeypatch.setattr(cli_vault.sys, "stderr", errors := Terminal())
    args = parser().parse_args(["vault", "rotate", "--vault", VAULT])

    async def run() -> int:
        return code

    assert await cli_vault._then_remind(Keys(), args, run) == code
    assert ("REMINDER" in errors.getvalue()) is said


class Failing(Keys):
    async def rotate(self, **_given: Any) -> dict:
        raise ConnectionError("gone")


@pytest.mark.asyncio
async def test_after_a_network_failure_nothing_else_is_asked_of_the_service(switched_on, monkeypatch):
    monkeypatch.setattr(cli_vault.sys, "stdin", Terminal("y\n"))
    monkeypatch.setattr(cli_vault.sys, "stderr", errors := Terminal())
    services = Failing()
    monkeypatch.setattr(cli_vault, "_services", lambda: services)

    async def resolved(_services: Any, reference: str) -> str:
        return reference

    monkeypatch.setattr(cli_vault, "_vault_id", resolved)

    assert await cli_vault._handle(parser().parse_args(["vault", "rotate", "--vault", VAULT, "--yes"])) != 0
    assert "REMINDER" not in errors.getvalue()


@pytest.mark.parametrize("options", [(), ("--json",), ("--dry-run",)], ids=["plain", "json", "dry-run"])
def test_a_vault_that_has_the_newer_format_is_nothing_to_do(switched_on, capsys, options):
    async def done(**_given: Any) -> Any:
        raise upgrade.AlreadyUpgraded("The vault was not upgraded: this vault has the newer format already.")

    services = SimpleNamespace(review_upgrade=done, upgrade_vault=done)
    args = parser().parse_args(["vault", "upgrade", "--vault", VAULT, *options])

    assert asyncio.run(cli_vault._upgrade(services, args, "--json" in options)) == 0

    said = capsys.readouterr()
    if "--json" in options:
        assert json.loads(said.out) == {"vault_id": VAULT, "upgraded": False, "already_upgraded": True}
    else:
        assert said.out == "Nothing to do: this vault already uses the new vault format.\n" and said.err == ""


def test_the_refusal_of_a_second_upgrade_is_that_kind():
    refused = upgrade._plain(format_upgrade.StepRefused("already_upgraded"))

    assert isinstance(refused, upgrade.AlreadyUpgraded) and "newer format already" in str(refused)
    assert not isinstance(upgrade._plain(format_upgrade.StepRefused("review_changed")), upgrade.AlreadyUpgraded)
