"""The upgrade of a vault on the command line."""

from __future__ import annotations

import argparse
import io
from types import SimpleNamespace
from typing import Any

import pytest

from tests.format2_position import only_off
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
