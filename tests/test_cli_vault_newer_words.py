"""Command line words that only the newer vault format has."""
from __future__ import annotations

import argparse
from typing import Any

import pytest

from servonaut.cli import vault as cli_vault
from servonaut.services.format2_switch import Format2Switch

ON = Format2Switch(True, usable=lambda: True)
OFF = Format2Switch(False)


def _commands(monkeypatch, switch) -> argparse._SubParsersAction:
    monkeypatch.setattr(cli_vault, "release_switch", lambda: switch)
    parser = argparse.ArgumentParser()
    cli_vault.add_vault_parser(parser.add_subparsers())
    (vault,) = [action for action in parser._actions if isinstance(action, argparse._SubParsersAction)]
    return next(
        action for action in vault.choices["vault"]._actions if isinstance(action, argparse._SubParsersAction))


def _help(commands: argparse._SubParsersAction, *names: str) -> str:
    for name in names[:-1]:
        commands = next(
            action for action in commands.choices[name]._actions if isinstance(action, argparse._SubParsersAction))
    return next(choice.help for choice in commands._choices_actions if choice.dest == names[-1])


@pytest.mark.parametrize(("command", "newer", "older"), [
    (("recovery-key",), "Manage the identity recovery key.", "Manage the recovery key."),
    (("recovery-key", "rotate"), "Replace the identity recovery key.", "Replace the recovery key."),
    (("rotate",), "Change the vault key.", "Rotate a vault encryption version."),
    (("escrow",), "Manage a vault's recovery keys.", "Manage a vault's offline recovery keys."),
])
def test_help_names_the_two_kinds_of_recovery_key(monkeypatch, command, newer, older):
    assert _help(_commands(monkeypatch, ON), *command) == newer
    assert _help(_commands(monkeypatch, OFF), *command) == older


def _vault(kind: str = "team", **more: Any) -> dict[str, Any]:
    return {
        "vault_id": "22222222-2222-4222-8222-222222222222", "kind": kind, "name": "Team vault", "format": 2,
        "counts": {}, "my_grant": {"version": 1, "update_required": True}, **more}


def test_a_service_that_asks_a_current_app_to_update_is_named_as_its_fault(capsys):
    cli_vault._print_vaults([_vault()], None, ON)

    said = capsys.readouterr().out
    assert "service fault" in said and "needs an update" not in said
    assert ('The Servonaut service describes the team vault "Team vault" in a way that does not fit this version '
            "of Servonaut. That is a fault of the service, not of this computer.") in said
    assert "contact support at https://" in said


def test_the_personal_vault_is_called_that(capsys):
    cli_vault._print_vaults([_vault("personal")], None, ON)

    assert "describes your personal vault in a way" in capsys.readouterr().out


def test_the_rows_of_json_are_marked_as_the_fault_they_are():
    (row,) = cli_vault._vault_records([_vault()], ON)

    assert row["service_fault"] is True and "needs_app_update" not in row


def test_with_the_newer_format_off_the_list_is_as_before(capsys):
    cli_vault._print_vaults([_vault()], None, OFF)
    (row,) = cli_vault._vault_records([_vault()], OFF)

    assert "fault" not in capsys.readouterr().out
    assert "service_fault" not in row


def test_a_later_format_still_needs_an_update(capsys):
    later = _vault(format=3)

    cli_vault._print_vaults([later], None, ON)
    (row,) = cli_vault._vault_records([later], ON)

    assert "needs an update" in capsys.readouterr().out
    assert row["needs_app_update"] is True and "service_fault" not in row
