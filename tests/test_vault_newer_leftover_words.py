"""With the newer vault format on, no sentence keeps a word of the older one.

A recovery key is named by what it opens, and a button is named where the screen has it.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from servonaut.screens._vault_blocked import (
    blocked_sentence,
    state_word,
    unfinished_sentence,
    unopenable_sentence,
)
from servonaut.screens._vault_reset import replaced_recovery_key_message
from servonaut.screens.vault import VaultScreen
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault.team_vault_client import VaultRecoveryUnfinished
from servonaut.services.vault.app_keys import PersonalVaultUnopenable
from tests._async_bounds import wait_until
from tests.test_cli_vault_newer_words import OFF, ON, _commands, _help
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _Service, _ready

pytestmark = pytest.mark.usefixtures("navigation_open")

_SCREENS = Path(__file__).resolve().parents[1] / "src" / "servonaut" / "screens"
_VAULT_ID = "22222222-2222-4222-8222-222222222222"


def _switched(on: bool) -> _Service:
    service = _Service()
    service.vaults = SimpleNamespace(_switch=Format2Switch(on, usable=lambda: True))
    return service


@pytest.mark.asyncio
@pytest.mark.parametrize(("on", "vault_key", "own_key"), [
    (True, "Change vault key", "Replace identity recovery key"),
    (False, "Rotate vault key", "Rotate recovery key"),
])
async def test_the_key_help_uses_the_words_of_the_buttons(on, vault_key, own_key) -> None:
    app = _StyledVaultHost(_switched(on))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        await pilot.pause()
        described = {key: screen._bindings.get_bindings_for_key(key)[0].description for key in ("R", "K")}

        assert described == {"R": vault_key, "K": own_key}
        answers = [b.description for key in ("R", "K") for b in screen._bindings.get_bindings_for_key(key)[1:]]
        assert answers == [""]  # what "R" says to a member is no action of its own
        declared = {binding.key: binding.description for binding in VaultScreen.BINDINGS if binding.description}
        assert (declared["R"], declared["K"]) == ("Rotate vault key", "Rotate recovery key")

    # Another screen of the same class starts with the class's words again.
    second = VaultScreen()
    assert [second._bindings.get_bindings_for_key(key)[0].description for key in ("R", "K")] == [
        "Rotate vault key", "Rotate recovery key"]


def test_the_state_word_says_which_recovery_key() -> None:
    assert state_word("recovery_key", newer=True) == "vault recovery key only"
    assert state_word("recovery_key") == "recovery key only"
    assert state_word("open", newer=True) == "open"


@pytest.mark.parametrize("problem", ["start_over", "keep_vault_recovery_key"])
def test_a_refused_personal_vault_names_the_vault_recovery_key(problem) -> None:
    refused = PersonalVaultUnopenable(problem, "x")

    assert "vault recovery key" in unopenable_sentence(refused, newer=True)
    assert "vault recovery key" not in unopenable_sentence(refused)


def test_every_screen_says_which_position_it_is_in() -> None:
    worded = {"unopenable_sentence", "unfinished_sentence", "state_word", "replaced_recovery_key_message"}
    calls = []
    for path in _SCREENS.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") in worded:
                calls.append((path.name, node.func.id, [keyword.arg for keyword in node.keywords]))

    assert {name for _path, name, _keywords in calls} == worded
    assert [(path, name) for path, name, keywords in calls if "newer" not in keywords] == []


def _team(role: str = "owner") -> dict:
    return {"vault_id": _VAULT_ID, "kind": "team", "name": "Team vault", "my_role": role, "my_grant": None}


def test_the_owner_is_sent_to_the_button_that_recovers() -> None:
    said = blocked_sentence("team_escrow", _team(), str, newer=True)

    # The next-step line beside it names the button.
    assert said.endswith("can be opened with its printed vault recovery key.") and "`servonaut" not in said


def test_without_the_button_the_command_stays() -> None:
    for role, newer in (("admin", True), ("owner", False)):
        said = blocked_sentence("team_escrow", _team(role), str, newer=newer)

        assert f"servonaut vault escrow recover --vault {_VAULT_ID}" in said


def test_the_key_change_after_a_reported_holder_names_the_button() -> None:
    vault = {**_team(), "access_recovery": {"state": "held_by_member", "member_user_ids": [1]}}

    newer = blocked_sentence("holder_needs_support", vault, str, newer=True)
    older = blocked_sentence("holder_needs_support", vault, str)

    assert "choose Change vault key right away" in newer and "`servonaut" not in newer
    assert "`servonaut vault rotate --vault" in older


def test_an_unfinished_recovery_names_the_button() -> None:
    newer = unfinished_sentence(_VAULT_ID, waiting=False, newer=True)

    assert newer.endswith("Choose Recover this vault to finish.") and "vault recovery key" in newer
    assert "`servonaut vault escrow recover --vault" in unfinished_sentence(_VAULT_ID, waiting=False)


@pytest.mark.parametrize("refused", [True, False])
def test_a_failed_replacement_names_the_identity_recovery_key(monkeypatch, refused) -> None:
    monkeypatch.setattr("servonaut.screens._vault_reset.request_was_refused", lambda _exc: refused)

    assert "identity recovery key" in replaced_recovery_key_message(OSError(), newer=True)
    assert "identity recovery key" not in replaced_recovery_key_message(OSError())


@pytest.mark.asyncio
@pytest.mark.parametrize("on", [True, False])
async def test_the_screen_passes_its_position_on(on) -> None:
    app = _StyledVaultHost(_switched(on))
    async with app.run_test(size=(160, 50)):
        screen = await _ready(app)
        screen._report_vault_failure(str, VaultRecoveryUnfinished(_VAULT_ID, OSError("stopped")))
        await wait_until(lambda: "recovered with" in screen._status_raw)

        assert ("Choose Recover this vault" in screen._status_raw) is on



@pytest.mark.parametrize(("command", "newer", "older"), [
    (("recover",), "Restore a device with the identity recovery key.", "Restore a device with the recovery key."),
    (("escrow", "setup"), "Create a vault recovery key.", "Create an offline escrow recovery key."),
    (("escrow", "recover"), "Recover a locked sole-owner vault with a vault recovery key.",
     "Recover a locked sole-owner vault with an escrow key."),
])
def test_command_help_says_which_recovery_key(monkeypatch, command, newer, older) -> None:
    assert _help(_commands(monkeypatch, ON), *command) == newer
    assert _help(_commands(monkeypatch, OFF), *command) == older


def _option_help(commands, path: tuple[str, ...], option: str) -> str:
    parser = commands.choices[path[0]]
    for name in path[1:]:
        parser = next(a for a in parser._actions if getattr(a, "choices", None) and name in a.choices).choices[name]
    return next(action.help for action in parser._actions if option in action.option_strings)


@pytest.mark.parametrize(("path", "option", "newer", "older"), [
    (("setup",), "--yes", "identity recovery key display", "recovery-key display"),
    (("delete",), "--unverified", "stops a change of the vault key", "stops a key rotation"),
])
def test_option_help_says_which_key(monkeypatch, path, option, newer, older) -> None:
    assert newer in _option_help(_commands(monkeypatch, ON), path, option)
    assert older in _option_help(_commands(monkeypatch, OFF), path, option)


def test_no_help_text_keeps_a_word_of_the_older_format(monkeypatch) -> None:
    def walk(action):
        for name, parser in action.choices.items():
            yield parser.format_help()
            for child in parser._actions:
                if isinstance(getattr(child, "choices", None), dict):
                    yield from walk(child)

    text = " ".join(" ".join(walk(_commands(monkeypatch, ON))).split())
    plain = re.sub(r"(identity|vault) recovery key|recovery keys", "", text)

    assert "recovery key" not in plain and "recovery-key display" not in plain
    assert "key rotation" not in plain
