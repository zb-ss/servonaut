"""Every way a service sentence gets onto a Vault screen goes through the words in the app."""
from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.screens._vault_command_words import failure_words, newer_on, said_words
from servonaut.services import format2_switch
from servonaut.services.vault.errors import VaultUserError, vault_failure_reason

from tests._async_bounds import wait_until
from tests.test_vault_blocked_screen import _personal, _text
from tests.test_vault_screen import _OnboardingService, _StyledVaultHost

SCREENS = Path(__file__).resolve().parents[1] / "src" / "servonaut" / "screens"
#: Where a direct call is right, and why.
EXEMPT = {
    "_vault_command_words.py": "the one place that reads the reason",
    "_vault_bind.py": "shared with the server lists, which are not the Vault screen",
    "vault_upgrade.py": "still to be wired",
}
#: Service functions whose sentence may name a command: shown through the words only.
SENTENCES = ("grant_summary", "rotation_summary", "ssh_rotation_failure")
WORDS = ("app_sentence", "said_words")


def _vault_screens() -> list[Path]:
    return sorted(path for path in SCREENS.glob("*vault*.py") if path.name not in EXEMPT)


def _name(call: ast.Call) -> str:
    return getattr(call.func, "id", getattr(call.func, "attr", ""))


def _calls(path: Path) -> list[ast.Call]:
    return [node for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if isinstance(node, ast.Call)]


def test_no_vault_screen_reads_a_reason_past_the_words() -> None:
    direct = [f"{path.name}:{call.lineno}" for path in _vault_screens() for call in _calls(path)
              if _name(call) == "vault_failure_reason"]

    assert not direct, "use failure_reason()/failure_words(), which name the button: " + ", ".join(direct)


def test_every_summary_of_a_service_is_shown_through_the_words() -> None:
    past = []
    for path in _vault_screens():
        calls = _calls(path)
        inside = {id(node) for call in calls if _name(call) in WORDS
                  for argument in call.args for node in ast.walk(argument)}
        past += [f"{path.name}:{call.lineno}" for call in calls
                 if _name(call) in SENTENCES and id(call) not in inside]

    assert not past


def test_the_exempt_files_are_there() -> None:
    assert all((SCREENS / name).is_file() for name in EXEMPT)


_FAILURES = [
    VaultUserError("run `servonaut vault grants process` and try again"),
    VaultUserError("The vault key was not changed. Run `servonaut vault rotate --vault v-1`."),
    VaultUserError("nothing was removed"),
]


def _app(names: tuple[str, ...] = ()) -> Any:
    return SimpleNamespace(
        vault_command_service=None, screen_stack=[object(), SimpleNamespace(vault_names=lambda: list(names))])


@pytest.mark.parametrize("error", _FAILURES, ids=["command", "after-a-sentence", "no-command"])
def test_with_the_newer_format_off_not_a_character_changes(monkeypatch, error) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", False)

    assert failure_words(_app(), error) == vault_failure_reason(error)
    assert said_words(_app(), str(error)) == str(error) and not newer_on(_app())


def test_with_it_on_the_reason_names_the_button_and_leaves_a_name_alone(monkeypatch) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)
    hostile = "x `servonaut vault rotate` y"

    said = failure_words(_app(), _FAILURES[0])
    assert "Process grants" in said and "servonaut" not in said
    named = said_words(_app((hostile,)), f"the vault {hostile} is closed: run `servonaut vault grants process`")
    assert hostile in named and "choose Process grants" in named


class _Refusing(_OnboardingService):
    async def list_vaults(self) -> list[dict[str, Any]]:
        raise VaultUserError("run `servonaut vault grants process` first")


@pytest.mark.asyncio
@pytest.mark.parametrize("ready", [False, True], ids=["off", "on"])
async def test_the_vault_screen_says_a_failure_in_the_apps_words(monkeypatch, ready) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", ready)
    app = _StyledVaultHost(_Refusing(vaults=[_personal()]))
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: "first" in _text(app.screen, "#vault_status"))
        await pilot.pause()
        status = _text(app.screen, "#vault_status")

        assert ("choose Process grants first" in status) is ready
        assert ("run `servonaut vault grants process` first" in status) is not ready
