"""Every way a service sentence gets onto a Vault screen goes through the words in the app."""
from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.screens._vault_command_words import failure_words, newer_on, said_words
from servonaut.screens._vault_recovery_keys_part import made_notes
from servonaut.services import format2_switch
from servonaut.services.vault import upgrade
from servonaut.services.vault.format_upgrade import StepRefused
from servonaut.services.vault.errors import VaultUserError, vault_failure_reason

from tests._async_bounds import wait_until
from tests._vault_upgrade_views import UpgradeService, overview
from tests.test_vault_blocked_screen import _personal, _text
from tests.test_vault_screen import _OnboardingService, _StyledVaultHost
from tests.test_vault_upgrade_screens import _open

SCREENS = Path(__file__).resolve().parents[1] / "src" / "servonaut" / "screens"
#: Where a direct call is right, and why.
EXEMPT = {
    "_vault_command_words.py": "the one place that reads the reason",
    "_vault_bind.py": "shared with the server lists, which are not the Vault screen",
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


# -- the upgrade screen ------------------------------------------------------------

_RUN = "run `servonaut vault grants process` first"
_CHOOSE = "choose Process grants first"


@pytest.fixture
def unworded_blocker(monkeypatch) -> str:
    """A blocker the screen has no words of its own for: the service's sentence is shown."""
    monkeypatch.setitem(StepRefused.texts, "newly_blocked", _RUN)
    return "newly_blocked"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("service", "step"),
    [
        (lambda: UpgradeService(reviews=[VaultUserError(_RUN)]), "blocked"),
        (lambda: UpgradeService(reviews=[upgrade.ChangedMeanwhile(_RUN)]), "unread"),
        (lambda: UpgradeService(reviews=[overview(blockers=("newly_blocked",))]), "blocked"),
        (lambda: UpgradeService(reviews=[overview(marks={2: (_RUN,)})]), "review"),
    ],
    ids=["refused", "changed-meanwhile", "blocker", "mark-on-a-person"],
)
async def test_the_upgrade_review_says_a_service_sentence_in_the_apps_words(unworded_blocker, service, step) -> None:
    async with _open(service()) as opened:
        await opened.at(step)

        assert _CHOOSE in opened.text() and "servonaut vault" not in opened.text()


@pytest.mark.asyncio
async def test_an_upgrade_that_fails_names_the_button() -> None:
    service = UpgradeService()

    async def refuse() -> None:
        raise VaultUserError(_RUN)

    service.after_yes = refuse
    async with _open(service) as opened:
        await opened.say_yes()
        await opened.at("failed")

        assert _CHOOSE in opened.text() and "servonaut vault" not in opened.text()


def _refused_step(code: str) -> VaultUserError:
    """A refused step as the service hands it to the screen."""
    said = VaultUserError(f"The vault was not upgraded: {StepRefused.texts[code]}.")
    said.__cause__ = StepRefused(code)
    return said


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("code", "why", "advice"),
    [
        ("own_keys_missing", "Your own keys for stronger encryption are not on the service yet.",
         "Choose Refresh on the Vault screen, then try again."),
        ("own_keys_damaged", "Your own keys for stronger encryption are damaged at the service.",
         "Choose Refresh on the Vault screen, then try again."),
        ("cannot_upgrade", "Only an owner or admin can upgrade this vault.", ""),
    ],
)
async def test_a_blocker_met_during_the_upgrade_is_said_as_the_blocked_view_says_it(code, why, advice) -> None:
    service = UpgradeService()

    async def refuse() -> None:
        raise _refused_step(code)

    service.after_yes = refuse
    async with _open(service) as opened:
        await opened.say_yes()
        await opened.at("failed")
        said = opened.text()

        assert why in said and advice in said and "Nothing was changed." in said
        assert ("What you can do" in said) is bool(advice)
        assert "servonaut vault" not in said and "was not upgraded" not in said


@pytest.mark.asyncio
async def test_a_refusal_the_screen_has_no_words_for_keeps_the_services_sentence() -> None:
    service = UpgradeService()

    async def refuse() -> None:
        raise _refused_step("review_changed")

    service.after_yes = refuse
    async with _open(service) as opened:
        await opened.say_yes()
        await opened.at("failed")

        assert f"The vault was not upgraded: {StepRefused.texts['review_changed']}." in opened.text()


@pytest.mark.asyncio
@pytest.mark.parametrize("key", ["reported_items_note", "earlier_change", "state_note"])
async def test_a_note_on_the_result_names_the_button(key) -> None:
    async with _open(UpgradeService(result={key: _RUN})) as opened:
        await opened.say_yes()
        await opened.at("done")

        assert _CHOOSE in opened.text() and "servonaut vault" not in opened.text()


@pytest.mark.asyncio
async def test_the_upgrade_screen_tells_the_names_it_holds() -> None:
    async with _open() as opened:
        await opened.at("review")

        assert {"Sam Roe", "sam@example.com", "build workstation", "Office safe"} <= set(opened.screen.vault_names())


def test_the_line_about_all_recovery_keys_names_the_button(monkeypatch) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)

    said = made_notes(_app(), {"recovery_keys_line": _RUN, "notes": [_RUN]}, str)

    assert said == [_CHOOSE, _CHOOSE]
