"""Where the vault can't work, every way in says so before doing anything."""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from textual.app import App
from textual.widgets import Button, Static

from servonaut.cli import ca as cli_ca
from servonaut.cli import memory as cli_memory
from servonaut.cli import vault as cli_vault
from servonaut.screens.vault import VaultScreen
from servonaut.screens._vault_platform_text import vault_unsupported_text
from servonaut.services.memory.custody_errors import custody_code_message, custody_error_message
from servonaut.services.memory.interfaces import VaultCustodyLocked
from servonaut.services.ssh_credentials import VaultCredentialError, vault_lease
from servonaut.services.vault import platform_support
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.identity_store import IdentityStore
from servonaut.widgets.sidebar import is_nav_route_visible

from tests._async_bounds import wait_until


SENTENCE = platform_support.VAULT_UNSUPPORTED_MESSAGE
BOUND = {
    "id": "srv-1", "name": "web-1", "is_shared": True, "team_slug": "devs",
    "credential_binding": {"source": "servonaut_vault"},
}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


@pytest.fixture
def unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(platform_support, "vault_unsupported", lambda: True)


@pytest.fixture
def like_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """Imitate Windows itself, without the POSIX call the vault's custody makes."""
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.delattr(os, "getuid")


def test_only_native_windows_is_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    for platform, expected in (("linux", False), ("darwin", False), ("win32", True)):
        monkeypatch.setattr(sys, "platform", platform)
        assert platform_support.vault_unsupported() is expected


def test_the_screen_and_the_services_say_the_same_sentence() -> None:
    assert vault_unsupported_text() == SENTENCE


def test_no_vault_object_can_be_built_and_nothing_is_written(home: Path, like_windows: None) -> None:
    builders = (
        lambda: IdentityStore(),
        lambda: IdentityStore(home / "keys.json"),
        lambda: VaultCommandService(MagicMock(), MagicMock(), MagicMock()),
        VaultCommandService.from_local_session,
    )
    for build in builders:
        with pytest.raises(platform_support.VaultUnsupportedPlatform) as refused:
            build()
        assert str(refused.value) == SENTENCE
        assert refused.value.code == "vault_unsupported_platform"
    assert list(home.iterdir()) == []


def _main_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="servonaut")
    subparsers = parser.add_subparsers(dest="subcommand")
    cli_vault.add_vault_parser(subparsers)
    cli_ca.add_ca_parser(subparsers)
    return parser


def _command_lines(parser: argparse.ArgumentParser, prefix: list[str]) -> list[list[str]]:
    """One argv for every leaf command below *parser*, required arguments filled in."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return [
                line for name, child in action.choices.items()
                for line in _command_lines(child, [*prefix, name])
            ]
    values: list[str] = []
    for action in parser._actions:
        sample = str(next(iter(action.choices))) if action.choices else "1"
        if action.option_strings and action.required:
            values += [action.option_strings[0], sample]
        elif not action.option_strings and action.nargs not in ("?", "*"):
            values.append(sample)
    return [[*prefix, *values]]


def _every_command() -> list[list[str]]:
    parser = _main_parser()
    groups = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices
    return [line for name in ("vault", "ca") for line in _command_lines(groups[name], [name])]


@pytest.mark.parametrize("argv", _every_command(), ids=" ".join)
def test_every_vault_command_refuses_before_it_starts(
    argv: list[str], home: Path, like_windows: None,
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    built = MagicMock()
    prompted = MagicMock(side_effect=AssertionError("nothing may be asked"))
    monkeypatch.setattr(cli_vault, "_service_factory", built)
    monkeypatch.setattr(cli_ca, "_service_factory", built)
    monkeypatch.setattr("getpass.getpass", prompted)
    monkeypatch.setattr("builtins.input", prompted)
    args = _main_parser().parse_args(argv)
    handle = cli_vault.handle_vault_command if argv[0] == "vault" else cli_ca.handle_ca_command

    assert handle(args) == 1

    assert capsys.readouterr().err.strip() == SENTENCE
    built.assert_not_called()
    prompted.assert_not_called()
    assert list(home.iterdir()) == []


def test_the_command_list_covers_nested_commands() -> None:
    commands = {" ".join(line[:3]) for line in _every_command()}
    assert {"vault devices approve", "vault import ssh", "vault escrow recover"} <= commands


def test_json_is_one_object_with_the_code(unsupported: None, capsys: pytest.CaptureFixture[str]) -> None:
    args = _main_parser().parse_args(["vault", "status", "--json"])

    assert cli_vault.handle_vault_command(args) == 1

    assert json.loads(capsys.readouterr().out) == {"error": SENTENCE, "code": "vault_unsupported_platform"}


def test_moving_the_memory_key_stops_before_any_question(
    like_windows: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    confirm = MagicMock()
    monkeypatch.setattr(cli_memory, "_confirm_move", confirm)
    args = SimpleNamespace(json=True, skip_memory=False, skip_config=False)

    assert cli_memory._cmd_move_key_to_vault(args) == cli_memory._EXIT_GENERIC_ERROR

    confirm.assert_not_called()
    assert json.loads(capsys.readouterr().out) == {
        "ok": False, "error": SENTENCE, "code": "vault_unsupported_platform",
    }


@pytest.mark.asyncio
async def test_a_bound_server_says_why_its_vault_key_cannot_be_used(unsupported: None) -> None:
    with pytest.raises(VaultCredentialError) as refused:
        await vault_lease(dict(BOUND), None)
    assert str(refused.value) == SENTENCE
    assert await vault_lease({"id": "i-1"}, None) is None


def test_memory_sync_advice_to_use_the_vault_is_replaced(unsupported: None) -> None:
    assert custody_error_message(VaultCustodyLocked("needs_vault_device")) == SENTENCE
    assert custody_code_message("config_key_custody_vault") == SENTENCE
    assert custody_code_message("memory_key_in_use") != SENTENCE


def test_the_relay_starts_without_a_vault(unsupported: None, caplog: pytest.LogCaptureFixture) -> None:
    from servonaut.main import _relay_vault_runtime

    caplog.set_level(logging.INFO)
    assert _relay_vault_runtime(None, None, None, None, None) is None
    assert [r.getMessage() for r in caplog.records] == [SENTENCE]


@pytest.mark.asyncio
async def test_the_app_builds_no_vault_service_and_still_asks_about_the_account(unsupported: None) -> None:
    from servonaut.app import ServonautApp

    api = SimpleNamespace(get=AsyncMock(return_value={"identity": {"id": "x"}}))
    config = SimpleNamespace(vault=SimpleNamespace(request_timeout_seconds=30))
    app = SimpleNamespace(
        vault_command_service=None, api_client=api,
        config_manager=SimpleNamespace(get=lambda: config),
    )

    ServonautApp._build_vault_service(app)

    assert app.vault_command_service is None
    # An account with a vault must never be offered a passphrase key instead.
    assert await ServonautApp._vault_has_remote_identity(app) is True
    api.get.return_value = {"identity": None}
    assert await ServonautApp._vault_has_remote_identity(app) is False


def test_the_route_stays_listed_for_an_account_with_a_vault(unsupported: None) -> None:
    auth = SimpleNamespace(is_authenticated=True, has_feature=lambda name: name == "personal_vault")
    app = SimpleNamespace(auth_service=auth, vault_available=False, vault_command_service=None)

    assert is_nav_route_visible(app, "nav_vault") is True
    assert is_nav_route_visible(app, "nav_ca") is False


class _Host(App):
    vault_available = False
    vault_command_service = None

    def on_mount(self) -> None:
        self.push_screen(VaultScreen())


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (80, 24)])
async def test_the_vault_screen_shows_the_sentence_and_no_controls(
    unsupported: None, size: tuple[int, int],
) -> None:
    app = _Host()

    async with app.run_test(size=size) as pilot:
        await wait_until(lambda: isinstance(app.screen, VaultScreen) and app.screen.is_mounted)
        screen = app.screen
        assert str(screen.query_one("#vault_unsupported", Static).render()) == SENTENCE
        assert not screen.query("#vault_content Button")
        for button in screen.query(Button):
            assert not str(button.id).startswith("vault_")
        await pilot.press("r", "s", "v", "e", "d", "g", "i", "m")
        await pilot.pause()
        assert app.screen is screen
        assert not [b for b in screen.active_bindings.values() if b.binding.action == "refresh"]


def test_the_snapshot_screen_says_why_instead_of_asking_to_move_the_key(unsupported: None) -> None:
    from servonaut.screens.snapshot_manager import SnapshotManagerScreen

    screen = MagicMock(spec=SnapshotManagerScreen)
    screen._moving_key = False
    screen.app = MagicMock()

    SnapshotManagerScreen.action_move_key_to_vault(screen)

    screen.app.push_screen.assert_not_called()
    assert screen.notify.call_args.args == (SENTENCE,)
