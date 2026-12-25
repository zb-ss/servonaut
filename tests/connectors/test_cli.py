"""``servonaut connector run``, ``list`` and ``remove``."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

import servonaut
from servonaut.cli import connector as connector_cli
from servonaut.cli.connector import add_connector_parser, handle_connector_command
from servonaut.config.accounts import account_cache_path
from servonaut.config.manager import ConfigManager
from servonaut.connectors import host as host_module
from servonaut.connectors.limits import limits_from
from servonaut.connectors.store import ConnectorStore, default_root
from servonaut.mcp.tool_schemas import TOOL_SCHEMAS
from servonaut.services.cache_service import CacheService

from .session_setup import HOSTILE
from .test_registration import _MANIFEST, _forget

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX only")


@pytest.fixture(autouse=True)
def _clean():
    _forget()
    yield
    _forget()


class _Cli:
    """The command with a config file of its own."""

    def __init__(self, tmp_path: Path, monkeypatch, capsys) -> None:
        self.folder = tmp_path / "connector"
        self.folder.mkdir()
        self.config_path = tmp_path / "config.json"
        self.starts = tmp_path / "starts"
        self._capsys = capsys
        self._monkeypatch = monkeypatch
        self.manifest()
        self.python = self.script("good")

    def manifest(self, old: str = "", new: str = "") -> None:
        text = _MANIFEST.format(family="hostile", title="Hostile")
        (self.folder / "connector.toml").write_text(text.replace(old, new) if old else text)

    def script(self, case: str) -> str:
        """An interpreter that answers the version check and runs the connector."""
        path = self.folder / f"python-{case}"
        real = shlex.quote(sys.executable)
        hostile = shlex.join((sys.executable, str(HOSTILE), case))
        path.write_text(
            "#!/bin/sh\n"
            f'case "$*" in *version_info*) exec {real} "$@";; esac\n'
            f"echo started >> {shlex.quote(str(self.starts))}\n"
            f"HOSTILE_STARTS=1 exec {hostile}\n"
        )
        path.chmod(0o700)
        return str(path)

    def typed(self, *answers: str) -> None:
        """Answers at a terminal."""
        remaining = list(answers)
        self._monkeypatch.setattr("builtins.input", lambda prompt="": remaining.pop(0))
        self._monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)

    def __call__(self, *words: str):
        parser = argparse.ArgumentParser()
        parser.add_argument("--config")
        add_connector_parser(parser.add_subparsers(dest="subcommand"))
        args = parser.parse_args(["--config", str(self.config_path), "connector", *words])
        code = handle_connector_command(args)
        printed = self._capsys.readouterr()
        return code, printed.out + printed.err

    def run(self, *words: str, case: str = ""):
        python = self.script(case) if case else self.python
        return self("run", str(self.folder), "--python", python, *words)

    @property
    def accounts(self):
        providers = ConfigManager(self.config_path).get().connectors.providers
        return [account for section in providers for account in section.accounts]

    @property
    def records(self):
        return ConnectorStore(default_root(), 5).records()


@pytest.fixture
def cli(tmp_path, monkeypatch, capsys):
    return _Cli(tmp_path, monkeypatch, capsys)


# -- run --------------------------------------------------------------------------


def test_run_reports_and_saves_nothing(cli, tmp_path):
    code, text = cli.run()
    assert code == 0, text
    assert "Hostile (unreviewed), acme/hostile 1.0.0" in text
    assert "Contacts, by its own account: example.test" in text
    assert "srv-1" in text and "Servers: 1" in text and "No findings." in text
    assert "Started in" in text
    assert cli.records == [] and cli.accounts == [] and not cli.config_path.exists()
    assert not (default_root() / "homes").exists()
    assert host_module.host_if_started() is None


@pytest.mark.parametrize("given, shown", [
    (("--set", "api_url=https://api.example.test:8443/v1"), "api.example.test"),
    ((), "no address"),
])
def test_run_shows_the_host_of_an_address_setting(cli, given, shown):
    path = cli.folder / "connector.toml"
    text = path.read_text().replace('hosts = ["example.test"]', 'hosts = ["{api_url}"]')
    path.write_text(
        text + '[[settings]]\nkey = "api_url"\nlabel = "API"\nkind = "url"\n'
        'env = "HOSTILE_URL"\n'
    )
    code, text = cli.run(*given)
    assert code == 0, text
    assert f"Contacts, by its own account: {shown}\n" in text
    assert "{api_url}" not in text


def test_run_tells_the_author_about_a_tool_agents_would_not_get(cli, monkeypatch):
    monkeypatch.setitem(TOOL_SCHEMAS, "hostile_resize", TOOL_SCHEMAS["whoami"])
    path = cli.folder / "connector.toml"
    text = path.read_text().replace('"power.reboot"]', '"power.reboot", "tools"]')
    path.write_text(text + '[[tools]]\nname = "resize"\neffect = "read"\n')

    code, printed = cli.run()

    assert code == 1, printed
    assert "Contract finding: The tool 'hostile_resize' of Hostile is not offered" in printed


@pytest.mark.parametrize("case, expected", [
    ("bad_record", "Contract finding:"),
    ("exit_on_start", "Failed: Hostile did not start."),
    ("lie_family", "Failed:"),
])
def test_run_fails_on_a_connector_that_is_wrong(cli, case, expected):
    code, text = cli.run(case=case)
    assert code == 1 and expected in text
    if case == "exit_on_start":
        assert "it wrote: missing a library" in text


@pytest.mark.parametrize("case, finding", [
    ("not_complete", False), ("no_complete", True), ("odd_complete", True),
])
def test_run_says_why_a_listing_is_incomplete(cli, case, finding):
    code, text = cli.run(case=case)
    assert "Servers: 1\nIncomplete: a page did not say \"complete\": true, so the app "\
        "shows these servers but does not save them.\n" in text
    assert code == (1 if finding else 0), text
    assert ('has no "complete" that is true or false' in text) is finding


def test_the_title_is_marked_once(cli):
    cli.typed("hostile")
    text = cli.run("--keep")[1] + cli("list")[1] + cli("list", "--json")[1]
    assert "Added Hostile (unreviewed)." in text
    assert "(unreviewed) (unreviewed)" not in text


def test_run_warns_about_a_slow_start(cli, monkeypatch):
    # Below what the config accepts, so that the fake counts as slow.
    monkeypatch.setattr(
        connector_cli, "limits_from",
        lambda config: replace(limits_from(config), slow_start_warning_seconds=0.001),
    )
    assert "Warning: it starts slowly." in cli.run()[1]


@pytest.mark.parametrize("old, new, expected", [
    ('python = ">=3.10"', 'python = ">=3.99"', "needs Python 3.99 or newer"),
    ("contract = 1", "contract = 2", "needs a newer version of Servonaut"),
    ("contract = 1", "contract = ", "not valid TOML"),
])
def test_run_refuses_before_anything_starts(cli, old, new, expected):
    cli.manifest(old, new)
    code, text = cli.run()
    assert code == 1 and expected in text
    assert not cli.starts.exists()


def test_a_secret_on_the_command_line_is_refused(cli):
    code, text = cli.run("--set", "token=made-up-token")
    assert code == 1 and "Don't put the secret" in text and "made-up-token" not in text
    assert not cli.starts.exists()
    code, text = cli.run("--set", "nothing=1")
    assert code == 1 and "the settings here are: token" in text


def test_a_required_secret_is_asked_for_and_not_shown(cli, monkeypatch):
    cli.manifest('kind = "secret"', 'kind = "secret"\nrequired = true')
    code, text = cli.run()
    assert code == 1 and "--set token=$NAME" in text
    cli.typed()
    monkeypatch.setattr("getpass.getpass", lambda prompt: "made-up-token")
    code, text = cli.run(case="echo_secret")
    assert "made-up-token" not in text
    assert cli.starts.exists()


# -- run --keep -------------------------------------------------------------------


def test_keep_adds_the_connector_after_the_typed_name(cli, monkeypatch):
    monkeypatch.setenv("MADE_UP_TOKEN", "made-up-token")
    cli.typed("hostile")
    code, text = cli.run("--set", "token=$MADE_UP_TOKEN", "--label", "lab", "--keep")
    assert code == 0, text
    assert "Servonaut has not reviewed this copy." in text and "Added Hostile" in text
    (record,) = cli.records
    assert (record.family, record.path, record.origin) == (
        "hostile", str(cli.folder), "folder",
    )
    (account,) = cli.accounts
    assert account.label == "lab" and account.secrets == {"token": "$MADE_UP_TOKEN"}
    assert len(account.uid) == 32
    cli.typed("hostile")
    assert cli.run("--label", "lab", "--keep")[0] == 0
    assert [item.uid for item in cli.accounts] == [account.uid]


@pytest.mark.parametrize("words, case, answer, expected", [
    ((), "", "host", "Nothing was saved."),
    ((), "exit_on_start", "hostile", "did not work, so it was not added"),
    (("--label", "ovh"), "", "hostile", "already used"),
])
def test_keep_saves_nothing_when_refused(cli, words, case, answer, expected):
    cli.typed(answer)
    code, text = cli.run(*words, "--keep", case=case)
    assert code == 1 and expected in text
    assert cli.records == [] and cli.accounts == []


# -- list and remove ------------------------------------------------------------------


def _added(cli) -> None:
    cli.typed("hostile")
    code, text = cli.run("--label", "lab", "--keep")
    assert code == 0, text


def test_list_shows_connectors_accounts_and_problems(cli):
    assert cli("list") == (0, "No connector is added.\n")
    _added(cli)
    code, text = cli("list")
    assert code == 0 and "hostile  Hostile 1.0.0 (unreviewed)" in text
    assert f"folder: {cli.folder}" in text and "account lab: ready" in text
    os.unlink(cli.python)
    report = json.loads(cli("list", "--json")[1])
    assert report["connectors"][0]["accounts"] == [
        {"label": "lab", "state": "interpreter_missing"},
    ]
    assert [item["code"] for item in report["problems"]] == ["interpreter_missing"]


def test_remove_takes_the_accounts_and_leaves_the_folder(cli):
    _added(cli)
    uid = cli.accounts[0].uid
    home = default_root() / "homes" / "hostile" / uid
    home.mkdir(parents=True, exist_ok=True)
    base = Path(CacheService.CACHE_PATH).with_name("hostile_cache.json")
    cache = Path(account_cache_path(str(base), "lab")).expanduser()
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text("{}")
    before = sorted(path.name for path in cli.folder.iterdir())
    cli.typed("host")
    assert cli("remove", "hostile")[0] == 1
    assert cli.records and cli.accounts and home.exists()
    cli.typed("hostile")
    code, text = cli("remove", "hostile")
    assert code == 0 and "was not touched" in text
    assert cli.records == [] and cli.accounts == []
    assert not home.exists() and not cache.exists()
    assert sorted(path.name for path in cli.folder.iterdir()) == before


def test_remove_can_keep_the_settings(cli):
    _added(cli)
    assert cli("remove", "hostile", "--keep-settings", "--yes")[0] == 0
    assert cli.records == [] and len(cli.accounts) == 1


def test_remove_needs_a_name_it_knows_and_a_yes(cli, monkeypatch):
    code, text = cli("remove", "nothing", "--yes")
    assert code == 1 and "no connector named" in text
    _added(cli)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    code, text = cli("remove", "hostile")
    assert code == 1 and "--yes" in text and cli.records


# -- the program ----------------------------------------------------------------------


def _servonaut(tmp_path: Path, *words: str) -> subprocess.CompletedProcess:
    source = Path(servonaut.__file__).resolve().parents[1]
    return subprocess.run(
        [sys.executable, "-m", "servonaut.main", *words],
        capture_output=True, text=True, timeout=60, check=False,
        env={"PATH": os.defpath, "HOME": str(tmp_path), "PYTHONPATH": str(source)},
    )


def test_the_command_is_wired_and_not_listed_in_the_help(tmp_path):
    done = _servonaut(tmp_path, "connector", "list")
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout == "No connector is added.\n"
    helped = _servonaut(tmp_path, "--help").stdout
    assert not [line for line in helped.splitlines() if line.strip().startswith("connector ")]
