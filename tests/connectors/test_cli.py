"""``servonaut connector run``, ``list`` and ``remove``."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

import servonaut
from servonaut.cli import connector as connector_cli
from servonaut.cli.connector import add_connector_parser, handle_connector_command
from servonaut.config.accounts import account_cache_path
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import CustomServer, HiddenCustomServer
from servonaut.connectors import accounts
from servonaut.connectors.hand_added import (
    dismissed_key,
    dismissed_parts,
    hidden_custom_ids,
)
from servonaut.connectors import host as host_module
from servonaut.connectors.launch import system_variables
from servonaut.connectors.limits import limits_from
from servonaut.connectors.store import (
    ConnectorStore,
    IndexInstall,
    default_root,
    index_record,
)
from servonaut.connectors.suite import project
from servonaut.mcp.tool_schemas import TOOL_SCHEMAS
from servonaut.services.cache_service import CacheService
from servonaut.services.custom_server_service import CustomServerService

from .session_setup import child_environment, hostile_environment
from .test_registration import _MANIFEST, _forget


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
        self._environments: dict = {}
        self.manifest()
        self.python = self.script("good")

    def manifest(self, old: str = "", new: str = "") -> None:
        text = _MANIFEST.format(family="hostile", title="Hostile")
        (self.folder / "connector.toml").write_text(text.replace(old, new) if old else text)

    def script(self, case: str) -> str:
        """The Python of an environment that runs the connector as *case*."""
        root = self.folder.parent / f"env-{case}"
        if root not in self._environments:
            self._environments[root] = hostile_environment(root, case, str(self.starts))
        return self._environments[root]

    def typed(self, *answers: str) -> None:
        """Answers at a terminal."""
        remaining = list(answers)
        self.answered_by(lambda: remaining.pop(0) + "\n")

    def answered_by(self, read_line) -> None:
        """At a terminal, *read_line* gives the next typed line."""
        self._monkeypatch.setattr(sys.stdin, "readline", lambda *_limit: read_line(), raising=False)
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


def test_run_asks_the_version_with_what_a_connector_gets(cli, monkeypatch):
    monkeypatch.setenv("LANG", "C")
    seen, real = [], subprocess.run

    def recorded(command, **options):
        seen.append(options["env"])
        return real(command, **options)

    monkeypatch.setattr(project.subprocess, "run", recorded)
    assert cli.run()[0] == 0
    assert seen == [system_variables(os.environ, os.name)]


def test_run_is_not_failed_by_a_folder_that_is_still_in_use(cli, monkeypatch):
    real, kept = os.rmdir, []

    def in_use(path, *args, **kwargs):
        if "servonaut-connector-" in str(path):
            kept.append(str(path))
            raise OSError("in use")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(tempfile, "tempdir", str(cli.folder.parent))
    monkeypatch.setattr(os, "rmdir", in_use)
    code, text = cli.run()
    assert code == 0 and kept, text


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


# -- run --account ----------------------------------------------------------------


def _moved(cli, tmp_path) -> Path:
    moved = tmp_path / "moved"
    shutil.copytree(cli.folder, moved)
    return moved


def test_the_added_folder_runs_an_account_without_a_question(cli, monkeypatch):
    _added(cli)
    cli.typed()
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    code, text = cli.run("--account", "lab")
    assert code == 0, text
    assert "to continue" not in text


@pytest.mark.parametrize("how", ["folder", "Python", "no record"])
def test_saved_settings_go_elsewhere_only_after_the_name(cli, tmp_path, monkeypatch, how):
    _added(cli)
    folder, python = cli.folder, cli.python
    if how == "folder":
        folder = _moved(cli, tmp_path)
    elif how == "Python":
        python = cli.script("slow")
    else:
        ConnectorStore(default_root(), 5).remove("hostile")
    words = ("run", str(folder), "--python", python, "--account", "lab")
    before = cli.starts.read_text()
    cli.typed("hostile")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    code, text = cli(*words)
    assert code == 1 and "at a terminal" in text
    assert "settings saved for the account lab" in text
    cli.typed("host")
    code, text = cli(*words)
    assert code == 1 and "Nothing was run" in text
    assert cli.starts.read_text() == before
    cli.typed("hostile")
    cli(*words)
    assert cli.starts.read_text() != before


def test_another_publisher_gets_no_saved_settings(cli):
    _added(cli)
    cli.manifest("acme/hostile", "mallory/hostile")
    before = cli.starts.read_text()
    cli.typed("hostile")
    code, text = cli.run("--account", "lab")
    assert code == 1 and "`servonaut connector remove hostile` first" in text
    assert cli.starts.read_text() == before


# -- list and remove ------------------------------------------------------------------


def _added(cli) -> None:
    cli.typed("hostile")
    code, text = cli.run("--label", "lab", "--keep")
    assert code == 0, text


def test_keep_needs_a_terminal(cli, monkeypatch):
    cli.typed("hostile")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    code, text = cli.run("--keep")
    assert code == 1 and "at a terminal" in text
    assert cli.records == [] and not cli.starts.exists()


def test_keep_does_not_hand_the_family_to_another_publisher(cli):
    _added(cli)
    cli.manifest("acme/hostile", "mallory/hostile")
    cli.typed("hostile")
    before = cli.starts.read_text()
    code, text = cli.run("--keep")
    assert code == 1 and "`servonaut connector remove hostile` first" in text
    assert [record.id for record in cli.records] == ["acme/hostile"]
    assert cli.starts.read_text() == before


def test_keep_says_what_changes_and_who_gets_it(cli, tmp_path):
    _added(cli)
    old = cli.python
    moved = tmp_path / "moved"
    shutil.copytree(cli.folder, moved)
    cli.folder = moved
    cli.typed("hostile")
    code, text = cli("run", str(moved), "--python", old, "--label", "second", "--keep")
    assert code == 0, text
    assert "This changes what is run:" in text
    assert f"folder: {tmp_path / 'connector'} -> {moved}" in text
    assert "It gets the settings saved for these accounts: lab" in text


def test_keep_says_when_saved_settings_are_replaced(cli):
    _added(cli)
    replaced = "The settings saved for lab are replaced by the ones given now."
    for label, said in (("second", False), ("LAB", True)):
        cli.typed("hostile")
        code, text = cli.run("--label", label, "--keep")
        assert code == 0, text
        assert (replaced.casefold() in text.casefold()) is said, text


def test_keep_succeeds_when_it_added_the_connector_with_findings(cli):
    cli.typed("hostile")
    code, text = cli.run("--keep", case="no_complete")
    assert "Findings: " in text and "Added Hostile" in text, text
    assert code == 0


def test_keep_says_nothing_about_changes_for_a_new_connector(cli):
    cli.typed("hostile")
    text = cli.run("--keep")[1]
    assert "This changes" not in text and "saved for these accounts" not in text


def test_the_trust_text_says_what_happens_to_a_proxy_password(cli):
    cli.typed("hostile")
    assert "only\n    when the saved account allows it" in cli.run("--keep")[1]


@pytest.mark.parametrize("title", ["Hostile (Official)", "Hetzner Hostile"])
def test_run_tells_the_author_about_a_title(cli, title):
    cli.manifest('title = "Hostile"', f'title = "{title}"')
    code, text = cli.run()
    assert code == 1 and "Give it another title" in text
    assert not cli.starts.exists()


def test_run_uses_the_folders_environment(cli):
    code, text = cli("run", str(cli.folder))
    assert code == 1 and "The folder has no .venv" in text and "-m venv .venv" in text
    assert not cli.starts.exists()
    hostile_environment(cli.folder / ".venv", starts=str(cli.starts))
    code, text = cli("run", str(cli.folder))
    assert code == 0, text
    assert cli.starts.exists()


@pytest.mark.parametrize("linked", [False, pytest.param(True, marks=pytest.mark.skipif(
    sys.platform == "win32", reason="a symbolic link needs a right Windows does not give",
))])
def test_run_refuses_the_apps_own_python(cli, tmp_path, linked):
    python = sys.executable
    if linked:
        python = str(tmp_path / "linked-python")
        os.symlink(sys.executable, python)
    code, text = cli("run", str(cli.folder), "--python", python)
    assert code == 1 and "Python of Servonaut itself" in text
    assert not cli.starts.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows allows no such file name")
def test_remove_cleans_the_folder_it_names(cli, tmp_path):
    named = tmp_path / "odd\x1b[2Jname"
    cli.folder.rename(named)
    cli.folder = named
    _added(cli)
    code, text = cli("remove", "hostile", "--yes")
    assert code == 0 and "was not touched" in text and "\x1b" not in text


def test_list_shows_connectors_accounts_and_problems(cli):
    assert cli("list") == (0, "No connector is added.\n")
    _added(cli)
    code, text = cli("list")
    assert code == 0 and "hostile  Hostile 1.0.0 (unreviewed)" in text
    assert f"added from the folder {cli.folder}" in text and "account lab: ready" in text
    os.unlink(cli.python)
    code, text = cli("list")
    assert "account lab: the Python that runs the connector is missing" in text
    assert "hostile: The Python that runs Hostile is missing." in text
    assert "interpreter_missing" not in text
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


def _chose_about_hand_added(cli) -> None:
    """One hidden entry and one pair kept, for this connector and for another."""

    def change(section) -> None:
        for family in ("hostile", "hostilecloud"):
            section.hidden_custom_servers.append(
                HiddenCustomServer(f"mine-{family}", family, f"{family}:1"))
            section.dismissed_matches.append(dismissed_key("other", family, f"{family}:2"))

    ConfigManager(cli.config_path).update_connectors(change)


def _choices(cli) -> tuple:
    section = ConfigManager(cli.config_path).load().connectors
    return (
        [item.family for item in section.hidden_custom_servers],
        [dismissed_parts(key)[1] for key in section.dismissed_matches],
    )


QUESTION = "Servers you added by hand and hid for it are listed again."


@pytest.mark.parametrize("keep", [False, True])
def test_remove_and_what_was_chosen_about_hand_added_servers(cli, keep):
    _added(cli)
    _chose_about_hand_added(cli)
    cli.typed("hostile")
    words = ["remove", "hostile", *(["--keep-settings"] if keep else [])]
    code, text = cli(*words)
    assert code == 0
    assert (QUESTION in text) is not keep
    both = ["hostile", "hostilecloud"]
    assert _choices(cli) == ((both, both) if keep else (["hostilecloud"], ["hostilecloud"]))


def test_a_hidden_entry_is_listed_again_after_the_removal(cli):
    _added(cli)
    own = CustomServer(name="mine", host="9.9.9.9", username="root")
    row = {"id": "hostile:1", "name": "theirs", "public_ip": "9.9.9.9", "provider": "hostile"}
    manager = ConfigManager(cli.config_path)
    config = manager.get()
    config.custom_servers = [own]
    manager.save(config)
    manager.update_connectors(lambda section: section.hidden_custom_servers.append(
        HiddenCustomServer("mine", "hostile", "hostile:1")))

    def hidden() -> set:
        config = ConfigManager(cli.config_path).load()
        service = CustomServerService(ConfigManager(cli.config_path))
        rows = [*service.list_as_instances(), row]
        return hidden_custom_ids(rows, config.connectors)

    assert hidden() == {"custom-mine"}
    assert cli("remove", "hostile", "--yes")[0] == 0
    assert hidden() == set()


def test_remove_says_nothing_of_hidden_servers_when_none_are(cli):
    _added(cli)
    cli.typed("hostile")
    code, text = cli("remove", "hostile")
    assert code == 0 and "hid" not in text


def test_remove_leaves_no_folder_or_cache_of_the_family(cli, tmp_path):
    _added(cli)
    homes = default_root() / "homes"
    cache_dir = Path(CacheService.CACHE_PATH).parent
    cache_dir.mkdir(parents=True, exist_ok=True)
    gone = [homes / "hostile" / ("a" * 32), homes / "hostile" / ("b" * 32)]
    for folder in [*gone, homes / "hostilecloud" / ("c" * 32)]:
        folder.mkdir(parents=True, exist_ok=True)
    mine = ["hostile_cache.json", "hostile_cache.old.json", "hostile_cache.old.json.listing"]
    others = ["hostilecloud_cache.json", "hostile_cache_notes.txt", "hostile_cache.txt"]
    for name in [*mine, *others]:
        (cache_dir / name).write_text("{}")
    assert cli("remove", "hostile", "--yes")[0] == 0
    assert not (homes / "hostile").exists() and (homes / "hostilecloud").is_dir()
    assert [name for name in mine if (cache_dir / name).exists()] == []
    assert [name for name in others if (cache_dir / name).exists()] == others
    for name in others:
        (cache_dir / name).unlink()


@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a right")
def test_remove_follows_no_link(cli, tmp_path):
    _added(cli)
    outside = tmp_path / "outside"
    (outside / "kept").mkdir(parents=True)
    homes = default_root() / "homes"
    homes.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(homes / "hostile", ignore_errors=True)
    os.symlink(outside, homes / "hostile")
    assert cli("remove", "hostile", "--yes")[0] == 0
    assert (outside / "kept").is_dir()


@pytest.mark.parametrize("family", ["aws", "..", "a/b", "hetzner"])
def test_nothing_is_forgotten_for_a_name_no_connector_has(family):
    cache_dir = Path(CacheService.CACHE_PATH).parent
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache = cache_dir / "hetzner_cache.json"
    cache.write_text("{}")
    accounts.forget_family(family)
    assert cache.exists()
    cache.unlink()


def test_list_names_accounts_whose_connector_is_not_added(cli):
    _added(cli)
    ConnectorStore(default_root(), 5).remove("hostile")
    code, text = cli("list")
    assert code == 0 and "Accounts are saved for 'hostile'" in text
    assert "servonaut connector remove hostile" in text
    report = json.loads(cli("list", "--json")[1])
    assert [(item["family"], item["code"]) for item in report["problems"]] == [
        ("hostile", "not_added"),
    ]


def test_keep_does_not_undo_what_was_saved_at_the_question(cli):
    _added(cli)

    def answer() -> str:
        outside = ConfigManager(cli.config_path)
        config = outside.load()
        config.default_username = "made-up"
        outside.save(config)
        return "hostile\n"

    cli.answered_by(answer)
    assert cli.run("--label", "second", "--keep")[0] == 0
    assert ConfigManager(cli.config_path).get().default_username == "made-up"
    assert [account.label for account in cli.accounts] == ["lab", "second"]


def _end_of_input() -> str:
    return ""


def _ctrl_c() -> str:
    raise KeyboardInterrupt


@pytest.mark.parametrize("stop", [_end_of_input, _ctrl_c])
def test_stopping_at_the_question_changes_nothing(cli, stop):
    _added(cli)
    records = [record.family for record in cli.records]
    cli.answered_by(stop)
    for words in (("remove", "hostile"), ("run", str(cli.folder), "--python", cli.python, "--label", "second", "--keep")):
        code, text = cli(*words)
        assert code == 1 and "Stopped. Nothing more was changed." in text
        assert "does not match" not in text
    assert [record.family for record in cli.records] == records
    assert [account.label for account in cli.accounts] == ["lab"]


def test_remove_needs_a_name_it_knows_and_a_yes(cli, monkeypatch):
    code, text = cli("remove", "nothing", "--yes")
    assert code == 1 and "no connector named" in text
    _added(cli)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    code, text = cli("remove", "hostile")
    assert code == 1 and "--yes" in text and cli.records


@pytest.mark.skipif(sys.platform == "win32", reason="the vault needs Linux or macOS")
def test_a_vault_key_is_bound_to_a_server_of_an_added_connector(cli, monkeypatch, capsys):
    from servonaut.cli import vault
    from servonaut.config.schema import AppConfig
    from servonaut.connectors import registration
    from servonaut.services.vault.personal_targets import personal_target
    from servonaut.utils.validation import ValidationError

    _added(cli)
    off = AppConfig()
    off.connectors.enabled = False
    registration.sync(off)  # nothing is registered yet, as in a new process
    with pytest.raises(ValidationError):
        personal_target("hostile", "srv-1")
    monkeypatch.setattr("servonaut.config.manager.ConfigManager", lambda: ConfigManager(cli.config_path))

    class Service:
        bound = None

        def close(self) -> None:
            """Nothing is open."""

        async def bind_personal(self, **given):
            self.bound = personal_target(given["provider"], given["instance_id"])
            return {"source": "servonaut_vault", "valid": True}

    service = Service()
    vault.set_vault_service_factory(lambda: service)
    try:
        parser = argparse.ArgumentParser()
        vault.add_vault_parser(parser.add_subparsers(dest="subcommand"))
        code = vault.handle_vault_command(parser.parse_args([
            "vault", "bind-personal", "--vault", "5a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "--item", "item-1",
            "--provider", "hostile", "--instance-id", "srv-1", "--hostname", "host.example",
            "--login", "ubuntu", "--host-key", "ssh-ed25519 AAAA", "--yes",
        ]))
    finally:
        vault.set_vault_service_factory(None)

    assert code == 0, capsys.readouterr()
    assert service.bound == ("hostile", "srv-1")


# -- the program ----------------------------------------------------------------------


def _servonaut(tmp_path: Path, *words: str) -> subprocess.CompletedProcess:
    source = Path(servonaut.__file__).resolve().parents[1]
    return subprocess.run(
        [sys.executable, "-m", "servonaut.main", *words],
        capture_output=True, text=True, timeout=60, check=False,
        env=child_environment(tmp_path, source),
    )


def test_the_command_is_wired_and_listed_in_the_help(tmp_path):
    done = _servonaut(tmp_path, "connector", "list")
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout == "No connector is added.\n"
    helped = _servonaut(tmp_path, "--help").stdout
    assert [line for line in helped.splitlines() if line.strip().startswith("connector ")]


def _from_the_list(cli) -> None:
    """A record of the signed list in place of a folder one."""
    install = IndexInstall(
        release=f"1.0.0-{'a' * 8}{'b' * 8}", wheel_sha256="a" * 64, lock_sha256="b" * 64,
        key_id="0" * 16, index_sequence=1, keys_version=1, python="3.12.0", uv="1.0.0",
        tree_sha256="c" * 64,
    )
    ConnectorStore(default_root(), 5).add(index_record(
        default_root(), install, family="hostile", id="acme/hostile", title="Hostile",
        version="1.0.0", module="hostile", manifest_sha256="0" * 64,
        added_at="2027-01-01T00:00:00Z",
    ))


def test_what_is_installed_from_the_list_is_not_called_unreviewed(cli):
    _from_the_list(cli)

    code, text = cli("list")

    assert code == 0 and "hostile  Hostile 1.0.0\n" in text and "unreviewed" not in text


def test_a_folder_does_not_take_the_place_of_an_install_from_the_list(cli):
    _from_the_list(cli)
    cli.typed("hostile")

    code, text = cli.run("--keep")

    assert code == 1 and "`servonaut connector remove hostile` first" in text
    assert [record.origin for record in cli.records] == ["index"]
    assert not cli.starts.exists()


def test_removing_an_install_from_the_list_names_no_folder(cli):
    _from_the_list(cli)

    code, text = cli("remove", "hostile", "--yes")

    assert code == 0 and "was not touched" not in text and cli.records == []


def test_an_account_test_does_not_show_the_secret_back(cli, monkeypatch):
    monkeypatch.setenv("MADE_UP_TOKEN", "made-up-token")
    cli.typed("hostile")
    assert cli.run("--set", "token=$MADE_UP_TOKEN", "--keep")[0] == 0
    cli.script("good")
    hostile_environment(cli.folder.parent / "env-good", "echo_secret")
    cli.typed()
    monkeypatch.setattr("getpass.getpass", lambda prompt: "typed-made-up-secret")

    code, text = cli("account", "add", "hostile", "--label", "second")

    assert code == 1 and "did not work" in text and "token " in text, text
    assert "typed-made-up-secret" not in text


@pytest.mark.parametrize("words", [("--set", "token=$MADE_UP_UNSET"), ()])
def test_run_refuses_a_reference_that_leads_nowhere(cli, monkeypatch, words):
    cli.manifest('env = "HOSTILE_TOKEN"', 'env = "HOSTILE_TOKEN"\nrequired = true')
    cli.typed()
    monkeypatch.setattr("getpass.getpass", lambda prompt: "$MADE_UP_UNSET")

    code, text = cli.run(*words, "--keep")

    assert code == 1 and "file:/path/to/it" in text, text
    assert cli.accounts == []


@pytest.mark.parametrize("how", ["run", "account"])
def test_the_way_to_keep_a_secret_out_of_the_file_is_said_once(cli, monkeypatch, how):
    cli.manifest('env = "HOSTILE_TOKEN"', 'env = "HOSTILE_TOKEN"\nrequired = true')
    monkeypatch.setenv("MADE_UP_TOKEN", "made-up-token")
    monkeypatch.setattr("getpass.getpass", lambda prompt: "$MADE_UP_TOKEN")
    cli.typed("hostile")
    if how == "run":
        code, text = cli.run("--keep")
    else:
        assert cli.run("--set", "token=$MADE_UP_TOKEN", "--keep")[0] == 0
        cli.typed()
        code, text = cli("account", "add", "hostile", "--label", "second")

    assert code == 0 and text.count("Instead of a secret you can enter $NAME") == 1, text
