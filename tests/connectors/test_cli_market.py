"""The marketplace commands: what they print, ask and return."""

from __future__ import annotations

import _thread
import argparse
import re
import signal
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

import servonaut
from servonaut.cli import connector, connector_market
from servonaut.cli import connector_text as text
from servonaut.connectors import download
from servonaut.connectors.manifest import ToolDecl
from servonaut.connectors.market import gate, plan, refresh, service
from servonaut.connectors.market.index_store import STATE_DAMAGED, STATE_UNREADABLE
from servonaut.connectors.market.model import IndexSetting, IndexView, Publisher

from .market.fake_host import Answer, serving
from .market.samples import CONNECTOR, VERSION
from .market.test_index_store import _keys
from .market.test_reader import _NOW, _SETTINGS, _SIGNING, _canonical, _connector, _payload
from .market.test_service import (  # noqa: F401 - _trust is a fixture
    _FAMILY,
    _ID,
    _OTHER,
    _PANEL,
    _World,
    _publish,
    _record,
    _save_account,
    _trust,
    _version,
)
from .test_index_records import _clean  # noqa: F401 - a fixture

_SOURCES = Path(servonaut.__file__).parent / "connectors"


class _Cli:
    def __init__(self, world: _World, monkeypatch, capsys) -> None:
        self.world, self._capsys, self.answers, self.asked = world, capsys, [], []
        self._monkeypatch = monkeypatch
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
        monkeypatch.setattr("builtins.input", self._input)

    def _input(self, prompt: str) -> str:
        self.asked.append(prompt)
        print(prompt)
        answer = self.answers.pop(0) if self.answers else ""
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def __call__(self, *argv: str, answers=()) -> tuple:
        parser = argparse.ArgumentParser()
        connector.add_connector_parser(parser.add_subparsers())
        self.answers = list(answers)
        code = connector.handle_connector_command(parser.parse_args(["connector", *argv]))
        out, err = self._capsys.readouterr()
        return code, out, err


@pytest.fixture
def cli(tmp_path, monkeypatch, capsys) -> _Cli:
    world = _World(tmp_path / "fake")
    monkeypatch.setattr(connector_market, "ConnectorMarket", lambda _manager: world.market)
    monkeypatch.setattr(connector_market, "_refresh", lambda _manager: None)
    return _Cli(world, monkeypatch, capsys)


# -- the commands -----------------------------------------------------------------


def test_search_and_info(cli):
    _publish("1.0.0")

    code, out, _ = cli("search", "cloud")

    assert code == 0
    assert "community/madecloud" in out and "Made Cloud 1.0.0   Reviewed" in out
    assert "1 connector matches. List of 20 Jan 2027" in out
    assert cli("search", "nothing")[1].startswith('No connector matches "nothing". The list has 1')
    code, out, _ = cli("info", _FAMILY)
    assert code == 0 and "What it can do:" in out and "Install Made Cloud?" not in out
    _publish("1.0.0", blocked=("1.0.0",))
    assert "It can't be installed now: blocked." in cli("info", _ID)[1]
    code, _, err = cli("install", _ID)
    assert code == 1 and "is blocked and can't be installed" in err
    code, _, err = cli("info", "nothing")
    assert code == 1 and 'no connector named "nothing"' in err


def test_the_install_question_and_what_follows_a_yes(cli):
    _publish("1.0.0")

    code, out, err = cli("install", _ID, answers=["y"])

    assert (code, err) == (0, "")
    for line in (
        "Made Cloud 1.0.0  (community/madecloud)",
        "Reviewed. Its source code was read before this version was listed. Published by",
        "Reviewed on 19 Jan 2027. Licence MIT.",
        "  - list your servers at this provider",
        "  - offer 1 extra tool to AI agents: look (reads only)",
        "  api.example.test",
        "  the address you enter as Address",
        "  Address (url, required)",
        "It runs as you.",
        "Installing downloads the connector (1 KB) from connectors.example.test and its",
        "This is the first connector on this computer",
        "Install Made Cloud? [y/N]",
        "Downloading and checking Made Cloud 1.0.0… done\n",
        "Checking the result… done\n",
        "Installed Made Cloud 1.0.0.",
        "It lists no servers until it has an account.",
    ):
        assert line in out, line
    assert _record().version == "1.0.0"


@pytest.mark.parametrize("answer", ["", "n", "no"])
def test_anything_but_yes_changes_nothing(cli, answer):
    _publish("1.0.0")

    code, out, _ = cli("install", _ID, answers=[answer])

    assert code == 1 and "Nothing was changed." in out
    assert _record() is None and cli.world.fetched == []


@pytest.mark.parametrize("argv", [("install", _ID), ("update",), ("update", _FAMILY)])
def test_without_a_terminal_nothing_is_installed(cli, monkeypatch, argv):
    _publish("1.0.0")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)

    code, _, err = cli(*argv)

    assert code == 1 and text.NO_TERMINAL in err and cli.asked == []
    assert _record() is None


def test_an_update_shows_what_changes_and_can_be_checked_first(cli, monkeypatch):
    assert cli("update")[:2] == (0, f"{text.NO_INSTALLS}\n")
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    assert cli("update")[:2] == (0, f"{text.NO_UPDATES}\n")
    _publish("1.0.0", "1.0.1")

    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    assert cli("update", "--check")[:2] == (0, "madecloud: 1.0.0 -> 1.0.1\n")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    code, out, _ = cli("update", answers=["yes"])

    assert code == 0, out
    assert "Made Cloud 1.0.0 -> 1.0.1" in out and text.SAME_PERMISSIONS in out
    assert "Update Made Cloud to 1.0.1? [y/N]" in out and "Starting it once… done" in out
    assert "Updated Made Cloud to 1.0.1." in out


def test_a_new_version_that_does_not_start(cli):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    _publish("1.0.0", "1.0.1")
    cli.world.failure = "It did not answer"

    code, out, err = cli("update", _FAMILY, answers=["y"])

    assert code == 1 and "Starting it once… failed" in out
    assert "was installed but did not start: It did not answer. Nothing was changed." in err
    assert _record().version == "1.0.0"


def test_another_publisher_is_asked_twice(cli):
    _save_account(**_PANEL)
    _publish("1.0.0", other=("2.0.0",))
    cli("install", _ID, answers=["y", "y"])
    cli.asked.clear()

    code, out, _ = cli("install", _OTHER, answers=["y", "n"])

    assert code == 1 and len(cli.asked) == 2
    assert "is from another publisher" in cli.asked[0] and "(lab)" in cli.asked[1]
    assert "remove the old connector first: servonaut connector remove madecloud" in out
    assert _record().id == _ID


def test_verify_list_and_remove(cli):
    _save_account(**_PANEL)
    _publish("1.0.0")
    cli("install", _ID, answers=["y", "y"])

    assert cli("verify", _FAMILY)[:2] == (
        0, "The files of Made Cloud 1.0.0 are as they were installed.\n",
    )
    (Path(_record().path) / "__main__.py").write_text("changed")
    code, out, _ = cli("verify", _ID)
    assert code == 1 and f"install {_ID} --reinstall" in out
    code, out, _ = cli("list")
    assert code == 0 and "madecloud  Made Cloud 1.0.0\n" in out

    assert cli("remove", _FAMILY, "--yes")[:2] == (0, "Removed madecloud.\n")
    code, _, err = cli("verify", _FAMILY)
    assert code == 1 and 'No connector named "madecloud" is installed' in err


@pytest.mark.parametrize("state, lines", [
    ("blocked", (
        "Made Cloud 1.0.0 (community/madecloud) was blocked on 20 Jan 2027 and has been stopped.",
        "Reason given by the Servonaut registry: Made-up reason.",
        "  1. Replace the credentials you gave it. Accounts: lab.",
        "servonaut connector update madecloud",
    )),
    ("not listed", (
        "Made Cloud 1.0.0 (community/madecloud) is not in Servonaut's list of reviewed",
        "  2. Remove it (servonaut connector remove madecloud) and install it again",
    )),
])
def test_list_says_why_a_connector_is_stopped(cli, state, lines):
    _save_account(**_PANEL)
    _publish("1.0.0")
    cli("install", _ID, answers=["y", "y"])
    if state == "blocked":
        _publish("1.0.0", blocked=("1.0.0",))
    else:
        _publish("1.0.1")

    code, out, _ = cli("list")

    assert code == 0
    for line in lines:
        assert line in out, line
    assert "connector_blocked:" not in out and "connector_not_listed:" not in out


def test_a_missing_subcommand_is_a_usage_error(cli):
    assert cli()[0] == 2


def test_a_marketplace_that_is_not_open(cli, monkeypatch):
    monkeypatch.setattr(gate, "reader_settings", lambda: replace(_SETTINGS, recovery_keys={}))

    code, _, err = cli("search")

    assert code == 1 and text.NOT_OPEN in err


# -- Ctrl+C -----------------------------------------------------------------------


@pytest.fixture
def interrupts():
    """A real Ctrl+C, also where the test run ignores the signal."""
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield _thread.interrupt_main
    signal.signal(signal.SIGINT, before)


def test_ctrl_c_at_the_question(cli):
    _publish("1.0.0")

    code, _, err = cli("install", _ID, answers=[KeyboardInterrupt()])

    assert code == 1 and text.STOPPED in err and _record() is None


@pytest.mark.parametrize("when", ["during_fetch", "during_start"])
def test_ctrl_c_during_the_install(cli, interrupts, when):
    _publish("1.0.0")
    first = cli("install", _ID, answers=["y"])
    assert first[0] == 0, first
    _publish("1.0.0", "1.0.1")

    def press() -> None:
        interrupts()
        time_slept = time.monotonic()
        while time.monotonic() - time_slept < 1:  # until the other thread has seen it
            time.sleep(0.05)

    setattr(cli.world, when, press)

    code, out, err = cli("update", _FAMILY, answers=["y"])

    assert code == 1 and text.STOPPING in out and text.STOPPED in err
    assert _record().version == "1.0.0"


def test_ctrl_c_while_the_list_is_fetched(cli, monkeypatch):
    def stop(_manager):
        raise KeyboardInterrupt

    monkeypatch.setattr(connector_market, "_refresh", stop)

    code, _, err = cli("search")

    assert code == 1 and text.STOPPED in err


# -- the list is fetched first ------------------------------------------------


def test_the_list_is_fetched_before_the_offer(tmp_path, monkeypatch, capsys):
    world = _World(tmp_path / "fake")
    monkeypatch.setattr(connector_market, "ConnectorMarket", lambda _manager: world.market)
    cli = _Cli(world, monkeypatch, capsys)
    entry = _connector(
        _FAMILY, _version(_ID, "1.0.0"), id=_ID, title="Made Cloud",
        summary="A made-up provider.",
    )
    with serving() as host:
        host.answers["/keys.json"] = Answer(_keys())
        host.answers["/index.json"] = Answer(_SIGNING.file(_canonical(_payload(entry))))
        monkeypatch.setenv("SERVONAUT_CONNECTORS_URL", host.url)

        code, out, err = cli("search")

        assert (code, err) == (0, "") and "Made Cloud 1.0.0" in out
        host.answers["/keys.json"] = Answer(b"", status=500)
        code, out, err = cli("search")

    assert code == 0 and "Made Cloud 1.0.0" in out  # the stored one
    assert "answered with an error (500). (http_error)\n" in err
    assert "stays in use; it is valid until 3 Feb 2027." in err


# -- the sentences ----------------------------------------------------------------


def _literals(pattern: str, *files: str) -> set:
    source = "".join((_SOURCES / name).read_text("utf-8") for name in files)
    return set(re.findall(pattern, source))


def test_every_code_has_a_sentence():
    assert set(text.ERRORS) == set(service.CODES)
    raised = _literals(
        r'(?:MarketError|PlanRefused|BuildError)\(\s*"([a-z_]+)"',
        "market/service.py", "market/plan.py", "install/builder.py",
    )
    raised |= _literals(r'^[A-Z_]+ = "(tool_[a-z_]+|python_failed)"', "install/tools.py") or {
        "tool_download_failed", "tool_wrong_file", "python_failed",
    }
    raised |= {download.UNREACHABLE, download.HTTP_ERROR, download.CONTENT_ENCODED}
    assert raised - {"python_too_new"} <= set(service.CODES)
    for code in service.CODES:
        sentence = text.error(
            code, name="Made Cloud 1.0.0", wanted="madecloud", detail="x", app="2.0.0",
            family="madecloud", folder="/f", log="/l",
        )
        assert sentence.strip() and "{" not in sentence


def test_every_way_a_refresh_fails_has_a_sentence():
    codes = _literals(r'Refused\("([a-z_]+)"', "market/reader.py")
    codes |= {
        download.UNREACHABLE, download.HTTP_ERROR, download.CONTENT_ENCODED,
        download.TOO_LARGE, refresh.DISABLED, refresh.NOT_OPEN, refresh.BAD_ADDRESS,
        refresh.BUSY, refresh.STORE_FAILED, refresh.STATE_NEWER, STATE_DAMAGED,
        STATE_UNREADABLE,
    }
    assert codes <= set(text.REFRESH_CODES)
    for code in text.REFRESH_CODES:
        for keys in (False, True):
            sentence = text.refresh_problem(
                code, keys=keys, host="h.example.test", reason="r", now="2027-01-20",
                path="/p", folder="/f",
            )
            assert sentence.endswith(f"({code})") and "{" not in sentence


@pytest.mark.parametrize("accepted, expires, there, said", [
    ("2027-01-20T09:00:00Z", "2027-02-03T09:00:00Z", True, "valid until 3 Feb 2027"),
    ("", "", True, "blocked stay blocked"),
    ("", "", False, "No list of connectors is on this computer yet"),
])
def test_what_a_failed_refresh_means_here(accepted, expires, there, said):
    assert said in text.what_stays(accepted, expires, there)


def test_every_verdict_has_its_words():
    for code in (gate.BLOCKED, gate.NOT_LISTED, gate.WARNED, gate.UNCHECKED, gate.UNANSWERED):
        lines = text.verdict_block(
            code, title="T", version="1.0.0", connector_id=_ID, family=_FAMILY,
            reason="r", since="2027-01-20T09:00:00Z", checked_at="", accounts=(),
        )
        assert lines and all("{" not in line for line in lines)


_HOSTILE = "a\x1b[2J\r\n[bold]b\u202e\x00c"


def test_text_from_the_list_prints_inert():
    release = replace(
        VERSION.release, min_app_version=_HOSTILE, source_commit=_HOSTILE,
        capabilities=frozenset((_HOSTILE, "tools", "list")),
        settings=(IndexSetting(_HOSTILE, _HOSTILE, _HOSTILE, True),),
        tools=(ToolDecl(_HOSTILE, _HOSTILE),), hosts=(_HOSTILE,), reviewed_at=_HOSTILE,
        published_at=_HOSTILE, notes=_HOSTILE, module=_HOSTILE,
    )
    version = replace(VERSION, version=_HOSTILE, release=release)
    hostile = replace(
        CONNECTOR, id=_HOSTILE, family=_HOSTILE, title=_HOSTILE, summary=_HOSTILE,
        publisher=Publisher(_HOSTILE, _HOSTILE, _HOSTILE), label=_HOSTILE, source=_HOSTILE,
        license=_HOSTILE, versions=(version,),
    )
    view = IndexView(1, _HOSTILE, _HOSTILE, "k", (hostile,), (), (), (), False)
    offered = plan.Plan(
        hostile, version, plan.Installed(_HOSTILE, _HOSTILE, "index"), warning=_HOSTILE,
        lower=True,
    )
    found = plan.Difference(
        hosts_added=(_HOSTILE,), capabilities_gone=(_HOSTILE,),
        tools_added=((_HOSTILE, _HOSTILE),), tools_changed=((_HOSTILE, _HOSTILE, "read"),),
        settings_added=((_HOSTILE, _HOSTILE, _HOSTILE, True),),
        settings_gone=((_HOSTILE, _HOSTILE),), label=(_HOSTILE, _HOSTILE),
    )
    printed = [
        *text.description(hostile, version),
        *text.search_rows(view, [hostile], "2.0.0"),
        *text.changes(found),
        *text.plan_notes(offered),
        *[text.question(name, offered, [_HOSTILE]) for name in (
            "install", "update", "replace_publisher", "replace_developer_copy",
            "pass_accounts",
        )],
        *text.verdict_block(
            gate.BLOCKED, title=_HOSTILE, version=_HOSTILE, connector_id=_HOSTILE,
            family=_HOSTILE, reason=_HOSTILE, since=_HOSTILE, checked_at="",
            accounts=[_HOSTILE],
        ),
        text.error("blocked", name=_HOSTILE, wanted=_HOSTILE, detail=_HOSTILE),
        *text.notes(_HOSTILE),
    ]

    shown = "\n".join(printed)

    assert not set(shown) & {"\x1b", "\r", "\x00", "\u202e"}
    # No text from outside starts a line of its own.
    assert not [line for line in shown.split("\n") if line.lstrip().startswith("[bold]")
                and line not in text.notes(_HOSTILE)]
