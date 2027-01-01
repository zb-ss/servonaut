"""The marketplace commands: what they print, ask and return."""

from __future__ import annotations

import _thread
import argparse
import re
import signal
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

import servonaut
from servonaut.cli import connector, connector_account, connector_market
from servonaut.cli import connector_text as text
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import ConnectorAccount, ConnectorProviderConfig
from servonaut.connectors import download
from servonaut.connectors.install import releases
from servonaut.connectors.manifest import ToolDecl
from servonaut.connectors.market import gate, plan, refresh, service
from servonaut.connectors.market.index_store import STATE_DAMAGED, STATE_UNREADABLE
from servonaut.connectors.market.model import IndexSetting, IndexView, Publisher
from servonaut.connectors.store import ConnectorStore, StoreError, default_root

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
    _uids,
    _version,
)
from .test_index_records import _clean  # noqa: F401 - a fixture

_SOURCES = Path(servonaut.__file__).parent / "connectors"


class _Cli:
    def __init__(self, world: _World, monkeypatch, capsys) -> None:
        self.world, self._capsys, self.answers, self.asked = world, capsys, [], []
        self._monkeypatch = monkeypatch
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
        monkeypatch.setattr(connector, "read_line", lambda prompt: self._input(prompt) + "\n")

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
    assert cli("search", "nothing")[1].startswith(
        'No connector matches "nothing". The list has 1 connector: ',
    )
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


@pytest.mark.parametrize("labels, said", [
    (("lab",), "Your account (lab) and its saved settings are passed to the new version."),
    (("lab", "office"), "Your 2 accounts (lab, office) and their saved settings are passed"),
])
def test_an_update_says_what_becomes_of_the_accounts(cli, labels, said):
    _publish("1.0.0")
    manager = ConfigManager()
    config = manager.get()
    config.connectors.providers = [ConnectorProviderConfig(family=_FAMILY, accounts=[
        ConnectorAccount(uid=str(number) * 32, label=label, settings=dict(_PANEL))
        for number, label in enumerate(labels, 1)
    ])]
    manager.save(config)
    # Saved accounts with no connector yet are asked about too.
    assert cli("install", _ID, answers=["y", "y"])[0] == 0
    _publish("1.0.0", "1.0.1")

    out = cli("update", _FAMILY, answers=["n"])[1]

    assert said in out
    assert "1.0.0 stays in use until 1.0.1 is installed and has started." in out


@pytest.mark.parametrize("argv", [("update", "--check"), ("update", _FAMILY), ("update",)])
def test_a_blocked_connector_is_not_called_up_to_date(cli, argv):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    _publish("1.0.0", blocked=("1.0.0",))

    code, out, _ = cli(*argv)

    assert code == 0 and "Made Cloud 1.0.0 is blocked and has been stopped" in out
    assert text.NO_UPDATES not in out


@pytest.mark.parametrize("newer", [(), ("1.0.1",)])
def test_a_warning_is_repeated_when_updates_are_looked_for(cli, newer):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    _publish("1.0.0", *newer, blocked=("1.0.0",), action="warn")

    code, out, _ = cli("update", "--check")

    assert code == 0 and "has a warning about Made Cloud 1.0.0: Made-up reason." in out
    assert ("1.0.0 -> 1.0.1" if newer else text.NO_UPDATES) in out


@pytest.mark.parametrize("listed", ["another version", "another connector"])
@pytest.mark.parametrize("argv", [("update", "--check"), ("update", _FAMILY), ("update",)])
def test_a_connector_that_left_the_list_is_not_called_up_to_date(cli, argv, listed):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    if listed == "another version":
        _publish("0.9.0")
    else:
        _publish(other=("1.0.0",))

    code, out, err = cli(*argv)

    assert (code, err) == (0, ""), err
    assert "Made Cloud 1.0.0 is not in Servonaut's list of reviewed connectors any more" in out
    assert "servonaut connector list" in out and text.NO_UPDATES not in out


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
        0, "The connector's own files of Made Cloud 1.0.0 are as they were installed.\n"
        "The Python it shares with other connectors could not be checked: there is no "
        "usable record of what it held when it was installed.\n",
    )
    (Path(_record().path) / "__main__.py").write_text("changed")
    code, out, _ = cli("verify", _ID)
    assert code == 1 and f"install {_ID} --reinstall" in out
    code, out, _ = cli("list")
    assert code == 0 and "madecloud  Made Cloud 1.0.0\n" in out

    assert cli("remove", _FAMILY, "--yes")[:2] == (0, "Removed madecloud.\n")
    code, _, err = cli("verify", _FAMILY)
    assert code == 1 and 'No connector named "madecloud" is installed' in err


def test_verify_says_when_the_shared_python_has_changed(cli):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    python = default_root() / "python" / "cpython-3.12.14-made-up"
    python.mkdir(parents=True)
    (python / "library.py").write_text("made up")
    releases.note_python(python)

    code, out, _ = cli("verify", _FAMILY)
    assert code == 0 and out.endswith(
        "The Python it shares with other connectors is as it was installed.\n"
    )
    (python / "library.py").write_text("made uP")
    code, out, _ = cli("verify", _FAMILY)

    assert code == 1 and "are as they were installed" in out
    assert (
        "has changed since it was installed. Close Servonaut and the AI tools that use it, "
        "then install the connector again, which replaces that Python too: "
        f"servonaut connector install {_ID} --reinstall\n"
    ) in out


@pytest.mark.parametrize("state, lines", [
    ("blocked", (
        "Made Cloud 1.0.0 (community/madecloud) was blocked on 20 Jan 2027 and has been stopped.",
        "Reason given by the Servonaut registry: Made-up reason.",
        "  1. Replace the credentials you gave it. Accounts: lab.",
        "servonaut connector update madecloud",
    )),
    ("not listed", (
        "Made Cloud 1.0.0 (community/madecloud) is not in Servonaut's list of reviewed",
        "  2. Remove it (servonaut connector remove madecloud). servonaut connector search",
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


@pytest.mark.parametrize("argv", [
    ("search",), ("info", _ID), ("install", _ID), ("update",), ("verify", _FAMILY),
])
def test_a_marketplace_that_is_not_open(cli, monkeypatch, argv):
    monkeypatch.setattr(gate, "reader_settings", lambda: replace(_SETTINGS, recovery_keys={}))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)

    code, out, err = cli(*argv)

    assert (code, out, err) == (1, "", f"{text.NOT_OPEN}\n")
    assert cli.asked == [] and cli.world.fetched == []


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
def test_ctrl_c_during_the_install(cli, interrupts, monkeypatch, when):
    _publish("1.0.0")
    first = cli("install", _ID, answers=["y"])
    assert first[0] == 0, first
    _publish("1.0.0", "1.0.1")
    told = threading.Event()

    def said(*words, **options) -> None:
        print(*words, **options)
        if words and text.STOPPING in words[0]:
            told.set()

    def press() -> None:
        interrupts()
        assert told.wait(20)

    monkeypatch.setattr(connector_market, "print", said, raising=False)
    setattr(cli.world, when, press)

    code, out, err = cli("update", _FAMILY, answers=["y"])

    assert code == 1 and text.STOPPING in out and text.STOPPED in err
    assert out.rstrip().endswith("stopped") and "failed" not in out
    assert _record().version == "1.0.0"


@pytest.mark.parametrize("moment", ["before", "after"])
def test_ctrl_c_while_the_work_is_being_started(interrupts, monkeypatch, capsys, moment):
    """Not one moment may be left in which the work goes on although the command says it stopped."""
    ended = []

    class Pressed(threading.Thread):
        def start(self) -> None:
            if moment == "before":
                signal.raise_signal(signal.SIGINT)
            super().start()
            if moment == "after":
                signal.raise_signal(signal.SIGINT)

    monkeypatch.setattr(connector_market.threading, "Thread", Pressed)

    with pytest.raises(KeyboardInterrupt), connector_market._ctrl_c_held() as cancel:
        connector_market._aside(
            lambda: ended.append("stopped" if cancel.wait(10) else "ran to the end"),
        )

    assert ended == ["stopped"] and capsys.readouterr().out.count(text.STOPPING) == 1


def test_ctrl_c_reaches_the_work_at_once(interrupts, capsys):
    """The work may be one step from its end: a stop that is passed on later can come too late."""
    handler, known = signal.getsignal(signal.SIGINT), []

    with pytest.raises(KeyboardInterrupt), connector_market._ctrl_c_held() as cancel:
        signal.raise_signal(signal.SIGINT)
        known.append(cancel.is_set())
        signal.raise_signal(signal.SIGINT)

    assert known == [True] and capsys.readouterr().out.count(text.STOPPING) == 1
    assert signal.getsignal(signal.SIGINT) is handler


def test_ctrl_c_stays_switched_off_where_it_was(interrupts):
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    with connector_market._ctrl_c_held() as cancel:
        signal.raise_signal(signal.SIGINT)

    assert not cancel.is_set() and signal.getsignal(signal.SIGINT) is signal.SIG_IGN


@pytest.fixture
def two_updates(cli, monkeypatch) -> _Cli:
    """One installed connector and two offers for it, as if two had a newer version."""
    _publish("1.0.0")
    assert cli("install", _ID, answers=["y"])[0] == 0
    _publish("1.0.0", "1.0.1")
    offers = connector_market._offers
    monkeypatch.setattr(connector_market, "_offers", lambda *given: offers(*given) * 2)
    cli.asked.clear()
    return cli


@pytest.mark.parametrize("moment", ["just installed", "told"])
def test_ctrl_c_after_an_update_keeps_it_and_starts_no_other(
    two_updates, interrupts, monkeypatch, moment,
):
    place, name = {
        "just installed": (two_updates.world.market, "install"),
        "told": (connector_market, "_say_installed"),
    }[moment]
    real = getattr(place, name)

    def pressed_after(*given, **named):
        result = real(*given, **named)
        signal.raise_signal(signal.SIGINT)
        return result

    monkeypatch.setattr(place, name, pressed_after)

    code, out, err = two_updates("update", answers=["y", "y"])

    assert code == 1 and "Updated Made Cloud to 1.0.1." in out and len(two_updates.asked) == 1
    assert err.strip() == text.STOPPED_AFTER and _record().version == "1.0.1"


def test_ctrl_c_at_the_next_question_says_what_was_installed_stays(two_updates):
    code, _, err = two_updates("update", answers=["y", KeyboardInterrupt()])

    assert code == 1 and err.strip() == text.STOPPED_AFTER and len(two_updates.asked) == 2


@pytest.mark.parametrize("argv", [("update",), ("install", "--reinstall", _ID)])
@pytest.mark.parametrize("moment", ["before the failure", "before it is told", "after it is told"])
def test_ctrl_c_never_hides_why_an_install_failed(
    two_updates, interrupts, monkeypatch, moment, argv,
):
    told = connector_market._say_failed

    def press(at: str) -> None:
        if at == moment:
            signal.raise_signal(signal.SIGINT)

    def fails(*_given, **_named):
        press("before the failure")
        raise service.MarketError("disk_full")

    def say_failed(*given) -> None:
        press("before it is told")
        told(*given)
        press("after it is told")

    monkeypatch.setattr(two_updates.world.market, "install", fails)
    monkeypatch.setattr(connector_market, "_say_failed", say_failed)

    code, _, err = two_updates(*argv, answers=["y", "y"])

    assert code == 1 and err.count("the disk is full") == 1
    assert err.rstrip().endswith(text.STOPPED) and len(two_updates.asked) == 1


def test_ctrl_c_in_the_middle_of_a_line_is_still_a_stop(interrupts, monkeypatch):
    def printing(*_words, **_options) -> None:
        raise RuntimeError("reentrant call inside <_io.BufferedWriter name='<stdout>'>")

    monkeypatch.setattr(connector_market, "print", printing, raising=False)

    with pytest.raises(KeyboardInterrupt), connector_market._ctrl_c_held() as cancel:
        signal.raise_signal(signal.SIGINT)
        assert cancel.is_set()


def test_an_unexpected_error_is_not_taken_for_a_stop(interrupts):
    with pytest.raises(ZeroDivisionError), connector_market._ctrl_c_held():
        signal.raise_signal(signal.SIGINT)
        raise ZeroDivisionError


def test_ctrl_c_while_the_list_is_fetched(cli, monkeypatch):
    def stop(_manager):
        raise KeyboardInterrupt

    monkeypatch.setattr(connector_market, "_refresh", stop)

    code, _, err = cli("search")

    assert code == 1 and text.STOPPED in err


# -- the list is fetched first ------------------------------------------------


def test_the_list_is_fetched_before_the_offer(tmp_path, monkeypatch, capsys, caplog):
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
    assert "answered with an error (500).\n" in err and "http_error" not in err
    assert "connector list refresh: http_error" in caplog.text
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


@pytest.mark.parametrize("detail", ["", "no_list", "expired"])
def test_a_list_that_can_not_be_used_is_said_without_a_code(detail):
    sentence = text.error("list_unusable", name="", wanted="", detail=detail)

    assert "no reason given" not in sentence and "(" not in sentence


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
            assert sentence.endswith(".") and code not in sentence and "{" not in sentence


@pytest.mark.parametrize("accepted, expires, there, said", [
    ("2027-01-20T09:00:00Z", "2027-02-03T09:00:00Z", True, "valid until 3 Feb 2027"),
    ("", "", True, "blocked stay blocked"),
    ("", "", False, "no list of connectors that Servonaut can use"),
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


def test_the_day_of_the_list_is_the_day_it_was_accepted(cli, monkeypatch):
    _publish("1.0.0")
    later = _NOW + 5 * 86_400
    monkeypatch.setattr(time, "time", lambda: later)

    assert "List of 20 Jan 2027, checked 21 Jan 2027." in cli("search")[1]
    monkeypatch.setattr(service.ConnectorMarket, "accepted_at", lambda _self: "")
    assert "List of 20 Jan 2027.\n" in cli("search")[1]


def test_one_connector_that_can_not_be_updated_does_not_end_the_others(cli, monkeypatch):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    _publish("1.0.0", "1.0.1")
    first = cli.world.market.offer(_ID)
    broken = replace(first, plan=replace(first.plan, connector=replace(
        first.plan.connector, id="community/broken", family="broken", title="Broken",
    )))
    monkeypatch.setattr(
        connector_market, "_offers", lambda *_args: [broken, first],
    )

    code, out, err = cli("update", answers=["y", "y"])

    assert code == 1 and "Updated Made Cloud to 1.0.1." in out
    assert "community/broken" in err or "Broken" in err, err
    assert _record().version == "1.0.1"


def test_an_account_for_an_installed_connector(cli, monkeypatch):
    _publish("1.0.0")
    code, out, _ = cli("install", _ID, answers=["y"])
    assert "servonaut connector account add madecloud" in out
    seen = []

    def probed(_record, _manifest, account, _limits):
        seen.append(account)

    monkeypatch.setattr(connector_account, "_test", probed)
    monkeypatch.setattr("getpass.getpass", lambda prompt: "made-up-token")

    code, out, err = cli(
        "account", "add", _FAMILY, "--label", "lab",
        answers=["https://panel.example.test"],
    )

    assert (code, err) == (0, "") and "Added the account lab for Made Cloud." in out
    assert "made-up-token" not in out
    (account,) = seen
    assert account.secrets == {"token": "made-up-token"}
    assert account.settings == {"panel": "https://panel.example.test"}
    assert _uids() == [account.uid]
    code, _, err = cli("account", "add", _FAMILY, "--label", "lab")
    assert code == 1 and "already an account named lab" in err
    assert cli("account", "remove", _FAMILY, "lab", answers=["no"])[0] == 1
    assert _uids() == [account.uid]
    assert cli("account", "remove", _FAMILY, "lab", answers=["lab"])[0] == 0
    assert _uids() == []


def test_an_account_that_does_not_work_is_not_saved(cli, monkeypatch):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    monkeypatch.setattr("getpass.getpass", lambda prompt: "")

    # The stand-in environment holds no interpreter that runs.
    code, _, err = cli("account", "add", _FAMILY, answers=["https://panel.example.test"])

    assert code == 1 and "did not work, so it was not saved" in err
    assert _uids() == []
    assert not list((default_root() / "homes" / _FAMILY).glob("*"))


def test_a_wrong_address_is_refused_before_the_secret_is_asked_for(cli, monkeypatch):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    monkeypatch.setattr("getpass.getpass", lambda prompt: pytest.fail("asked for the secret"))

    code, _, err = cli("account", "add", _FAMILY, answers=["panel.example.test"])

    assert code == 1 and _uids() == []
    assert "Address: enter an address that starts with https:// or http://" in err


def test_a_required_setting_and_a_terminal(cli, monkeypatch):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])

    code, _, err = cli("account", "add", _FAMILY, answers=[""])
    assert code == 1 and "Address is needed" in err and _uids() == []
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    code, _, err = cli("account", "add", _FAMILY)
    assert code == 1 and "in a terminal" in err


def test_without_a_terminal_nothing_is_asked_of_a_server(cli, monkeypatch):
    asked = []
    monkeypatch.setattr(connector_market, "_refresh", asked.append)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)

    for words in (("install", _ID), ("update",)):
        code, _, err = cli(*words)
        assert code == 1 and "in a terminal" in err
    assert asked == []


@pytest.mark.parametrize("typed", ["$MADE_UP_UNSET", "file:/nowhere/at-all"])
def test_a_typed_secret_that_reads_as_a_reference_to_nothing(cli, monkeypatch, typed):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    monkeypatch.setattr("getpass.getpass", lambda prompt: typed)

    code, _, err = cli("account", "add", _FAMILY, answers=["https://panel.example.test"])

    assert code == 1 and "file:/path/to/it" in err and _uids() == []
    assert typed not in err


def test_an_account_is_not_saved_for_a_connector_that_changed(cli, monkeypatch):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    _publish("1.0.0", "1.0.1")

    def updated(*_args):
        world = cli.world
        world.market._manager.load()
        world.install()

    monkeypatch.setattr(connector_account, "_test", updated)
    monkeypatch.setattr("getpass.getpass", lambda prompt: "")

    code, _, err = cli("account", "add", _FAMILY, answers=["https://panel.example.test"])

    assert code == 1 and "was changed while you were answering" in err
    assert _uids() == []


def test_a_clean_up_that_fails_keeps_the_first_error(cli, monkeypatch, caplog):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])

    def busy(*_args):
        raise StoreError("The folder is in use.")

    monkeypatch.setattr(ConnectorStore, "remove_home", busy)
    monkeypatch.setattr("getpass.getpass", lambda prompt: "")

    code, _, err = cli("account", "add", _FAMILY, answers=["https://panel.example.test"])

    assert code == 1 and "did not work, so it was not saved" in err
    assert "folder of an unsaved account stays" in caplog.text


def test_a_reinstall_asks_to_install_it_again(cli):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])

    _, out, _ = cli("install", _ID, "--reinstall", answers=["n"])

    assert "Install Made Cloud 1.0.0 again? [y/N]" in out and "Update" not in out


def test_saved_accounts_name_the_command_that_adds_them_back(cli):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    _save_account(**_PANEL)
    cli("remove", _FAMILY, "--keep-settings", "--yes")

    _, out, _ = cli("list")

    assert f"`servonaut connector install {_ID}` (from the list)" in out
    assert "run <folder> --keep` (from a folder)" in out


@pytest.mark.parametrize("how", ["blocked", "not_listed"])
def test_the_word_of_the_list_stands_before_switched_off(cli, how):
    _publish("1.0.0")
    cli("install", _ID, answers=["y"])
    _save_account(**_PANEL)
    if how == "blocked":
        _publish("1.0.0", blocked=("1.0.0",))
    else:
        _publish("1.0.1")
    manager = ConfigManager()
    manager.get().connectors.enabled = False
    manager.save(manager.get())

    _, out, _ = cli("list")

    assert f": {how.replace('_', ' ')}, also switched off" in out
    assert "installed from the list, files in " in out and "connector_" not in out
    _, listed, _ = cli("list", "--json")
    assert f'"state": "connector_{how}"' in listed


def test_a_connector_off_the_list_has_words_for_both_causes():
    lines = "\n".join(text.verdict_block(
        gate.NOT_LISTED, title="T", version="1.0.0", connector_id=_ID, family=_FAMILY,
        reason="", since="", checked_at="", accounts=(),
    ))

    assert "took a version out of its list, or never published it" in lines
    assert "install it again" not in lines
    assert "servonaut connector search shows what the list offers now" in lines


@pytest.mark.parametrize("reason, shown", [
    ("", ""), ("timed out", " (timed out)"),
])
def test_an_unreachable_server_is_said_without_a_placeholder(reason, shown):
    said = text.refresh_problem(
        download.UNREACHABLE, keys=False, host="h.example.test", reason=reason,
        now="2027-01-20", path="/p", folder="/f",
    )
    assert said == (
        f"Could not reach h.example.test{shown}. "
        "Check your internet connection and try again."
    )
    downloading = text.error(
        download.UNREACHABLE, name="Made Cloud", wanted="madecloud", detail=reason,
    )
    assert downloading == (
        f"Could not reach the server to download Made Cloud{shown}. "
        "Check your internet connection and try again. Nothing was changed."
    )


def test_a_removal_takes_no_account_that_came_during_the_question(cli, monkeypatch):
    _publish("1.0.0")
    cli.world.install()

    def answer(_prompt: str) -> str:
        _save_account(panel="https://panel.example.test")  # another window
        return f"{_FAMILY}\n"

    monkeypatch.setattr(connector, "read_line", answer)
    code, _out, err = cli("remove", _FAMILY)
    assert code == 1 and "Its accounts changed while you were asked." in err
    assert _record() is not None and _uids()


def test_with_yes_nothing_was_shown_so_nothing_is_expected(cli):
    _publish("1.0.0")
    cli.world.install()
    _save_account(panel="https://panel.example.test")
    assert cli("remove", _FAMILY, "--yes")[0] == 0
    assert _record() is None and _uids() == []


@pytest.mark.parametrize("command", ["remove", "install"])
def test_settings_that_can_not_be_read_stop_the_command(cli, command):
    _publish("1.0.0")
    if command == "remove":
        cli.world.install()
    config = cli.world.market._manager._config_path
    config.write_text('{"half saved', encoding="utf-8")
    records = default_root() / "installed.json"
    before = records.read_bytes() if records.exists() else None

    argv = ("remove", _FAMILY) if command == "remove" else ("install", _ID)
    code, _out, err = cli(*argv, answers=["y", "y", _FAMILY])

    assert code == 1
    assert "Servonaut's settings file (config.json) can't be read. Nothing was changed." in err
    assert config.read_text(encoding="utf-8") == '{"half saved'
    assert (records.read_bytes() if records.exists() else None) == before
